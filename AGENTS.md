# AGENTS.md — WebOps Engineering & Architecture Guide

This document is the English architectural reference and contributor/agent guide for **WebOps** (evolved from `implementation_plan.md` to reflect the current codebase). Read this before making architectural, backend, frontend, security, or build changes.

---

## 1. Project Overview

**WebOps** is a single-binary, zero-dependency Web platform for deploying, managing, and monitoring Linux server clusters and AI/GPU compute nodes. After launching one binary on a control node, all operations are performed from a web browser with **no pre-installed agent required on managed servers**:

- **First-run web setup & auth**: JWT authentication, bcrypt password hashing, AES-256-GCM encrypted credential vault, default self-signed HTTPS, and full audit logging.
- **Host & cluster asset management**: cluster grouping, batch import, pre-save ad-hoc SSH connectivity testing, TOFU host key verification/reset, and `systemd` service management.
- **SSH key lifecycle & cluster full-mesh**: Ed25519/RSA-4096 generation, encrypted storage, 1-click key distribution, and N×N passwordless cluster mesh with `~/.ssh/config` and `/etc/hosts` sync.
- **Multi-pane synchronized Web Terminal**: `1×1`–`3×3` split grid, multi-host sync input broadcast, command recording to host-independent reusable playbooks, drag-and-drop pane uploads, and a dockable/floating right assistant panel (**History**, **AI Ops**, **Files**).
- **Continuous Terminal AI Assistant**: strictly **2 providers** — local **Ollama** (default `qwen3:1.7b`, `enableThinking: false`, with auto-install/auto-start bootstrap) and **OpenAI-compatible** API endpoints. Supports terminal output context injection, rolling session memory compaction, and optional auto-execute with destructive-command guardrails.
- **Resumable file transfers & downloads**: single-host SFTP explorer, single file / folder `.zip` / multi-select `.zip` downloads, multi-host batch `.zip` downloads, 4 MB chunked resumable background uploads (Pause / Resume / Stop / Retry), and **Single-Host Relay** multi-host distribution.
- **Agentless cluster monitoring**: lightweight POSIX probe over SSH collecting CPU, RAM, disk, network RX/TX, load, uptime, top processes, and auto-detected NVIDIA GPU telemetry (`nvidia-smi`), behind a pluggable `MetricCollector` interface ready for an optional Phase 2 agent.
- **Batch execution & playbooks**: concurrent step-tracked shell execution with live **Todo Checklist** and **Console Output** views, automatic `SUDO_ASKPASS` password injection, and run history management.
- **Full i18n**: English (`en`) and Simplified Chinese (`zh-CN`) across all frontend pages/components and backend AI prompts/status messages.

---

## 2. Core Engineering & Security Invariants

Always preserve these design decisions when modifying the codebase:

1. **Pure-Go Single Binary (`CGO_ENABLED=0`)**:
   - Uses `modernc.org/sqlite` (pure Go, no CGO) and `//go:embed all:dist` in `internal/embed/frontend.go`.
   - Never introduce CGO dependencies that break cross-compilation (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`).
2. **Credential Encryption at Rest**:
   - All host passwords, SSH private keys, and passphrases are encrypted with AES-256-GCM (`internal/crypto/vault.go`) using a `0600` master key file (or `WEBOPS_MASTER_KEY`).
   - Sensitive fields are tagged `json:"-"` in `internal/model/models.go` and must **never** be returned in API responses.
   - Passwords and private keys passed to remote shells (e.g., `SUDO_ASKPASS` in `internal/sshmgr/sudo.go` and relay SSH pushes in `internal/sshmgr/transfer.go`) must **only** be sent via `stdin` and scrubbed with `trap 'rm -f ...' EXIT` — never embedded in command-line arguments.
3. **TOFU SSH Host Key Verification**:
   - First connection records the host's SHA256 fingerprint in SQLite; subsequent connections reject mismatched fingerprints (`HostKeyMismatchError`) until explicitly reset via `POST /api/hosts/:id/trust-hostkey`.
4. **Default HTTPS with Auto Self-Signed TLS**:
   - TLS is enabled by default (`--tls=true`, `WEBOPS_TLS=true`). `internal/crypto/tlsgen.go` generates a 10-year ECDSA P-256 cert/key in `<dataDir>/tls/server.crt` & `server.key` with SANs for `localhost`, hostname, `127.0.0.1`, `::1`, and local IPs.
   - `web/src/api/client.ts` derives `wss:` automatically when served over `https:`.
5. **AI Provider Scope**:
   - Keep **only** `ollama` (default `qwen3:1.7b`, `enableThinking: false`) and `openai` (OpenAI-compatible) providers. Do not re-add rule-based/mock fallback engines.
6. **Multi-Pane Sync & Auto-Execute Guardrails**:
   - Synced terminal panes display amber borders and a top warning banner; each pane can opt in/out individually.
   - AI auto-execute blocks destructive shell patterns (`rm -rf /`, `mkfs`, `dd if=`, `shutdown`/`reboot`, etc.) and requires manual confirmation.
7. **Bilingual Parity**:
   - Any new user-facing UI text must use `useI18n()` (`t(...)` or `L(zh, en)`), and any new AI prompt/status text in `internal/ai/` must honor `lang` (`zh-CN` / `en`).

---

## 3. Repository Layout

```text
WebOps/
├── cmd/webops/main.go               # CLI entrypoint (--listen, --data-dir, --tls, --tls-cert, --tls-key, --dev)
├── internal/
│   ├── ai/
│   │   ├── engine.go                # Ollama & OpenAI-compatible chat, bilingual prompts, rolling compaction
│   │   ├── ollama_mgr.go            # Ollama discovery, auto-start, auto-download, model pull progress
│   │   └── engine_test.go           # Prompt, think-tag, terminal context, compaction tests
│   ├── api/
│   │   ├── server.go                # Gin router, CORS, JWT auth middleware, embedded SPA fallback
│   │   ├── auth.go                  # Setup wizard, login, password change, user CRUD
│   │   ├── inventory.go             # Clusters, hosts, batch import, ad-hoc test, systemd, SSH keys, full-mesh
│   │   ├── ops.go                   # Terminal WS, SFTP/zip download, chunked resumable transfers, monitor, tasks, audit
│   │   ├── ai_history.go            # Terminal command history (local + remote merge) & AI API endpoints
│   │   └── api_test.go              # End-to-end HTTP API tests (setup, auth, hosts, tasks, resumable upload/control)
│   ├── config/config.go             # Runtime config, env vars, staging dirs, TLS settings
│   ├── crypto/
│   │   ├── vault.go                 # AES-256-GCM vault & bcrypt password hashing
│   │   ├── sshgen.go                # Ed25519 / RSA-4096 SSH key generation & fingerprint parsing
│   │   ├── tlsgen.go                # Auto-generated 10-year self-signed ECDSA TLS certificate
│   │   └── crypto_test.go
│   ├── db/
│   │   ├── db.go                    # SQLite WAL setup, schema creation, idempotent ALTER TABLE migrations, builtin playbooks
│   │   └── repo.go                  # All CRUD repositories (users, clusters, hosts, keys, metrics, playbooks, tasks, transfers, audit, settings, history)
│   ├── embed/
│   │   ├── frontend.go              # //go:embed all:dist
│   │   └── dist/                    # Built frontend assets embedded into Go binaries
│   ├── model/models.go              # Domain models & API DTOs (sensitive fields marked json:"-")
│   ├── monitor/
│   │   ├── collector.go             # MetricCollector interface, SSHCollector, POSIX + nvidia-smi parser, scheduler
│   │   └── collector_test.go
│   └── sshmgr/
│       ├── pool.go                  # SSH connection pool, keepalive, TOFU verification, host testing, systemd, shell history fetch
│       ├── terminal.go              # WebSocket <-> SSH PTY bridge (xterm-256color)
│       ├── sftp.go                  # SFTP CRUD, single/folder/batch/multi-host streaming .zip downloads, TransferHub
│       ├── transfer.go              # Resumable .webops.part SFTP, Pause/Resume/Stop controller, Single-Host Relay fan-out
│       ├── keyops.go                # Public key distribution & cluster N×N full-mesh SSH + /etc/hosts sync
│       ├── exec.go                  # Concurrent streaming batch executor with TaskHub
│       ├── steps.go                 # Script step splitter & real-time Todo step stream tracker
│       ├── sudo.go                  # Secure SUDO_ASKPASS wrapper (password via stdin only)
│       └── sshmgr_test.go / steps_test.go
├── web/                             # React 19 + TypeScript + Vite + Tailwind + Zustand + xterm.js + Recharts
│   └── src/
│       ├── api/client.ts            # Fetch wrapper (JWT, Accept-Language), WS URL builder, api.download()
│       ├── i18n/                    # index.ts (useI18n), zh.ts, en.ts
│       ├── stores/
│       │   ├── appStore.ts          # Auth, inventory, overview metrics, terminal panes & sync state
│       │   └── transferStore.ts     # Background 4MB chunked resumable uploader, Pause/Resume/Stop, WS sync
│       ├── components/
│       │   ├── Layout.tsx           # Collapsible sidebar, live terminal/transfer badges, language switcher
│       │   ├── HostMultiSelect.tsx  # Cluster/host multi-selector
│       │   ├── TerminalPane.tsx     # xterm.js pane, sync/record controls, drag-and-drop upload overlay
│       │   └── TerminalAssistantPanel.tsx # Dockable/floating History, AI Ops, and SFTP Files tabs
│       ├── pages/                   # SetupWizard, Login, Dashboard, Hosts, SSHKeys, Terminal, Files, Monitor, Tasks, AuditLogs
│       └── utils/                   # format.ts (locale-aware), terminalRecorder.ts
├── deploy/
│   ├── install.sh                   # Linux systemd one-click installer
│   ├── Dockerfile                   # Multi-stage Node + Go + Alpine build
│   └── docker-compose.test.yml      # Local 3-node OpenSSH test cluster
└── Makefile                         # Build, cross-compile, dev, test, and Docker cluster targets
```

---

## 4. Database Schema (SQLite WAL)

Defined and migrated idempotently in `internal/db/db.go` (`WAL` mode, `foreign_keys = ON`, `busy_timeout = 5000`):

- `users`: `id`, `username`, `password_hash`, `role` (`admin`/`operator`/`viewer`), `created_at`
- `clusters`: `id`, `name`, `description`, `tags_json`, `created_at`
- `ssh_keys`: `id`, `name`, `key_type` (`ed25519`/`rsa`), `public_key`, `private_key_enc`, `passphrase_enc`, `fingerprint`, `created_at`
- `hosts`: `id`, `cluster_id`, `name`, `host`, `port`, `username`, `auth_type` (`password`/`key`), `password_enc`, `ssh_key_id`, `host_key_fingerprint`, `tags_json`, `os_info`, `kernel_info`, `cpu_model`, `cpu_cores`, `mem_total_bytes`, `gpu_count`, `status`, `last_error`, `last_seen_at`, `created_at`
- `metric_samples`: time-series CPU, load, memory, swap, disk, network RX/TX, uptime, GPU JSON, mounts JSON, top processes JSON (indexed on `(host_id, timestamp DESC)`, auto-pruned)
- `playbooks`: `id`, `name`, `category`, `description`, `script`, `is_builtin`, `created_at`
- `task_runs` & `task_host_results`: batch execution metadata, per-host output, exit code, duration, and `steps_json` for Todo Checklist view
- `transfer_jobs` & `transfer_host_results`: resumable file transfer jobs (`relay_mode`, `relay_host_id`, `relay_host_name`, `concurrency`, `uploaded_bytes`, `post_use_sudo`, `status`) and per-host progress (`via_relay`, `sent_bytes`, `speed_bps`, `current_file`, `post_output`, `error`)
- `terminal_history`: recorded terminal commands per host
- `audit_logs`: full operational audit trail
- `settings`: key-value persistent config (e.g., AI configuration)

---

## 5. REST & WebSocket API Reference

All endpoints under `/api` require `Authorization: Bearer <jwt>` (or `?token=<jwt>` for WebSockets and native streaming downloads) except `/api/health`, `/api/setup/*`, and `/api/auth/login`.

- **Setup & Auth**: `GET /api/health`, `GET /api/setup/status`, `POST /api/setup/init`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/password`, `GET/POST /api/users`
- **Clusters & Hosts**: `CRUD /api/clusters`, `CRUD /api/hosts`, `POST /api/hosts/batch-import`, `POST /api/hosts/test-connection`, `POST /api/hosts/:id/test`, `POST /api/hosts/:id/trust-hostkey`, `GET /api/hosts/:id/services`, `POST /api/hosts/:id/services/:name/:action`
- **SSH Keys & Mesh**: `GET/POST/DELETE /api/ssh-keys`, `POST /api/ssh-keys/generate`, `POST /api/ssh-keys/:id/distribute`, `POST /api/ssh-keys/cluster-mesh`
- **Terminal & History**: `WS /api/ws/terminal/:hostId`, `GET/POST/DELETE /api/terminal/history`, `DELETE /api/terminal/history/:id`
- **AI Ops**: `GET /api/ai/status`, `PUT /api/ai/config`, `POST /api/ai/chat`, `POST /api/ai/compact`, `POST /api/ai/pull`, `POST /api/ai/bootstrap`
- **SFTP Files**: `GET /api/files/:hostId/list`, `GET /api/files/:hostId/read`, `PUT /api/files/:hostId/write`, `GET /api/files/:hostId/download` (file or folder `.zip`), `POST /api/files/:hostId/download-archive`, `POST /api/files/:hostId/upload`, `POST /api/files/:hostId/mkdir`, `POST /api/files/:hostId/rename`, `DELETE /api/files/:hostId/remove`, `POST /api/files/:hostId/chmod`
- **Resumable Multi-Host Transfers & Downloads**:
  - `POST /api/transfers/init`, `PUT /api/transfers/:id/chunk`, `GET /api/transfers/:id/upload-state`, `POST /api/transfers/:id/start`
  - `POST /api/transfers/:id/pause`, `POST /api/transfers/:id/resume`, `POST /api/transfers/:id/stop`, `POST /api/transfers/:id/retry`
  - `POST /api/transfers/upload`, `POST /api/transfers/download` (multi-host `.zip`), `GET /api/transfers`, `GET/DELETE /api/transfers/:id`, `WS /api/ws/transfers/:id`
- **Monitoring**: `GET /api/monitor/overview`, `POST /api/monitor/refresh`, `GET /api/monitor/hosts/:id/history`, `WS /api/ws/monitor`
- **Playbooks, Tasks & Audit**: `CRUD /api/playbooks`, `POST /api/tasks/exec`, `GET/DELETE /api/tasks`, `GET/DELETE /api/tasks/:id`, `WS /api/ws/tasks/:id`, `GET /api/audit-logs`

---

## 6. Build, Test & Release Workflow

### Standard Verification Commands

```bash
# 1. Go unit & API integration tests
go test -v ./internal/ai ./internal/api ./internal/crypto ./internal/monitor ./internal/sshmgr

# 2. Frontend TypeScript check & Vite production bundle
cd web && npm run build

# 3. Embed built frontend assets into Go
rm -rf internal/embed/dist/* && cp -r web/dist/* internal/embed/dist/
```

### Rebuilding All 5 Static Single Binaries

After any backend or frontend change, rebuild all 5 binaries in `./bin/` with `CGO_ENABLED=0`:

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/webops ./cmd/webops
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o bin/webops-darwin-arm64 ./cmd/webops
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o bin/webops-darwin-amd64 ./cmd/webops
CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -ldflags="-s -w" -o bin/webops-linux-amd64 ./cmd/webops
CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -ldflags="-s -w" -o bin/webops-linux-arm64 ./cmd/webops
```

*(Note: in sandboxed macOS environments where `/usr/bin/make` may fail due to `xcode-select`, invoke `go` and `npm` directly as shown above. `TestMultiNodeBatchExecAndSyncUpload` in `internal/sshmgr` binds loopback TCP sockets and requires network/loopback access.)*

### Phase 2 Roadmap (Extension Points Already Reserved)
- Optional lightweight `webops-agent` implementing `monitor.MetricCollector` (1s high-frequency telemetry & NAT reverse tunnel).
- Cluster Docker / Compose management UI.
- Fine-grained RBAC per host group and asciinema terminal session playback.
- Threshold alerting engine (Webhook / Lark / DingTalk / Slack).
