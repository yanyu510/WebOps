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
- **Network & firewall management**: agentless `firewalld` / `nftables` / `iptables` / `DOCKER-USER` inspection and visual editing, commit-confirm anti-lockout rollback, versioned snapshots & diffs, packet path simulation, active connection peer & exposure auditing, and cluster connectivity matrix.
- **Data & Middleware Studio (SSH-CLI orchestration, zero Go client drivers)**: visual management for **MySQL 5.x/8.x, StarRocks, PostgreSQL, SQLite, ClickHouse, Redis/Valkey, and Apache Kafka** via managed-host native CLI, `docker exec`, `podman exec`, or local mode (`go.mod` adds zero DB/middleware drivers). Features persisted customizable discovery rules (CLI / keyword / port) with container external→internal port mappings, multi-version CLI path switching, lightweight SQL highlighting/autocomplete & table drag-drop, resizable editor/grid split, vertical single-row inspector, streaming CSV/JSON/JSONL/SQL export & import, single-RTT Redis SCAN & 6-type visual editor, Kafka Topics/Consumer Groups/2-step Dry-Run Offset Reset/WS Live Tail/official Perf Test, keep-alive route & per-connection state preservation, and one-click authenticated **Open CLI** launch into WebOps Terminal.
- **Batch execution & playbooks**: concurrent step-tracked shell execution with live **Todo Checklist** and **Console Output** views, automatic `SUDO_ASKPASS` password injection, and run history management.
- **Dual themes, Quick-Ops Dock & full i18n**: Precision Dark & Architectural Light themes (`themeStore.ts`), global floating Quick-Ops Dock (`⌘J`/`Ctrl+J`), and English (`en`) / Simplified Chinese (`zh-CN`) parity across all frontend pages/components and backend messages (`internal/i18n`).

---

## 2. Core Engineering & Security Invariants

Always preserve these design decisions when modifying the codebase:

1. **Pure-Go Single Binary (`CGO_ENABLED=0`) & Zero DB/Middleware Go Drivers**:
   - Uses `modernc.org/sqlite` (pure Go, no CGO) and `//go:embed all:dist` in `internal/embed/frontend.go`.
   - Never introduce CGO dependencies that break cross-compilation (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`).
   - Do **not** embed third-party Go database/Redis/Kafka client libraries in `go.mod`; `internal/middleware` orchestrates remote host or container CLIs (`mysql`, `psql`, `sqlite3`, `clickhouse-client`, `redis-cli`, `kafka-*.sh`/`kcat`) directly over SSH (`sshmgr`).
2. **Credential Encryption at Rest & Zero-Leak Execution**:
   - All host passwords, SSH private keys/passphrases, and middleware passwords/secrets are encrypted with AES-256-GCM (`internal/crypto/vault.go`) using a `0600` master key file (or `WEBOPS_MASTER_KEY`).
   - Sensitive fields are tagged `json:"-"` in `internal/model/models.go` and must **never** be returned in API responses.
   - Passwords, keys, and client configs passed to remote shells (`SUDO_ASKPASS` in `internal/sshmgr/sudo.go`, relay pushes in `internal/sshmgr/transfer.go`, and middleware CLIs in `internal/middleware/runner.go`) must **only** be delivered via `stdin` into `umask 077` temporary files scrubbed with `trap 'rm -rf ...' EXIT INT TERM` — never placed in CLI arguments (`ps aux`) or shell history.
   - Interactive middleware CLI sessions (`WS /api/ws/terminal/:hostId?mwConnId=...`) stage credentials strictly on the backend via `PrepareInteractiveCLI` without ever sending plaintext passwords to the browser.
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
   - Any new user-facing UI text must use `useI18n()` (`t(...)` or `L(zh, en)`), and any new backend error/status/AI text must honor `lang` (`zh-CN` / `en`) via `internal/i18n` and `internal/ai`.
8. **Keep-Alive Workspace Persistence**:
   - `/terminal` and `/middleware` stay mounted inside `web/src/components/Layout.tsx` across route switches (`hidden` when inactive) so SSH sessions, scrollback, SQL query tabs/results, Redis/Kafka state, and drafts remain intact. Inside `web/src/pages/Middleware.tsx`, visited connections also stay mounted (`mountedIds`) across connection switches and clean up when deleted.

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
│   │   ├── server.go                # Gin router, CORS, JWT/RBAC middleware, embedded SPA fallback
│   │   ├── auth.go                  # Setup wizard, login, password change, user CRUD
│   │   ├── inventory.go             # Clusters, hosts, batch import, ad-hoc test, systemd, SSH keys, full-mesh
│   │   ├── ops.go                   # Terminal WS (incl. ?mwConnId=), SFTP/zip, resumable transfers, monitor, tasks, audit
│   │   ├── ai_history.go            # Terminal command history (local + remote merge) & AI API endpoints
│   │   ├── network.go               # Network overview, firewall inspect/apply/confirm/rollback/versions/diff/sim/matrix
│   │   ├── middleware.go            # Middleware discovery/rules, connections, SQL/Redis/Kafka REST & Live Tail WS
│   │   ├── api_test.go              # Core HTTP API integration tests
│   │   └── middleware_test.go       # Middleware CRUD, secret isolation, CLI path patch, discovery cache & rules tests
│   ├── config/config.go             # Runtime config, env vars, staging dirs, TLS settings
│   ├── crypto/
│   │   ├── vault.go                 # AES-256-GCM vault & bcrypt password hashing
│   │   ├── sshgen.go                # Ed25519 / RSA-4096 SSH key generation & fingerprint parsing
│   │   ├── tlsgen.go                # Auto-generated 10-year self-signed ECDSA TLS certificate
│   │   └── crypto_test.go
│   ├── db/
│   │   ├── db.go                    # SQLite WAL setup, schema creation, idempotent ALTER TABLE migrations, builtin playbooks
│   │   ├── repo.go                  # Core CRUD repositories (users, clusters, hosts, keys, metrics, tasks, transfers, firewall, audit, settings)
│   │   └── middleware_repo.go       # Middleware connections, query history, and saved queries repositories
│   ├── embed/
│   │   ├── frontend.go              # //go:embed all:dist
│   │   └── dist/                    # Built frontend assets embedded into Go binaries
│   ├── firewall/
│   │   ├── manager.go               # Agentless firewalld/nftables/iptables/DOCKER-USER manager, commit-confirm, versioning, packet sim
│   │   ├── parser.go                # Firewall, active peer, exposure audit & config diff parsers
│   │   └── firewall_test.go
│   ├── i18n/
│   │   ├── i18n.go                  # Backend zh-CN / en message catalog & locale resolution
│   │   └── i18n_test.go
│   ├── middleware/
│   │   ├── runner.go                # SSH-CLI runner (host/docker/podman/local), streaming handle, PrepareInteractiveCLI
│   │   ├── discovery.go             # Customizable rule-driven host & container CLI discovery + Docker/Podman port parser
│   │   ├── security.go              # ShellQuote, strict validators, SQL/Redis read-only & dangerous guardrails
│   │   ├── sql_adapter.go           # MySQL, StarRocks, PostgreSQL, SQLite, ClickHouse query, export & import
│   │   ├── sql_parser.go            # TSV, CSV, SQLite JSON, ClickHouse JSONCompact parsers & CSV/JSON/JSONL/SQL exporters
│   │   ├── redis_adapter.go         # Single-RTT Lua/fallback SCAN, 6-type CRUD, CLI exec, INFO/Slowlog, JSON import/export
│   │   ├── kafka_adapter.go         # kafka-*.sh / kcat cluster, topics, groups, 2-step offset reset, query, Live Tail, produce, perf-test
│   │   └── middleware_test.go       # Security, discovery/ports, SQL/Redis/Kafka parsers & local SQLite end-to-end tests
│   ├── model/models.go              # Domain models & API DTOs (sensitive fields marked json:"-")
│   ├── monitor/
│   │   ├── collector.go             # MetricCollector interface
│   │   ├── ssh_collector.go         # POSIX + nvidia-smi SSH collector & parser
│   │   ├── scheduler.go             # Periodic polling scheduler & WebSocket hub
│   │   └── ssh_collector_test.go
│   └── sshmgr/
│       ├── pool.go                  # SSH connection pool, keepalive, TOFU verification, ExecOutput/ExecOutputWithStdin, systemd
│       ├── terminal.go              # WebSocket <-> SSH PTY bridge (ServeTerminal & ServeTerminalCommand)
│       ├── sftp.go                  # SFTP CRUD, single/folder/batch/multi-host streaming .zip downloads, TransferHub
│       ├── transfer.go              # Resumable .webops.part SFTP, Pause/Resume/Stop controller, Single-Host Relay fan-out
│       ├── keyops.go                # Public key distribution & cluster N×N full-mesh SSH + /etc/hosts sync
│       ├── exec.go                  # Concurrent streaming batch executor with TaskHub
│       ├── steps.go                 # Script step splitter & real-time Todo step stream tracker
│       ├── sudo.go                  # Secure SUDO_ASKPASS wrapper (password via stdin only)
│       └── sshmgr_test.go / steps_test.go
├── web/                             # React 19 + TypeScript + Vite + Tailwind + Zustand + xterm.js + Recharts
│   └── src/
│       ├── App.tsx                  # Router (keep-alive /terminal & /middleware delegated to Layout)
│       ├── types.ts                 # Shared TypeScript domain & API types
│       ├── index.css                # Precision Dark & Architectural Light CSS tokens & surface utilities
│       ├── api/client.ts            # Fetch wrapper (JWT, Accept-Language, 428 data), WS URL builder, api.download()
│       ├── i18n/                    # index.ts (useI18n), zh.ts, en.ts
│       ├── stores/
│       │   ├── appStore.ts          # Auth, inventory, overview metrics, terminal panes (incl. openMiddlewareTerminal)
│       │   ├── feedbackStore.ts     # Global toast & confirmDialog queue
│       │   ├── quickOpsStore.ts     # Floating Quick-Ops Dock state
│       │   ├── themeStore.ts        # Dark / Light theme state & persistence
│       │   └── transferStore.ts     # Background 4MB chunked resumable uploader, Pause/Resume/Stop, WS sync
│       ├── components/
│       │   ├── Layout.tsx           # Collapsible sidebar, keep-alive /terminal & /middleware shells, theme/lang switcher
│       │   ├── GlobalFeedback.tsx   # Toast notifications & ConfirmDialog modal
│       │   ├── GlobalQuickOpsDock.tsx # Floating quick Terminal / Files / AI Ops dock (⌘J/Ctrl+J)
│       │   ├── HostMultiSelect.tsx  # Cluster/host multi-selector
│       │   ├── TerminalPane.tsx     # xterm.js pane, sync/record controls, drag-drop uploads, ?mwConnId= CLI launch
│       │   ├── TerminalAssistantPanel.tsx # Dockable/floating History, AI Ops, and SFTP Files tabs
│       │   └── middleware/
│       │       ├── ConnectionModal.tsx      # Connection CRUD, cached auto-discovery, container ports, multi-path manager
│       │       ├── DiscoveryConfigModal.tsx # Customizable per-engine discovery rules (CLI / keyword / port)
│       │       ├── SQLEditor.tsx            # Zero-dep SQL syntax highlighter, keyword/table/column autocomplete, drop target
│       │       ├── SQLWorkbench.tsx         # Schema explorer, draggable tables/cols, resizable split, vertical Row View, import/export
│       │       ├── RedisWorkbench.tsx       # Single-RTT SCAN browser, 6-type editor, quick console, INFO, JSON import/export
│       │       └── KafkaWorkbench.tsx       # Cluster, Topics, Consumer Groups, 2-step Offset Reset, Live Tail WS, Produce & Benchmark
│       ├── pages/                   # SetupWizard, Login, Dashboard, Hosts, SSHKeys, Terminal, Files, Monitor, Network, Middleware, Tasks, AuditLogs
│       └── utils/                   # format.ts, fileUpload.ts, terminalCwd.ts, terminalRecorder.ts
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
- `firewall_snapshots`: per-host versioned firewall backups (`engine`, `has_docker`, `is_active`, `config_hash`, `raw_backup`, `parsed_json`, `docker_user_json`, `source`)
- `middleware_connections`: saved DB/Redis/Kafka SSH-CLI connections (`category`, `engine`, `host_id`, `exec_mode`, `container_name`, `cli_path`, `cli_candidates_json`, `target_host`, `target_port`, `database_name`, `username`, `password_enc`, `options_json`, `extra_secret_enc`, `read_only`, `last_status`, `last_version`, `last_error`)
- `mw_query_history` & `mw_saved_queries`: per-connection SQL/Redis query history (capped at 500/connection) and saved favorites
- `audit_logs`: full operational audit trail
- `settings`: key-value persistent config (e.g., `ai_config`, `mw_discovery_config`, `mw_discovery:<hostId>`)

---

## 5. REST & WebSocket API Reference

All endpoints under `/api` require `Authorization: Bearer <jwt>` (or `?token=<jwt>` for WebSockets and native streaming downloads) except `/api/health`, `/api/setup/*`, and `/api/auth/login`.

- **Setup & Auth**: `GET /api/health`, `GET /api/setup/status`, `POST /api/setup/init`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/password`, `GET/POST /api/users`
- **Clusters & Hosts**: `CRUD /api/clusters`, `CRUD /api/hosts`, `POST /api/hosts/batch-import`, `POST /api/hosts/test-connection`, `POST /api/hosts/:id/test`, `POST /api/hosts/:id/trust-hostkey`, `GET /api/hosts/:id/services`, `POST /api/hosts/:id/services/:name/:action`
- **SSH Keys & Mesh**: `GET/POST/DELETE /api/ssh-keys`, `POST /api/ssh-keys/generate`, `POST /api/ssh-keys/:id/distribute`, `POST /api/ssh-keys/cluster-mesh`
- **Terminal & History**: `WS /api/ws/terminal/:hostId` (supports optional `?mwConnId=<id>` to launch authenticated interactive middleware CLI), `GET/POST/DELETE /api/terminal/history`, `DELETE /api/terminal/history/:id`
- **AI Ops**: `GET /api/ai/status`, `PUT /api/ai/config`, `POST /api/ai/chat`, `POST /api/ai/compact`, `POST /api/ai/pull`, `POST /api/ai/bootstrap`
- **SFTP Files**: `GET /api/files/:hostId/list`, `GET /api/files/:hostId/read`, `PUT /api/files/:hostId/write`, `GET /api/files/:hostId/download` (file or folder `.zip`), `POST /api/files/:hostId/download-archive`, `POST /api/files/:hostId/upload`, `POST /api/files/:hostId/mkdir`, `POST /api/files/:hostId/rename`, `DELETE /api/files/:hostId/remove`, `POST /api/files/:hostId/chmod`
- **Resumable Multi-Host Transfers & Downloads**:
  - `POST /api/transfers/init`, `PUT /api/transfers/:id/chunk`, `GET /api/transfers/:id/upload-state`, `POST /api/transfers/:id/start`
  - `POST /api/transfers/:id/pause`, `POST /api/transfers/:id/resume`, `POST /api/transfers/:id/stop`, `POST /api/transfers/:id/retry`
  - `POST /api/transfers/upload`, `POST /api/transfers/download` (multi-host `.zip`), `GET /api/transfers`, `GET/DELETE /api/transfers/:id`, `WS /api/ws/transfers/:id`
- **Monitoring**: `GET /api/monitor/overview`, `POST /api/monitor/refresh`, `GET /api/monitor/hosts/:id/history`, `WS /api/ws/monitor`
- **Network & Firewall**: `GET /api/network/:hostId/overview`, `GET /api/network/:hostId/firewall`, `POST /api/network/:hostId/firewall/{apply,confirm,rollback,simulate}`, `GET/POST /api/network/:hostId/firewall/versions`, `POST /api/network/:hostId/firewall/versions/:versionId/switch`, `DELETE /api/network/:hostId/firewall/versions/:versionId`, `GET /api/network/:hostId/firewall/diff`, `POST /api/network/connectivity-matrix`
- **Data & Middleware Studio**:
  - Discovery & Connections: `GET /api/mw/discover?hostId=&cached=1`, `GET/PUT /api/mw/discovery-config`, `POST /api/mw/discovery-config/reset`, `CRUD /api/mw/connections`, `PATCH /api/mw/connections/:id/cli-path`, `POST /api/mw/connections/test`, `POST /api/mw/connections/:id/test`, `GET/DELETE /api/mw/connections/:id/history`, `GET/POST /api/mw/connections/:id/saved-queries`, `DELETE /api/mw/saved-queries/:queryId`
  - SQL Studio: `GET /api/mw/sql/:id/{databases,tables,table-detail}`, `POST /api/mw/sql/:id/{query,export,import}`
  - Redis Studio: `GET /api/mw/redis/:id/{scan,key,info,export}`, `POST /api/mw/redis/:id/{key,command,import}`, `DELETE /api/mw/redis/:id/keys`
  - Kafka Studio: `GET /api/mw/kafka/:id/{cluster,topics,topics/:topic,groups,groups/:group}`, `POST/PUT/DELETE /api/mw/kafka/:id/topics*`, `POST /api/mw/kafka/:id/groups/:group/reset-offsets`, `POST /api/mw/kafka/:id/messages/{query,produce}`, `POST /api/mw/kafka/:id/benchmark`, `WS /api/ws/mw/kafka/:id/tail`
- **Playbooks, Tasks & Audit**: `CRUD /api/playbooks`, `POST /api/tasks/exec`, `GET/DELETE /api/tasks`, `GET/DELETE /api/tasks/:id`, `WS /api/ws/tasks/:id`, `GET /api/audit-logs`

---

## 6. Frontend Design & UI Craft Standards

Follow these visual, typographic, layout, motion, and copy standards whenever designing, building, or refactoring WebOps frontend pages and components (`web/src/`):

### 6.1 Visual Direction, Color & Dual-Theme Discipline
- **Respect established theme tokens**: Build on the CSS variables in `web/src/index.css` (`--bg-canvas`, `--bg-sidebar`, `--bg-surface`, `--bg-surface-subtle`, `--bg-elevated`, `--bg-input`, `--bg-table-head`, `--bg-code`, `--border-subtle`, `--border-strong`, `--text-primary`, `--text-secondary`, `--text-muted`, `--accent`) across both **Precision Dark** (`data-theme="dark"`) and **Architectural Light** (`data-theme="light"`). Ensure muted text meets WCAG AA (`4.5:1`) contrast in both themes.
- **Purposeful, unambiguous color**: Never default to generic beige/terracotta or neon-purple-on-slate cliches. Use `--accent` deliberately for primary actions and active states, and reserve semantic status colors (`--status-ok`, `--status-warn`, `--status-danger`) strictly for genuine live/semantic state — never assign error-red/rose to neutral tags (e.g., engine badges) where users could misread them as disconnected or failed.
- **Navigation & header craft**: Keep desktop navigation compact and single-line (or collapsible sidebar with clear brand masthead prominence over nav items). On scrollable headers, maintain crisp surface separation so scrolled content never collides behind navigation controls.

### 6.2 Typography Discipline
- **At most 2 font families**: Use WebOps's primary sans (`Inter` / system UI sans) for interface text and `JetBrains Mono` strictly for code, SQL, terminal output, IPs, ports, fingerprints, and file paths. Rely on `font-variant-numeric: tabular-nums` on body text for aligned numeric metrics rather than adding extra font families.
- **Strict 3-size body scale**: Lock **at most 3 distinct body font-size steps** across a page (a 4th compact step is permitted only inside dense multi-column data tables and consoles). Differentiate subheadings (`<h3>`), buttons, and labels via **weight, font family, and text color** instead of inventing intermediate sizes. Primary `<h1>` titles and the sidebar brand wordmark are exempt from the 3-size body limit; never place tiny `< 13px` (`0.8125rem`) text above the fold.
- **Consistent prose & labels**: Keep consecutive body paragraphs and lists at one consistent body scale (`<= 65ch` for reading blocks), use **sentence case** for UI labels and table headers (avoid tracked-out `ALL CAPS` micro-labels), and tighten display heading tracking (`-0.02em` to `-0.05em`).

### 6.3 Opening Viewport & Workspace Format
- **Immediacy first for operational consoles**: Dashboards, terminals, file explorers, firewall managers, monitoring views, and database/middleware studios must open **directly into live controls and data** — never push real workspaces below a full-screen marketing hero banner.
- **Hero composition (only when earned, e.g., standalone showcase/onboarding)**: Abandon generic `50/50` split hero templates. Let headlines and visuals command full width, center, or layered depth (`y = 0` bleed behind a borderless header), pair `<h1>` with at most 1–2 concise lines (`<= 25` words) and one clear primary action, omit bottom 3–4 column KPI/spec footer strips, and sustain the same visual craft all the way to the footer.

### 6.4 Imagery, Motion & Async Feedback
- **Skip decorative photos in dense workspaces**: Do not add decorative imagery where it competes with operational controls. Where custom visuals earn their place, match aspect ratios to containers, maintain palette/lighting consistency, and use project-relative assets or crisp inline SVGs (never guess external URLs or hardcode machine-local paths).
- **Calibrated motion & native scroll**: Keep scrolling native and immediate in utility/data views and sidebars. Keep UI transitions brisk (`140ms–240ms`, ease-out `cubic-bezier(0.22, 1, 0.36, 1)`, never `ease-in`). Name explicit CSS transition properties (**never** `transition: all` / Tailwind `transition-all`), animate `transform`/`opacity`/`clip-path`, avoid idle bobbing loops, and always honor `@media (prefers-reduced-motion: reduce)`.
- **Local loading states**: Because remote SSH and middleware operations can take seconds, attach inline button-level or row-level spinners (`disabled` + `Loader2`) to the specific action triggered rather than locking the entire screen with a global overlay.

### 6.5 UI & Copy Anti-Patterns to Avoid
- **No pre-heading eyebrows or decorative chips**: Start sections directly with `<h1>` or `<h2>` (no `.eyebrow`/`.kicker` labels or `"Location · Batch · Status"` lines above headings). Do not attach decorative non-interactive chips, badges, or category tags of any shape above headings or inside cards; reserve bordered/capsule shapes for interactive controls or genuine semantic status indicators in data tables and connection lists.
- **No button walls or nested card cages**: Give content sections at most one primary CTA button. Use non-button selection controls (connected segmented toggles, tabs, radios, switches, `<select>`) for mode, filter, or size choices instead of clusters of bordered buttons. Group related content with whitespace, `1px` dividers, or subtle surface tint (`--bg-surface-subtle`) rather than nesting bordered cards inside cards.
- **No decorative numbering or fake telemetry**: Never prefix headings with `01`, `02`, `[ 01 / 04 ]`, or Roman numerals unless steps are a genuine ordered sequence, and omit synthetic `"LIVE"` dots or `"SCROLL"` cues.
- **Direct, clear copy**: State clearly what each control or feature does; avoid marketing filler (*"seamless"*, *"elevate"*, *"reimagined"*), stacked adjectives, `<br><em>` italic headline splits, and em-dashes or spaced en-dashes in generated UI copy (preserve user-supplied text verbatim). Lead headings with user benefits rather than raw internal specs, and keep full `zh-CN` / `en` parity via `useI18n()`.

### 6.6 Pre-Delivery Frontend Audit Checklist
Before completing any significant UI change:
- [ ] **Format fit**: Operational views open directly into live workspace/data; any hero-led view uses a bold non-split composition with `<= 25` words, one primary action, and no bottom stat strip.
- [ ] **Typography & contrast**: At most 2 font families (`tabular-nums` for numbers), at most 3 body font-size steps (4 only in dense tables/consoles), sentence-case labels, zero `< 13px` above-the-fold text, and WCAG AA contrast in both Dark and Light themes.
- [ ] **Zero UI clutter**: No eyebrow kickers, no decorative non-interactive chips/badges, no decorative `01`/`02` prefixes or fake `"LIVE"` cues, at most one primary CTA per section, non-button controls for filters/modes, and no nested card-in-card cages.
- [ ] **Copy & transition hygiene**: Benefit-led whole headings, zero marketing filler or em-dashes in generated UI copy, explicit CSS transition properties (no `transition: all` / `transition-all`), and `prefers-reduced-motion` respected.
- [ ] **Visual verification**: When browser/screenshot tools are available, inspect rendered pages across desktop (opening viewport + scrolled sections) and `390x844` mobile in both dark and light themes to confirm zero overflow, clipping, or text collision.

---

## 7. Build, Test & Release Workflow

### Standard Verification Commands

```bash
# 1. Go unit & API integration tests
go test -v ./internal/middleware ./internal/firewall ./internal/i18n ./internal/ai ./internal/api ./internal/crypto ./internal/monitor ./internal/sshmgr

# 2. Frontend TypeScript check & Vite production bundle
cd web && npm run build

# 3. Embed built frontend assets into Go
rm -rf internal/embed/dist/* && cp -r web/dist/* internal/embed/dist/
```

### Rebuilding All 5 Static Single Binaries

After any backend or frontend change, rebuild all 5 binaries in `./bin/` with `CGO_ENABLED=0`:

```bash
CGO_ENABLED=0 go build -buildvcs=false -ldflags="-s -w" -o bin/webops ./cmd/webops
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -buildvcs=false -ldflags="-s -w" -o bin/webops-darwin-arm64 ./cmd/webops
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -buildvcs=false -ldflags="-s -w" -o bin/webops-darwin-amd64 ./cmd/webops
CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -buildvcs=false -ldflags="-s -w" -o bin/webops-linux-amd64 ./cmd/webops
CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -buildvcs=false -ldflags="-s -w" -o bin/webops-linux-arm64 ./cmd/webops
```

*(Note: in sandboxed macOS environments where `/usr/bin/make` or `git` VCS stamping may fail due to `xcode-select`, invoke `go` with `-buildvcs=false` and `npm` directly as shown above. `TestMultiNodeBatchExecAndSyncUpload` in `internal/sshmgr` binds loopback TCP sockets and requires network/loopback access.)*

### Phase 2 Roadmap (Extension Points Already Reserved)
- Middleware Phase 2: Oracle (`sqlplus`) & DuckDB (`duckdb`) SSH-CLI adapters and inline AI SQL assistant / error explainer.
- Optional lightweight `webops-agent` implementing `monitor.MetricCollector` (1s high-frequency telemetry & NAT reverse tunnel).
- Cluster Docker / Compose management UI.
- Fine-grained RBAC per host group and asciinema terminal session playback.
- Threshold alerting engine (Webhook / Lark / DingTalk / Slack).
