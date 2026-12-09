# WebOps — Web-Based Super-Server & Cluster Deployment and Operations Platform

**Language**: English | [简体中文](./README-zh.md)

WebOps is a single-binary, zero-dependency web platform for deploying, operating, and monitoring Linux server clusters and AI/GPU compute nodes. Install and launch WebOps on a single control node, and manage your entire fleet from a browser — **with zero agents required on target servers**.

## Key Features

- **Single Binary, Zero External Dependencies**
  - Go backend with embedded React SPA and pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`), cross-compilable to Linux (`amd64`/`arm64`) and macOS (`arm64`/`amd64`).
  - **HTTPS enabled by default**: automatically generates and reuses a 10-year ECDSA P-256 self-signed TLS certificate (`<dataDir>/tls/server.crt` & `server.key`) with SANs for `localhost`, hostname, and all local interface IPs, or accepts custom `--tls-cert` / `--tls-key`.
  - **Bilingual UI & AI (i18n)**: full English (`en`) and Simplified Chinese (`zh-CN`) support across all pages, components, and AI prompts.
  - First-run Web Setup Wizard for admin initialization, JWT authentication, AES-256-GCM encrypted credential vault, and full audit logging.

- **Host & Cluster Inventory**
  - Cluster grouping, multi-line/CSV batch import, and pre-save ad-hoc SSH **Test Connection**.
  - Password and managed SSH key authentication, **TOFU (Trust On First Use)** SSH host key fingerprint tracking & reset, and remote `systemd` service control (`start` / `stop` / `restart`).

- **SSH Key Vault & Cluster N×N Full-Mesh Trust**
  - Generate Ed25519 / RSA-4096 key pairs or import existing private keys (encrypted at rest with AES-256-GCM; private keys and passwords are never returned to the browser).
  - One-click bulk public key distribution with automatic passwordless verification and auth switching.
  - **Cluster Full-Mesh SSH Wizard**: configure passwordless N×N SSH trust across selected nodes, sync `~/.ssh/config` and `/etc/hosts`, and run a pairwise verification matrix (ideal for MPI/NCCL, Ray, and Slurm clusters).

- **Multi-Pane Synchronized Web Terminal**
  - Flexible split layouts (`1×1`, `1×2`, `2×2`, `2×3`, `3×3`) with per-pane maximize and reconnect.
  - **Multi-Host Sync Input Broadcast**: toggle global sync and per-pane inclusion (with amber visual guardrails) to type commands across multiple nodes simultaneously.
  - **Terminal Recording → Reusable Playbooks**: record commands from any terminal pane (automatically skipping passwords and full-screen editors) and save them as host-independent, editable playbooks.
  - **Drag-and-Drop File Upload on Terminal Panes**: drop files onto any pane (or click the pane upload icon) to upload to the current host or sync-distribute to all synced hosts via Single-Host Relay.
  - **Dockable / Floating Right Assistant Panel**:
    - **History**: deduplicated merge of remote shell `history` and typed commands, with keyword filtering, copy, and one-click execute.
    - **AI Ops**: continuous terminal troubleshooting backed by **Local Ollama** (defaults to CPU-friendly `qwen3:1.7b`, thinking disabled by default, with 1-click Ollama download/startup/model pull) or any **OpenAI-compatible API**. Auto-attaches recent terminal output, compacts long conversations into rolling session memory, supports copy/run per code block, and includes an optional **Auto-Execute** toggle with destructive-command guardrails.
    - **Files**: lightweight SFTP browser following the active terminal pane, supporting drag-and-drop upload, file/folder `.zip` download, copy path, and one-click `cd` into the terminal.

- **Resumable Large-File Transfers, Single-Host Relay & Multi-Host Downloads**
  - **SFTP Explorer**: path jump bar, inline text/config editor (with download), permissions (`chmod`), mkdir/delete, single-file download, folder `.zip` streaming download, and multi-select batch `.zip` download.
  - **Resumable Background Uploads with Job Controls**:
    - 4 MB chunked resumable upload from browser → control node, plus byte-offset resumable SFTP (`.webops.part` + atomic rename) from control/relay node → target hosts.
    - Persistent background upload manager supporting **Pause**, **Resume**, **Stop**, **Retry Failed**, and **Delete** without interrupting transfers when switching pages.
  - **Single-Host Relay Mode (Saves Control-Node Bandwidth)**:
    - When uploading to multiple hosts, WebOps uploads **only once** to a single relay host (auto-selected or user-specified), then pushes directly from the relay host to remaining targets over the cluster LAN with byte-offset resumability (gracefully falling back to serialized resumable SFTP if peer-to-peer SSH is unreachable).
  - **Multi-Host Batch Download**: collect a remote file or directory from multiple servers into a single `.zip` organized by `<hostName>/...` with a `_summary.txt` report.

- **Agentless Real-Time Cluster Monitoring**
  - Single lightweight POSIX SSH probe collects CPU, RAM, disk mounts, network RX/TX throughput, load averages, uptime, top processes, and auto-detected **NVIDIA GPU** telemetry (`nvidia-smi` utilization, VRAM, temperature, power).
  - Real-time overview table, WebSocket live updates, and historical trend charts (`15m` / `30m` / `1h` / `6h`).

- **Batch Execution, Playbooks & Audit Trail**
  - Built-in and custom deployment playbooks with configurable concurrency (`1–50`).
  - Switch live between **Todo Checklist View** (step-by-step progress, checkmarks, expandable command & output) and **Console Output View**.
  - Dedicated **sudo toggle** with secure `SUDO_ASKPASS` password injection via `stdin` (never exposed in process arguments).
  - Complete audit trail of SSH sessions, key operations, file transfers, batch executions, and inventory changes.

---

## Architecture

SSH connections are initiated **from the WebOps control node** (not directly from the browser). The browser communicates with WebOps over **HTTPS / WSS**, while the Go backend maintains pooled SSH/SFTP sessions to target servers:

```mermaid
graph TB
    Browser["Operator Browser (React + TypeScript + xterm.js)"]

    subgraph ControlNode["WebOps Single-Binary Control Node (Go, HTTPS/WSS)"]
        API["Gin REST & WebSocket API"]
        Auth["JWT Auth & Audit Middleware"]
        Vault["AES-256-GCM Credential Vault"]
        DB[("SQLite WAL (modernc.org/sqlite)")]
        AI["AI Ops Engine (Ollama / OpenAI-Compatible)"]

        subgraph Core["SSH / SFTP Core"]
            SSHPool["SSH Connection Pool (KeepAlive + TOFU)"]
            Term["WebSocket PTY Terminal Gateway"]
            Transfer["Resumable Transfer & Single-Host Relay Engine"]
            KeyOps["SSH Key Distribution & Cluster Full-Mesh"]
            Exec["Concurrent Step-Tracked Batch Executor"]
            Monitor["Agentless Probe Scheduler"]
        end
    end

    subgraph Cluster["Managed Linux / GPU Fleet (Zero-Agent SSH)"]
        N1["Node 1 (Relay / Target)"]
        N2["Node 2 (Target)"]
        N3["Node N (Target)"]
    end

    Browser <-->|"HTTPS / WSS"| API
    API --> Auth --> Core & AI
    Core <--> Vault & DB
    SSHPool <-->|"SSH / SFTP"| N1 & N2 & N3
    N1 -.->|"LAN Relay Push (Resumable)"| N2 & N3
```

---

## Quick Start

### 1. Build and Run Locally

Requirements: **Go 1.24+** and **Node.js 20+**.

```bash
make build
./bin/webops --listen :8080 --data-dir ./data
```

Open `https://localhost:8080` in your browser (accept the self-signed certificate on first visit) and complete the initial admin setup at `/setup`.

### 2. CLI Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--listen` | `WEBOPS_LISTEN` | `:8080` | HTTP/HTTPS listen address |
| `--data-dir` | `WEBOPS_DATA_DIR` | `./data` | Data directory for SQLite DB, master key, TLS certs, and upload staging |
| `--tls` | `WEBOPS_TLS` | `true` | Enable HTTPS with auto-generated self-signed certificate (`false` for plain HTTP) |
| `--tls-cert` | `WEBOPS_TLS_CERT` | *(auto)* | Path to custom TLS certificate PEM file |
| `--tls-key` | `WEBOPS_TLS_KEY` | *(auto)* | Path to custom TLS private key PEM file |
| `--dev` | — | `false` | Development mode without embedded frontend |
| — | `WEBOPS_MASTER_KEY` | *(auto)* | Optional hex-encoded 32-byte master key for the credential vault |

### 3. Cross-Compile for All Platforms

```bash
# Linux (amd64 & arm64)
make build-linux

# macOS (arm64 & amd64)
make build-macos

# All 4 cross-platform targets in ./bin/
make build-all
```

### 4. One-Click Linux systemd Installation

```bash
make build-linux
sudo ./deploy/install.sh ./bin/webops-linux-amd64
```

This installs the binary to `/usr/local/bin/webops`, stores data in `/var/lib/webops`, and enables the `webops.service` systemd unit.

### 5. Development Mode (Hot Reload)

```bash
# Terminal 1: Go backend (HTTP mode for Vite dev proxy)
make dev-backend

# Terminal 2: Vite frontend dev server
make dev-frontend
```

### 6. Local 3-Node Docker Test Cluster

```bash
make test-cluster-up
```

Starts 3 OpenSSH containers (`root` / `webops123`):
- `node-1`: `127.0.0.1:2221`
- `node-2`: `127.0.0.1:2222`
- `node-3`: `127.0.0.1:2223`

Tear down with `make test-cluster-down`.

---

## Testing

```bash
# Backend unit & API integration tests
go test -v ./internal/...

# Frontend typecheck & production bundle
cd web && npm run build
```

---

## License

See repository license terms or contact the maintainers for details.
This project is licensed under the [MIT License](./LICENSE).
