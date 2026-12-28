# WebOps — Web-Based Super-Server & Cluster Deployment and Operations Platform

**Language**: English | [简体中文](./README-zh.md)

WebOps is a single-binary, zero-dependency web platform for deploying, operating, debugging, and monitoring Linux/macOS server clusters and AI/GPU compute nodes. Install and launch WebOps on a single control node, and manage your entire fleet from a browser — **with zero agents required on target servers**.

## Key Features

- **Single Binary, Zero External Dependencies & Reverse-Proxy Friendly**
  - Go backend with embedded React SPA, embedded cross-platform `webops-nethelper` (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`), and pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`), cross-compilable to Linux (`amd64`/`arm64`) and macOS (`arm64`/`amd64`).
  - **HTTPS enabled by default**: automatically generates and reuses a 10-year ECDSA P-256 self-signed TLS certificate (`<dataDir>/tls/server.crt` & `server.key`) with SANs for `localhost`, hostname, and all local interface IPs, or accepts custom `--tls-cert` / `--tls-key`.
  - **Reverse-proxy subpath ready**: relative-path frontend assets (`./assets/*`), `--base-path` / `X-Forwarded-Prefix` / `X-WebOps-Base-Path` support, and prefix-scoped auth cookies for seamless deployment behind Nginx or Traefik subpaths.
  - **Hardened authentication & security**: first-run Web Setup Wizard, strong password enforcement, **TOTP 2FA**, **WebAuthn / Passkey** login (with optional Passkey-only mode), HttpOnly JWT + refresh sessions, RBAC (`admin` / `operator` / `viewer`), AES-256-GCM encrypted credential vault, and full audit logging.
  - **Bilingual UI, Backend & AI (i18n) + Dual Themes**: full English (`en`) and Simplified Chinese (`zh-CN`) support across all frontend pages, Go API error/status messages, and AI prompts, plus instant **Dark / Light** theme switching.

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

- **Visual Network & Multi-Engine Firewall Management**
  - **Exposure Audit & Live Telemetry**: inspects NICs, routing tables, listening ports cross-checked against Docker mappings and host firewall rules, and **Top Active Remote Peer IPs** (live socket aggregation with keyword filtering across all tables).
  - **Unified Multi-Engine Rules (`firewalld` / `nftables` / `iptables`)**: auto-detects the active backend (`firewalld`, `nftables`, `iptables-nft`/`iptables-legacy`) and provides visual editing for `firewalld` zones/ports/services/sources/rich rules, `nftables` tables/chains/rules, and `iptables` chains, while marking **Docker** and **Kubernetes / CNI** auto-managed chains as read-only protected.
  - **Docker Firewall Center (`DOCKER-USER`)**: groups published host ports per container, flags Docker ports that bypass host `INPUT`/`firewalld`, supports 1-click CIDR allowlist restriction via the official `DOCKER-USER` chain (preserving the trailing `RETURN` rule), and installs optional `systemd` boot persistence.
  - **SSH Anti-Lockout & 60s Commit-Confirm Auto-Rollback**: protects the active SSH port from accidental lockout and arms an optional 60-second remote rollback watchdog until changes are explicitly confirmed.
  - **Git-Like Rule Versioning, Drift Detection & Diff**: captures full multi-engine snapshots (`firewalld` + `nftables` + `iptables` + `DOCKER-USER`), detects external rule drift, displays unified Diffs against any version or live state, and switches/rolls back safely (restoring `nftables` per-table without clobbering Docker/K8s rules).
  - **What-If Packet Simulator & Cluster N×N Connectivity Matrix**: dry-runs packets through Linux's real evaluation path (`Docker DNAT → DOCKER-USER → DOCKER / firewalld / INPUT`) and tests pairwise TCP reachability & latency across selected cluster nodes.

- **Network Diagnostics & Packet Capture Studio (NetDebug — Linux & macOS)**
  - **Wireshark-Grade Live Packet Capture & Offline `.pcap`/`.pcapng` Analyzer**: streams live captures over SSH (automatically excluding the active SSH control flow) or parses uploaded `.pcap`/`.pcapng` files in the browser with L2–L7 dissection (**Ethernet / Linux SLL / BSD Loopback / VLAN / ARP / IPv4 / IPv6 / TCP / UDP / ICMP / HTTP / TLS SNI & Handshake / DNS / SIP & SDP (GB28181)**), Wireshark-style display filtering, **Follow TCP Stream**, Hex/ASCII byte view, anomaly detection, and flow statistics.
  - **Multi-Tier Zero-Dependency Capture Engine (Linux `AF_PACKET` + macOS `BSD BPF`)**: prefers native `tcpdump` / `dumpcap` / `tshark`, and automatically falls back to the embedded static pure-Go `webops-nethelper` binary (deployed on demand via SFTP with SHA-256 caching) using **Linux `AF_PACKET` (with native container `SYS_SETNS`, zero `nsenter` needed)** or **macOS `/dev/bpf`**, requiring zero Python or pre-installed host capture tools.
  - **Multi-Host & Multi-Container Split Capture**: capture traffic simultaneously across multiple hosts or Docker/Podman containers side by side for cross-node troubleshooting.
  - **Protocol Tester**: HTTP/HTTPS full timing waterfall (`DNS / TCP / TLS / TTFB / Total` + one-click `curl` copy), TLS certificate chain & expiry audit, DNS lookup & `+trace`, SIP / GB28181 (`OPTIONS` / `REGISTER` with RFC 2617 Digest MD5), and Raw TCP / UDP / WebSocket probes.
  - **Sockets, Port Scanner & Ephemeral Echo Listener**: live TCP/UDP socket + PID/process table (Linux `/proc`/`ss` and macOS `netstat -anv`), concurrent TCP/UDP port scanner with service banner grabbing, and temporary auto-expiring TCP/UDP echo/sink listeners.
  - **Path Diagnostics, Kernel Netstack & Node-to-Node Bandwidth**: Ping, MTR, Traceroute, and binary-search Path MTU Discovery (`DF=1`); zero-dependency **Linux (`/proc/net/*` + `nf_conntrack` + `sysctl`) & macOS (`netstat -ibn/-s` + `sysctl`)** kernel netstack & drop inspector with automated health alerts; and multi-stream node-to-node TCP throughput testing (embedded Go engine + `iperf3` fallback).
  - **Host Tool Inspector & One-Click Installer**: detects installed network utilities, sudo/root status, and package managers (`apt`, `dnf`, `yum`, `apk`, `zypper`, `pacman`, and macOS `brew`).

- **Data & Middleware Visual Studio (Zero Go Drivers — SSH-CLI Orchestration + Built-in Pure-Go SQLite)**
  - **Zero Driver Bloat, Native Host, Container & `sudo`/`runAsUser` Support**: visually manages **MySQL 5.x/8.x (MariaDB), StarRocks, PostgreSQL, SQLite, ClickHouse, Redis / Valkey, and Apache Kafka** by orchestrating native CLI clients on managed hosts or inside **Docker / Podman containers** (`docker exec` / `podman exec`) over SSH, with optional **`sudo` escalation and OS/container user switching** (e.g. `sudo -u postgres psql` local peer auth) and a **CLI Arguments configurator** featuring remote `--help` auto-detection.
  - **Built-in Pure-Go SQLite Engine**: automatically operates local and remote SQLite database files via embedded `modernc.org/sqlite` (with WAL handling and optimistic concurrency check on remote write-back) even when target hosts have no `sqlite3` CLI installed.
  - **Transparent, Customizable Auto-Discovery, Host Filtering & Multi-Version Path Switching**: one-click scans host binaries, listening ports, and running containers (displaying **external → internal container port mappings** and match reasons); caches results per host, displays host badges with host-filter dropdown in the connection sidebar, supports customizable per-engine discovery rules, and hot-switches client paths/versions at any time.
  - **SQL Studio (`MySQL` / `StarRocks` / `PostgreSQL` / `SQLite` / `ClickHouse`)**: schema explorer with drag-and-drop table/column insertion, lightweight syntax-highlighted & autocompleted SQL editor with **Execute Selection**, multi-tab queries, mouse-resizable editor/results split, **inline cell & Row View editing**, streaming export (**CSV / JSON / JSONL / dialect-aware SQL**), data/script import (**CSV / JSON / JSONL / `.sql`**), favorites/history, and read-only & destructive-SQL guardrails.
  - **Redis Studio (`redis-cli` / `valkey-cli`)**: single-RTT paginated `SCAN` keyspace browser (never runs blocking `KEYS *`), visual & inline editors for all 6 data types (**String / Hash / List / Set / ZSet / Stream**) with TTL control, quick command console, server `INFO` dashboard, and CSV/SQL/JSON export & import.
  - **Kafka Studio (`kafka-*.sh` / optional `kcat`)**: cluster & broker overview, full Topic lifecycle (create, partition/ISR/offset details, expand partitions, alter configs, delete), Consumer Group lag tracking with a **2-step safe Offset Reset (`--dry-run` preview → `--execute` commit)**, message browser & real-time WebSocket **Live Tail**, single/batch template producer, and official Producer/Consumer throughput & P50/P95/P99 latency benchmarks.
  - **Zero-Leak Credentials, Workspace Keep-Alive & One-Click Open CLI**: all database/Redis/Kafka passwords and SASL configs are AES-256-GCM encrypted and injected strictly via `stdin` into `0700` auto-cleaned temporary files (never exposed in `ps aux` or browser responses); keeps open SQL tabs, results, and per-connection state alive across route and connection switches; includes a dedicated **Open CLI** button to jump straight into an authenticated interactive client session inside WebOps Terminal.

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
            Firewall["Network & Multi-Engine Firewall Manager"]
            NetDebug["Network Diagnostics & Packet Capture (Linux/macOS)"]
            Middleware["Data & Middleware Studio (SSH / Container CLI + Go SQLite)"]
        end
    end

    subgraph Cluster["Managed Linux / macOS / GPU Fleet (Zero-Agent SSH)"]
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

Requirements: **Go 1.27.5+** and **Node.js 20+**.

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
| `--base-path` | `WEBOPS_BASE_PATH` | `""` | Optional reverse-proxy URL prefix (e.g. `/webops`); also auto-detected via `X-Forwarded-Prefix` |
| `--trusted-proxies` | `WEBOPS_TRUSTED_PROXIES` | `""` | Comma-separated trusted proxy CIDRs/IPs for `X-Forwarded-*` headers |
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

This project is licensed under the [MIT License](./LICENSE).
