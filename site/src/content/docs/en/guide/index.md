---
title: Quick start
description: Start WebOps and create the first administrator.
---

WebOps runs as one binary on a control node. The browser connects to WebOps, and the control node connects to managed Linux and macOS hosts over SSH. Managed hosts need no WebOps agent.

## Build and start

Building requires Go 1.27.5 or later, Node.js 20 or later, and npm. From the root of the cloned WebOps repository, run:

```sh
make build
./bin/webops --listen :8080 --data-dir ./data
```

You can also check [GitHub Releases](https://github.com/yanyu510/WebOps/releases) for a file that matches your operating system and architecture.

## Set up the administrator

1. Open [https://localhost:8080](https://localhost:8080). For a remote deployment, replace `localhost` with the control node address.
2. WebOps generates a self-signed TLS certificate on first launch. Verify the control node before trusting its certificate, or configure your own with `--tls-cert` and `--tls-key`.
3. Create an administrator account in the setup wizard (you can also enable **TOTP 2FA** and **Passkey** sign-in afterward). Open **Hosts** to add and test your first managed server.

## Common startup options

| Option | Purpose |
| --- | --- |
| `--listen` | Set the listening address. The default is `:8080`. |
| `--data-dir` | Store SQLite, the master key, TLS certificates, and staged uploads. The default is `./data`. |
| `--tls-cert`, `--tls-key` | Use a PEM-encoded TLS certificate and private key. |
| `--base-path` | Optional reverse-proxy URL prefix (e.g. `/webops`); `X-Forwarded-Prefix` is also auto-detected. |
| `--trusted-proxies` | Comma-separated trusted proxy IP/CIDR list. |

On Linux, you can also install a systemd service with the repository’s `deploy/install.sh` script. Pass the path to a WebOps binary that matches the server architecture.
