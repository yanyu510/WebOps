---
title: Network diagnostics and packet capture
description: Run live packet captures, offline PCAP analysis, protocol probes, and kernel netstack checks on Linux and macOS hosts.
---

**Network Diagnostics & Packet Capture (NetDebug)** brings Wireshark-grade packet inspection and end-to-end network troubleshooting straight into the browser for both **Linux (`amd64`/`arm64`)** and **macOS (`arm64`/`amd64`)** hosts—with zero pre-installed host agents or Python dependencies.

## Live capture and offline PCAP analysis

- **Multi-tier zero-dependency capture engine**: prefers native `tcpdump`, `dumpcap`, or `tshark` when available. When absent (or when container capture lacks `nsenter`), WebOps deploys its embedded static Go helper (`webops-nethelper`) on demand via SFTP with SHA-256 caching:
  - **Linux**: captures via `AF_PACKET` raw sockets and enters Docker/Podman container namespaces directly with `SYS_SETNS`.
  - **macOS**: captures via native BSD BPF (`/dev/bpf`), automatically selecting the primary active interface (such as `en0`) or any chosen interface (`lo0`, `utun*`, etc.).
- **L2–L7 protocol dissector**: streams live captures over SSH (automatically excluding the SSH control session) or analyzes uploaded `.pcap` / `.pcapng` files with layer-by-layer decoding for Ethernet, Linux SLL, BSD Loopback, VLAN, ARP, IPv4/IPv6, TCP/UDP/ICMP, HTTP, TLS SNI/Handshakes, DNS, and SIP/SDP (GB28181).
- **Interactive analysis and split capture**: includes Wireshark-style display filters, **Follow TCP Stream**, linked Hex/ASCII inspection, anomaly highlights, flow statistics, and **Multi-Host / Multi-Container Split Capture** for side-by-side troubleshooting.

## Protocol tester

Run active probes from any managed host using the embedded Go helper:

| Protocol | Capabilities |
| --- | --- |
| HTTP / HTTPS | Full timing waterfall (DNS / TCP / TLS / TTFB / Total), custom headers/body/proxy/resolve override, and one-click `curl` export. |
| TLS inspector | Inspects certificate chain, SNI, cipher suite, SANs, and expiration warnings. |
| DNS probe | Queries A/AAAA/CNAME/MX/TXT/SRV against any resolver with recursive `+trace` support. |
| SIP / GB28181 | Tests `OPTIONS` and `REGISTER` over UDP/TCP/TLS with RFC 2617 Digest MD5 authentication. |
| Raw TCP / UDP / WS | Sends text or hex payloads and inspects responses with latency measurements. |

## Sockets, port scanner, and echo listener

- **Sockets + PID**: inspects active TCP/UDP sockets, queues, states, and owning PIDs/processes (Linux `/proc`/`ss` and macOS `netstat -anv`).
- **Concurrent port scanner**: scans port lists or ranges with optional service banner grabbing.
- **Ephemeral echo listener**: starts an auto-expiring remote TCP/UDP test port to verify firewall paths and reachability.

## Path diagnostics, kernel netstack, and bandwidth

- **Path diagnostics**: built-in Ping, MTR, Traceroute, and binary-search Path MTU discovery (`DF=1`) across Linux and macOS.
- **Kernel netstack audit**: inspects NIC drops/errors, TCP retransmits, accept-queue overflows, UDP buffer drops, conntrack utilization (Linux), and key `sysctl` parameters on both Linux (`/proc/net/*`) and macOS (`netstat -ibn/-s` + `sysctl`).
- **Node-to-node bandwidth**: measures multi-stream TCP throughput between any two managed hosts using the embedded Go helper (with `iperf3` fallback).
- **Tool inspector & installer**: detects installed network tools, root/sudo status, and package managers (`apt`, `dnf`, `yum`, `apk`, `zypper`, `pacman`, and macOS `brew`).
