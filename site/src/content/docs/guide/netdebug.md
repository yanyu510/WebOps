---
title: 网络诊断与抓包工作台
description: 在浏览器内对 Linux 与 macOS 主机进行实时抓包、离线 PCAP 解析、多协议拨测及内核协议栈诊断。
---

**网络诊断与抓包工作台（NetDebug）** 让你无需在受管主机预装抓包或排障工具，即可直接通过浏览器完成 Wireshark 级别的抓包分析与全链路排障，原生支持 **Linux（`amd64`/`arm64`）** 与 **macOS（`arm64`/`amd64`）** 受管主机。

## 实时抓包与离线 PCAP 解析

- **多级零依赖抓包引擎**：优先调用宿主机原生 `tcpdump` / `dumpcap` / `tshark`；若目标机未安装（或容器抓包缺少 `nsenter`），WebOps 会按需通过 SFTP 自动下发内嵌纯 Go 静态助手 `webops-nethelper`（按 SHA-256 缓存）：
  - **Linux**：基于 `AF_PACKET` 原始套接字抓包，并通过 `SYS_SETNS` 直接切入 Docker / Podman 容器网络命名空间。
  - **macOS**：基于原生 BSD BPF（`/dev/bpf`）设备抓包，自动识别主活动网卡（如 `en0`）或指定网卡（如 `lo0`、`utun*`）。
- **Wireshark 级协议分层解析**：支持实时流式抓包（自动排除当前 SSH 管理连接）以及上传本地 `.pcap` / `.pcapng` 文件离线分析，覆盖 L2–L7 常见协议（Ethernet、Linux SLL、BSD Loopback、VLAN、ARP、IPv4/IPv6、TCP/UDP/ICMP、HTTP、TLS SNI/握手、DNS、SIP/SDP 与 GB28181）。
- **分析工具与多机分屏**：提供显示过滤器、**TCP 流追踪（Follow Stream）**、Hex/ASCII 联动视图、异常包标记、会话统计，以及 **多主机 / 多容器分屏同步抓包** 模式。

## 协议拨测

在 **协议拨测** 标签页下，可从任意受管主机视角发起主动探测（优先由内嵌 Go 助手执行，零外部依赖）：

| 协议 | 支持能力 |
| --- | --- |
| HTTP / HTTPS | 完整耗时瀑布图（DNS / TCP / TLS / TTFB / Total）、自定义 Header/Body/Resolve/Proxy、一键复制等效 `curl` 命令。 |
| TLS 证书检测 | 校验证书链、SNI、加密套件、SAN 域名及剩余有效期预警。 |
| DNS 探测 | 指定 DNS 服务器查询 A/AAAA/CNAME/MX/TXT/SRV 记录，并支持 `+trace` 递归路径追踪。 |
| SIP / GB28181 | 支持 UDP/TCP/TLS 传输层 `OPTIONS` 与 `REGISTER` 信令探测，内置 RFC 2617 Digest MD5 鉴权。 |
| Raw TCP / UDP / WS | 发送自定义文本或十六进制载荷并查看服务端响应与延迟。 |

## 端口、Socket 与临时监听器

- **Socket + PID 观测**：在 Linux 通过 `/proc/net/*` / `ss`、在 macOS 通过 `netstat -anv` 实时汇总所有 TCP/UDP 连接状态、收发队列与归属进程 PID。
- **并发端口扫描**：支持逗号/区间端口列表并发扫描并抓取服务 Banner。
- **临时 Echo 监听器**：在远端快速拉起带自动超时销毁的 TCP/UDP 测试端口，验证防火墙放行与链路连通性。

## 路径诊断、内核协议栈与节点测速

- **路径诊断**：内置 Ping、MTR、Traceroute 与二分法 Path MTU（`DF=1`）探测，兼容 Linux 与 macOS。
- **内核协议栈体检**：Linux 采集 `/proc/net/dev`、`snmp`、`netstat`、`nf_conntrack` 与 `sysctl`；macOS 采集 `netstat -ibn`、`netstat -s` 与 `sysctl`，自动标出网卡丢包/错包、监听队列溢出、高重传率与 UDP 缓冲区溢出告警。
- **节点间带宽测速**：使用内嵌纯 Go 多流 TCP 引擎（并兼容 `iperf3`）快速测算两台托管节点之间的实际吞吐（Mbps）。
- **工具体检与一键安装**：自动检测主机已装工具、sudo 权限与包管理器，支持通过 `apt`、`dnf`、`yum`、`apk`、`zypper`、`pacman` 或 macOS `brew` 一键补齐常用工具。
