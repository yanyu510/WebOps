# WebOps — 基于 Web 的超级服务器 / 服务器集群部署与管理平台

**语言**: [English](./README.md) | 简体中文

WebOps 是一款单二进制、零外部依赖的现代化 Web 运维、网络抓包排障与部署平台，面向通用 Linux / macOS 服务器集群及 AI/GPU 算力节点。只需在一台控制节点上安装并启动一个可执行文件，即可通过浏览器完成整个集群的配置、终端运维、大文件断点分发、网络抓包诊断、状态监控与批量部署——**受管服务器零侵入（无需预装任何 Agent）**。

## 核心能力

- **单二进制开箱即用、零外部依赖与反向代理友好**
  - Go 后端 + 内嵌 React SPA 前端 + 内嵌跨平台 `webops-nethelper`（`linux/amd64`、`linux/arm64`、`darwin/arm64`、`darwin/amd64`）+ 纯 Go SQLite（`modernc.org/sqlite`，`CGO_ENABLED=0`），支持一键交叉编译 Linux 与 macOS。
  - **默认开启 HTTPS**：首次启动自动在 `<dataDir>/tls/server.crt` 与 `server.key` 生成 10 年期 ECDSA P-256 自签证书（包含 `localhost`、本机主机名及全部本机 IP 的 SAN），同时支持通过 `--tls-cert` / `--tls-key` 指定自定义证书。
  - **反向代理子路径无缝兼容**：前端资源全面采用相对路径，支持 `--base-path`、`X-Forwarded-Prefix` 与 `X-WebOps-Base-Path`，并自动按前缀作用域签发 Cookie，挂在 Nginx / Traefik 子路径下零侵入访问。
  - **高强度身份认证与安全审计**：首次访问进入 Web 初始化向导，支持强密码校验、**TOTP 双因素认证（2FA）**、**WebAuthn / Passkey 无密码登录**（支持勾选仅允许 Passkey 登录）、HttpOnly JWT + Refresh 会话加固、RBAC（`admin` / `operator` / `viewer`）、AES-256-GCM 凭据加密保险库与全量操作审计日志。
  - **前后端中英文双语 i18n 与浅色 / 暗色双主题**：全部前端页面、Go 后端接口文案、AI 提示词完整支持简体中文（`zh-CN`）与英文（`en`）实时切换，并支持浅色 / 暗色双主题一键切换。

- **主机与集群资产管理**
  - 集群分组、多行文本/CSV 批量导入，添加/编辑主机保存前支持一键 **测试连接**。
  - 支持密码与托管 SSH 密钥双认证、**TOFU（首次信任）** SSH 主机指纹校验与重置，以及远端 `systemd` 服务管理（启动 / 停止 / 重启）。

- **SSH 密钥保险库与集群 N×N 全网免密互信**
  - 在线生成 Ed25519 / RSA-4096 密钥对或导入已有私钥（AES-256-GCM 加密存储，接口绝不向浏览器回传明文私钥或密码）。
  - 一键向多台主机批量下发公钥，并自动验证免密登录、切换主机认证方式。
  - **集群全网免密互信向导**：一键打通多节点间 N×N 免密 SSH 互通，自动同步 `~/.ssh/config` 与 `/etc/hosts`，并执行节点两两连通性验证矩阵（适用于 MPI/NCCL、Ray、Slurm 分布式集群）。

- **多窗口同步 Web Terminal**
  - 支持 `1×1`、`1×2`、`2×2`、`2×3`、`3×3` 自由分屏、单窗最大化与快捷重连。
  - **多机同步输入广播**：开启全局同步开关并可按窗格单独加入/退出同步组（附带琥珀色高亮边框与顶部安全警示条），在一个窗口敲命令即实时同步到多台服务器。
  - **终端录制 → 可复用剧本**：可选择任意终端窗口开始录制命令（自动忽略密码输入与全屏编辑器），结束后保存为不绑定具体主机的可编辑、可复用部署剧本。
  - **终端窗格拖拽上传**：直接把本地文件拖进任意终端窗格（或点击窗格上传图标）即可上传；开启多机同步时自动联动多机单机中转分发。
  - **右侧可停靠 / 可悬浮辅助面板**：
    - **历史命令**：合并去重远端主机 `history` 与本地输入记录，支持关键字过滤、一键复制与一键发送到终端执行。
    - **AI 运维助手**：支持 **本机 Ollama**（默认 CPU 友好的 `qwen3:1.7b`，默认关闭思考模式，支持一键自动下载/拉起 Ollama 与拉取模型）与 **OpenAI 兼容接口**；支持自动读取终端最新输出实现连续追问、滚动会话记忆压缩、代码块一键复制/执行，以及带高危命令拦截护栏的 **自动执行** 开关。
    - **文件**：自动跟随当前聚焦终端主机的轻量 SFTP 浏览器，支持拖拽上传、单文件/目录 `.zip` 下载、一键复制路径以及一键 `cd` 同步终端目录。

- **大文件断点续传、单机中转分发与多机下载**
  - **SFTP 文件浏览器**：支持路径直达、在线文本编辑器（内置下载）、权限修改（`chmod`）、新建目录/删除、单文件下载、目录流式打包 `.zip` 下载以及多选批量打包 `.zip` 下载。
  - **后台断点续传任务控制**：
    - 浏览器 → 控制端采用 **4 MB 分片断点续传**；控制端/中转机 → 目标主机采用 `.webops.part` 字节偏移续传与原子重命名。
    - 全局后台任务管理器支持 **暂停**、**断点恢复**、**停止**、**重试失败主机** 与 **删除**，切换页面不中断传输。
  - **单机中转模式（节省控制端带宽）**：
    - 多机上传时默认仅上传 **1 份**到单台中转主机（默认首个目标主机，也支持指定任意托管主机），再由中转机通过集群内网断点推送给其余目标主机（若节点间内网 SSH 不可达，则自动降级为单路串行断点 SFTP，同样避免打满控制端上行带宽）。
  - **多机批量下载**：一键从多台服务器拉取指定文件或目录，按 `<主机名>/...` 结构打包为单个 `.zip` 下载（内置 `_summary.txt` 汇总报告）。

- **无 Agent 实时集群监控**
  - 单次轻量 POSIX SSH 探针实时采集 CPU、内存、磁盘挂载点、网络 RX/TX 吞吐、负载、运行时长、Top 进程，并自动探测 **NVIDIA GPU**（`nvidia-smi` 利用率、显存、温度、功耗）。
  - 提供集群监控总表、WebSocket 实时推送与多时段历史趋势图（`15分钟` / `30分钟` / `1小时` / `6小时`）。

- **网络与多引擎防火墙可视化管理**
  - **端口暴露面体检与活跃连接观测**：通过 SSH 无 Agent 采集网卡、路由、监听端口（自动关联 Docker 端口映射与宿主机防火墙状态并标注风险等级）以及 **活跃远端连接 Top 来源 IP**，所有数据表格均采用固定高度滚动并支持关键字实时过滤。
  - **多引擎统一可视化编排（`firewalld` / `nftables` / `iptables`）**：自动识别远端主机的防火墙引擎及变体（`iptables-nft` / `iptables-legacy`），支持 `firewalld`（Zone、端口、服务、来源网段、Rich Rules 及运行时/持久化同步）、`nftables`（表/链/规则）与 `iptables` 规则的查看与增删；自动识别 **Docker** 与 **Kubernetes / CNI** 托管链并提供只读防误删保护。
  - **Docker 容器防火墙中心（基于官方 `DOCKER-USER` 链）**：按容器自动合并展示宿主机暴露端口，明确提示绕过宿主机 `INPUT` / `firewalld` 的暴露风险，支持一键通过 `DOCKER-USER` 链配置白名单网段限制（自动保留末尾 `RETURN` 规则），并支持一键安装 `systemd` 重启自动持久化服务。
  - **SSH 防锁死保护与 60 秒 Commit-Confirm 自动回滚**：下发前自动保护当前 SSH 管理端口；开启防锁死模式后，每次规则变更或版本切换均在远端启动 60 秒倒计时守护进程，若因误配失联或未在超时前点击确认，远端将自动恢复上一版规则。
  - **类 Git 规则版本管理、漂移检测与安全切换**：快照完整保存多引擎配置（`firewalld`、`nftables`、`iptables`、`DOCKER-USER`），自动检测外部手工改动漂移，提供任意两版本或实时态的逐行 Diff 对比与一键切换回滚（`nftables` 采用按表安全恢复，避免误清 Docker/K8s 规则）。
  - **规则推演模拟器与集群 N×N 端口连通性矩阵**：支持输入源 IP / 目标端口 / 协议按 Linux 真实流向（`Docker DNAT → DOCKER-USER → DOCKER / firewalld / INPUT`）模拟放行或拦截结果，并可一键检测多台集群节点间的两两端口连通性与延迟矩阵。

- **网络诊断与实时抓包工作台（NetDebug · 支持 Linux & macOS）**
  - **Wireshark 级实时抓包与离线 `.pcap`/`.pcapng` 解析**：通过 SSH 流式实时抓包（自动排除当前 SSH 管理流）或上传本地 `.pcap`/`.pcapng` 抓包文件，浏览器内完成 L2–L7 全协议分层解析（**Ethernet / Linux SLL / macOS BSD Loopback / VLAN / ARP / IPv4 / IPv6 / TCP / UDP / ICMP / HTTP / TLS SNI 与握手 / DNS / SIP & SDP（GB28181）**），支持 Wireshark 风格显示过滤、**TCP 流追踪（Follow Stream）**、Hex/ASCII 字节联动高亮、异常包标记与流量统计。
  - **多级零依赖抓包引擎（Linux `AF_PACKET` + macOS `BSD BPF`）**：优先使用宿主机的 `tcpdump` / `dumpcap` / `tshark`，缺失或容器抓包缺少 `nsenter` 时自动启用内嵌纯 Go 静态助手 `webops-nethelper`（按需经 SFTP 自动下发并按 SHA-256 缓存），在 Linux 上基于 **`AF_PACKET` + 原生容器 `SYS_SETNS`**、在 macOS 上基于 **原生 `/dev/bpf`** 直接抓包，零 Python、零额外依赖。
  - **多主机 / 多容器分屏同步抓包**：支持在同一界面并排启动多台服务器或多个 Docker/Podman 容器的实时抓包窗格，高效定位跨节点丢包与协议交互问题。
  - **多协议主动拨测工具箱**：内置 HTTP/HTTPS 全链路耗时瀑布图（`DNS / TCP / TLS / TTFB / Total` 并支持一键复制 `curl`）、TLS 证书链与过期审计、DNS 解析与 `+trace` 递归追踪、SIP / GB28181 信令拨测（支持 `OPTIONS` / `REGISTER` 及 RFC 2617 Digest MD5 认证），以及原始 TCP / UDP / WebSocket 探针。
  - **端口 Socket 观测、并发端口扫描与临时 Echo 监听器**：实时查看全量 TCP/UDP Socket 与 PID/进程映射（Linux `/proc`/`ss` 与 macOS `netstat -anv`）、并发 TCP/UDP 端口扫描与服务 Banner 抓取，以及自动过期的临时 TCP/UDP Echo 端口监听测试。
  - **链路路径诊断、内核协议栈体检与节点带宽压测**：支持 Ping、MTR、Traceroute 与二分法 Path MTU 探测（`DF=1`）；支持 **Linux（`/proc/net/*` + `nf_conntrack` + `sysctl`）与 macOS（`netstat -ibn/-s` + `sysctl`）** 零依赖内核协议栈丢包/溢出/重传告警体检；内置多流节点间 TCP 带宽测速（内嵌 Go 引擎 + `iperf3` 自动降级）。
  - **工具体检与一键安装器**：一键探测远端已装网络工具、root/sudo 状态与包管理器（支持 `apt`、`dnf`、`yum`、`apk`、`zypper`、`pacman` 以及 macOS `brew`）。

- **数据与中间件可视化工作台（零 Go 客户端驱动 · SSH-CLI 编排 + 内置纯 Go SQLite）**
  - **零驱动依赖，支持宿主机、容器、`sudo`/切用户与命令行参数探测**：通过 SSH 复用受管服务器或 **Docker / Podman 容器内**（`docker exec` / `podman exec`）原生命令行工具，管理 **MySQL 5.x/8.x (MariaDB)、StarRocks、PostgreSQL、SQLite、ClickHouse、Redis / Valkey 与 Apache Kafka**；支持 **`sudo` 提权与 OS/容器用户切换**（如 `sudo -u postgres psql` 本地对等认证），以及可视化 **命令行参数配置弹窗**（支持远端 `--help` 自动探测与手工微调）。
  - **内置纯 Go SQLite 引擎**：借助内嵌 `modernc.org/sqlite` 直接读写本地与远端 SQLite 文件（自动处理 WAL 并带并发修改检测），目标主机无需安装 `sqlite3` 命令行也能开箱即用。
  - **透明可定制的一键探测、主机筛选与多版本路径切换**：一键探测宿主机二进制、监听端口与运行中容器（清晰展示 **外部端口 → 内部端口** 映射与命中原因），结果按主机持久化缓存；左侧连接卡片展示所属主机并支持按主机筛选；支持按引擎定制探测规则与多版本客户端路径热切换。
  - **SQL 数据库工作台（MySQL / StarRocks / PostgreSQL / SQLite / ClickHouse）**：对象树支持拖拽表名/字段插入 SQL 编辑器，内置轻量高亮与自动补全、**选中文本局部执行**、多标签页、拖动调节编辑区与结果表比例、**表格单元格与纵向单行视图直接行内编辑更新**、流式导出（**CSV / JSON / JSONL / 分方言 SQL**）、数据与脚本导入（**CSV / JSON / JSONL / `.sql`**）、历史收藏与只读/高危护栏。
  - **Redis 工作台（`redis-cli` / `valkey-cli`）**：单次 SSH 往返批量 `SCAN` 分页浏览（禁用阻塞型 `KEYS *`）、支持 **String / Hash / List / Set / ZSet / Stream** 六种数据结构可视化与表格内联修改、快捷命令台、节点 `INFO` 状态面板以及 CSV/SQL/JSON 导出导入。
  - **Kafka 工作台（`kafka-*.sh` / 可选 `kcat` 加速）**：集群与 Broker 概览、Topic 全生命周期管理（创建、分区/副本/ISR/偏移量详情、扩容分区、动态配置修改、删除）、消费组积压（Lag）观测与 **两步安全 Offset 重置（先 `--dry-run` 预演预览再 `--execute` 执行）**、消息查询与 WebSocket **Live Tail 实时消费**、单条/批量模板发消息以及官方 Producer/Consumer 吞吐与 P50/P95/P99 延迟压测。
  - **凭据零泄露、页面状态保活与一键进入命令行**：所有数据库/Redis/Kafka 密码与 SASL 配置均经 AES-256-GCM 加密，执行时仅通过 `stdin` 注入 `0700` 临时文件并由 `trap` 退出即销毁（绝不暴露于 `ps aux` 或浏览器）；切走菜单或切换连接时完整保留标签页、结果与编辑状态；顶部提供 **「进入命令行」** 按钮，一键在 WebOps 终端中直达免密登录的原生交互命令行环境。

- **批量执行、部署剧本与操作审计**
  - 内置与自定义部署剧本库，支持可配置并发数（`1 ~ 50`）。
  - 执行过程支持实时切换 **Todo 步骤视图**（逐项进度条、完成打勾、点击展开查看单步命令与输出）与 **命令行视图**。
  - 提供独立 **sudo 提权开关**，通过 `stdin` 安全自动注入 `SUDO_ASKPASS` 密码（绝不出现在进程参数中）。
  - 完整记录 SSH 会话、密钥分发、文件传输、批量执行与资产变更的审计日志。

---

## 系统架构

所有 SSH/SFTP 连接均**由部署了 WebOps 后端的控制节点发起**（而非浏览器直连）。浏览器通过 **HTTPS / WSS** 与 WebOps 通信，控制节点负责连接池复用、凭据加解密与协议桥接：

```mermaid
graph TB
    Browser["运维人员浏览器 (React + TypeScript + xterm.js)"]

    subgraph ControlNode["WebOps 单二进制控制节点 (Go, HTTPS/WSS)"]
        API["Gin REST & WebSocket API"]
        Auth["JWT 鉴权 & 审计中间件"]
        Vault["AES-256-GCM 凭据加密保险库"]
        DB[("SQLite WAL (modernc.org/sqlite)")]
        AI["AI 运维引擎 (Ollama / OpenAI 兼容接口)"]

        subgraph Core["核心 SSH / SFTP 引擎"]
            SSHPool["SSH 连接池 (KeepAlive + TOFU)"]
            Term["WebSocket PTY 终端网关"]
            Transfer["断点续传 & 单机中转分发引擎"]
            KeyOps["SSH 公钥分发 & 集群全网互信"]
            Exec["并发步骤追踪批量执行器"]
            Monitor["无 Agent 探针监控调度器"]
            Firewall["网络与多引擎防火墙管理器"]
            NetDebug["网络诊断与实时抓包 (Linux / macOS)"]
            Middleware["数据与中间件工作台 (SSH / 容器 CLI + Go SQLite)"]
        end
    end

    subgraph Cluster["受管 Linux / macOS / GPU 服务器集群 (零 Agent)"]
        N1["Node 1 (中转机 / 目标机)"]
        N2["Node 2 (目标机)"]
        N3["Node N (目标机)"]
    end

    Browser <-->|"HTTPS / WSS"| API
    API --> Auth --> Core & AI
    Core <--> Vault & DB
    SSHPool <-->|"SSH / SFTP"| N1 & N2 & N3
    N1 -.->|"集群内网断点中转推送"| N2 & N3
```

---

## 快速开始

### 1. 本地编译并启动

环境要求：**Go 1.27.5+** 与 **Node.js 20+**。

```bash
make build
./bin/webops --listen :8080 --data-dir ./data
```

随后打开浏览器访问 `https://localhost:8080`（首次访问确认自签证书），在 `/setup` 页面完成管理员初始化即可使用。

### 2. 启动参数与环境变量

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--listen` | `WEBOPS_LISTEN` | `:8080` | HTTP/HTTPS 监听地址 |
| `--data-dir` | `WEBOPS_DATA_DIR` | `./data` | 数据目录（SQLite 数据库、主密钥、TLS 证书、上传暂存） |
| `--tls` | `WEBOPS_TLS` | `true` | 默认开启 HTTPS 并自动生成自签证书（设为 `false` 回退 HTTP） |
| `--tls-cert` | `WEBOPS_TLS_CERT` | *(自动生成)* | 自定义 TLS 证书 PEM 文件路径 |
| `--tls-key` | `WEBOPS_TLS_KEY` | *(自动生成)* | 自定义 TLS 私钥 PEM 文件路径 |
| `--base-path` | `WEBOPS_BASE_PATH` | `""` | 可选：反向代理访问前缀（如 `/webops`），亦支持 `X-Forwarded-Prefix` 自动识别 |
| `--trusted-proxies` | `WEBOPS_TRUSTED_PROXIES` | `""` | 可选：受信任反向代理 IP/CIDR 列表（逗号分隔） |
| `--dev` | — | `false` | 开发模式（不加载内嵌前端静态资源） |
| — | `WEBOPS_MASTER_KEY` | *(自动生成)* | 可选：32 字节十六进制加密保险库主密钥 |

### 3. 全平台交叉编译

```bash
# 编译 Linux (amd64 & arm64)
make build-linux

# 编译 macOS (arm64 & amd64)
make build-macos

# 一次编译全部 4 个跨平台单二进制至 ./bin/
make build-all
```

### 4. Linux 服务器一键安装为 systemd 服务

```bash
make build-linux
sudo ./deploy/install.sh ./bin/webops-linux-amd64
```

脚本会将二进制安装到 `/usr/local/bin/webops`，数据目录设为 `/var/lib/webops`，并自动配置启动 `webops.service`。

### 5. 前后端热重载开发模式

```bash
# 终端 1：启动 Go 后端（HTTP 模式配合 Vite 代理）
make dev-backend

# 终端 2：启动 Vite 前端开发服务
make dev-frontend
```

### 6. 本地 3 节点 Docker 测试集群

```bash
make test-cluster-up
```

将启动 3 台 OpenSSH 测试节点（账号 `root`，密码均为 `webops123`）：
- `node-1`: `127.0.0.1:2221`
- `node-2`: `127.0.0.1:2222`
- `node-3`: `127.0.0.1:2223`

停止并清理测试集群：`make test-cluster-down`。

---

## 测试

```bash
# Go 后端单元测试与 API 集成测试
go test -v ./internal/...

# 前端 TypeScript 类型检查与生产构建
cd web && npm run build
```

---

## 许可证

本项目基于 [MIT 许可证](./LICENSE) 开源。
