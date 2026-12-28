---
title: 快速开始
description: 启动 WebOps 并完成管理员初始化。
---

WebOps 在控制节点上以单个二进制文件运行。浏览器连接 WebOps，控制节点再通过 SSH 访问受管 Linux 与 macOS 主机，因此受管主机无需预装 WebOps Agent。

## 构建并启动

构建需要 Go 1.27.5 或更新版本、Node.js 20 或更新版本及 npm。在克隆的 WebOps 仓库根目录运行：

```sh
make build
./bin/webops --listen :8080 --data-dir ./data
```

也可以从 [GitHub Releases](https://github.com/yanyu510/WebOps/releases) 查看与你的操作系统和架构匹配的发布文件。

## 初始化管理员

1. 打开 [https://localhost:8080](https://localhost:8080)。远程部署时，将 `localhost` 换成控制节点地址。
2. 首次启动默认生成自签 TLS 证书。确认访问的是你的控制节点，再按组织要求信任证书，或用 `--tls-cert` 和 `--tls-key` 配置正式证书。
3. 在初始化向导中创建管理员账号（登录后可在设置中启用 **TOTP 2FA** 或 **Passkey** 登录）。进入 **主机与集群**，添加并测试第一台受管主机。

## 常用启动选项

| 选项 | 用途 |
| --- | --- |
| `--listen` | 设置监听地址，默认 `:8080`。 |
| `--data-dir` | 保存 SQLite 数据库、主密钥、TLS 证书和上传暂存，默认 `./data`。 |
| `--tls-cert`、`--tls-key` | 指定 PEM 格式的 TLS 证书和私钥。 |
| `--base-path` | 可选反向代理子路径前缀（如 `/webops`）；亦支持自动识别 `X-Forwarded-Prefix`。 |
| `--trusted-proxies` | 可选受信任反向代理 IP / CIDR 列表（逗号分隔）。 |

Linux 上也可通过仓库中的 `deploy/install.sh` 安装 systemd 服务。脚本接收与你的服务器架构匹配的 WebOps 二进制文件路径。
