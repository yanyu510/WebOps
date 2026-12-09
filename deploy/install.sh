#!/usr/bin/env bash
set -euo pipefail

# WebOps Linux One-Click Installer (systemd)
# Usage: sudo ./deploy/install.sh [path-to-webops-binary]

BINARY_SRC="${1:-./bin/webops-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}"
INSTALL_BIN="/usr/local/bin/webops"
DATA_DIR="/var/lib/webops"
LISTEN_ADDR="${WEBOPS_LISTEN:-:8080}"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 或 sudo 运行安装脚本"
  exit 1
fi

if [ ! -f "$BINARY_SRC" ]; then
  if [ -f "./bin/webops" ]; then
    BINARY_SRC="./bin/webops"
  else
    echo "未找到二进制文件: $BINARY_SRC"
    echo "请先执行 'make build-linux' 或传入编译好的二进制路径"
    exit 1
  fi
fi

echo "==> 安装 WebOps 二进制至 $INSTALL_BIN"
install -m 0755 "$BINARY_SRC" "$INSTALL_BIN"

echo "==> 创建数据目录 $DATA_DIR"
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

echo "==> 写入 systemd 服务 /etc/systemd/system/webops.service"
cat >/etc/systemd/system/webops.service <<EOF
[Unit]
Description=WebOps Super-Server & Cluster Management Platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} --listen ${LISTEN_ADDR} --data-dir ${DATA_DIR}
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now webops.service

IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")
PORT="${LISTEN_ADDR##*:}"
echo ""
echo "======================================================"
echo " WebOps 安装并启动成功！(默认已开启自签名 HTTPS)"
echo " 请在浏览器访问： https://${IP}:${PORT}"
echo " 首次打开将自动进入 Web 初始化引导页面。"
echo " 查看服务状态：   systemctl status webops"
echo " 查看实时日志：   journalctl -u webops -f"
echo "======================================================"
