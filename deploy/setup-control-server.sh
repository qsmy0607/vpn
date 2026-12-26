#!/usr/bin/env bash
# ==============================================================================
# 管理服务器（网站后台 + API + SQLite 数据库 + Caddy 自动 HTTPS）一键部署脚本
# 在全新 Ubuntu 22.04 / 24.04 服务器上只需运行这一条命令：
#   sudo ADMIN_DOMAIN="admin.vpn.example.com" ADMIN_PASS="你的强密码" bash deploy/setup-control-server.sh
# ==============================================================================
set -euo pipefail

ADMIN_DOMAIN="${ADMIN_DOMAIN:-}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-}"
APP_DIR="/opt/vpn"

if [[ -z "${ADMIN_DOMAIN}" || -z "${ADMIN_PASS}" ]]; then
  echo "用法: sudo ADMIN_DOMAIN='admin.vpn.example.com' ADMIN_PASS='你的管理员密码' bash setup-control-server.sh"
  exit 1
fi

echo "[1/5] 自动安装 Node.js 24、Caddy 与 SQLite..."
apt-get update -y
apt-get install -y curl ca-certificates gnupg sqlite3 debian-keyring debian-archive-keyring apt-transport-https
if ! command -v node >/dev/null 2>&1; then
  curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
  apt-get install -y nodejs
fi
if ! command -v caddy >/dev/null 2>&1; then
  apt-get install -y caddy
fi

echo "[2/5] 构建管理后台与后端服务..."
mkdir -p "${APP_DIR}"
if [[ "$(pwd)" != "${APP_DIR}" ]]; then
  cp -a . "${APP_DIR}/"
fi
cd "${APP_DIR}"
npm install
npm run build

echo "[3/5] 配置 Systemd 后台常驻服务（仅监听 127.0.0.1，数据库不暴露公网）..."
cat >/etc/systemd/system/vpn-server.service <<EOF
[Unit]
Description=WireGuard VPN Control Plane
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
Environment=VPN_BIND_HOST=127.0.0.1
Environment=VPN_HTTPS_PORT=8443
Environment=VPN_ADMIN_USER=${ADMIN_USER}
Environment=VPN_ADMIN_PASS=${ADMIN_PASS}
ExecStart=/usr/bin/node ${APP_DIR}/packages/server/dist/index.js
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now vpn-server

echo "[4/5] 配置 Caddy 自动签发 HTTPS 证书..."
cat >/etc/caddy/Caddyfile <<EOF
${ADMIN_DOMAIN} {
    encode zstd gzip
    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
    }
    reverse_proxy https://127.0.0.1:8443 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}
EOF
systemctl enable caddy
systemctl reload caddy

echo "[5/5] 开启每日凌晨 3 点自动备份..."
chmod +x "${APP_DIR}/deploy/backup.sh"
echo "0 3 * * * root ${APP_DIR}/deploy/backup.sh >> /var/log/vpn-backup.log 2>&1" >/etc/cron.d/wg-vpn-backup

echo "========================================================"
echo "✅ 管理中心一键部署完成！"
echo "管理后台地址: https://${ADMIN_DOMAIN}"
echo "管理员账号:   ${ADMIN_USER}"
echo "========================================================"
