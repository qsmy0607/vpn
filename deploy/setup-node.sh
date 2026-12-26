#!/usr/bin/env bash
# ==============================================================================
# 海外地区节点服务器（香港/日本/新加坡/美国/欧洲）全自动一键部署脚本 (Ubuntu 22.04/24.04)
# 用法:
#   sudo VPN_CONTROL_URL="https://admin.你的域名.com" \
#        VPN_NODE_ID="后台复制的节点ID" \
#        VPN_NODE_TOKEN="后台复制的agt_密钥" \
#        bash deploy/setup-node.sh
# ==============================================================================
set -euo pipefail

WG_INTERFACE="${VPN_WG_INTERFACE:-wg0}"
WG_PORT="${VPN_WG_PORT:-51820}"
WG_IPV4_CIDR="${VPN_WG_IPV4_CIDR:-10.66.0.1/16}"
ADMIN_SSH_CIDR="${ADMIN_SSH_CIDR:-}"
APP_DIR="/opt/vpn"

if [[ -z "${VPN_CONTROL_URL:-}" || -z "${VPN_NODE_ID:-}" || -z "${VPN_NODE_TOKEN:-}" ]]; then
  echo "ERROR: 请传入 VPN_CONTROL_URL, VPN_NODE_ID, VPN_NODE_TOKEN"
  exit 1
fi

echo "[1/6] 安装 WireGuard、Node.js 24 与防火墙工具..."
apt-get update -y
apt-get install -y wireguard wireguard-tools iptables ufw curl ca-certificates gnupg
if ! command -v node >/dev/null 2>&1; then
  curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
  apt-get install -y nodejs
fi

echo "[2/6] 部署并编译节点同步服务..."
mkdir -p "${APP_DIR}"
if [[ "$(pwd)" != "${APP_DIR}" ]]; then
  cp -a . "${APP_DIR}/"
fi
cd "${APP_DIR}"
npm install
npm run build --workspace=@vpn/shared
npm run build --workspace=@vpn/node-agent

echo "[3/6] 开启 Linux 内核 IPv4/IPv6 流量转发..."
cat >/etc/sysctl.d/99-wireguard-vpn.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system >/dev/null

echo "[4/6] 生成 WireGuard 节点密钥并启动隧道网卡 ${WG_INTERFACE}..."
umask 077
mkdir -p /etc/wireguard
if [[ ! -f "/etc/wireguard/${WG_INTERFACE}.key" ]]; then
  wg genkey | tee "/etc/wireguard/${WG_INTERFACE}.key" | wg pubkey > "/etc/wireguard/${WG_INTERFACE}.pub"
fi

SERVER_PRIV_KEY="$(cat "/etc/wireguard/${WG_INTERFACE}.key")"
DEFAULT_NIC="$(ip route show default | awk '/default/ {print $5; exit}')"

cat >"/etc/wireguard/${WG_INTERFACE}.conf" <<EOF
[Interface]
Address = ${WG_IPV4_CIDR}
ListenPort = ${WG_PORT}
PrivateKey = ${SERVER_PRIV_KEY}
PostUp = iptables -t nat -A POSTROUTING -s 10.66.0.0/16 -o ${DEFAULT_NIC} -j MASQUERADE; iptables -A FORWARD -i ${WG_INTERFACE} -j ACCEPT; iptables -A FORWARD -o ${WG_INTERFACE} -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s 10.66.0.0/16 -o ${DEFAULT_NIC} -j MASQUERADE; iptables -D FORWARD -i ${WG_INTERFACE} -j ACCEPT; iptables -D FORWARD -o ${WG_INTERFACE} -j ACCEPT
EOF

systemctl enable "wg-quick@${WG_INTERFACE}"
systemctl restart "wg-quick@${WG_INTERFACE}"

echo "[5/6] 配置 UFW 防火墙规则..."
ufw default deny incoming
ufw default allow outgoing
ufw allow "${WG_PORT}/udp" comment "WireGuard VPN UDP"

# 如果当前服务器同时部署了管理后台 (vpn-server / Caddy)，自动放行 80 和 443 端口防止误封
if [[ -f "/etc/systemd/system/vpn-server.service" ]] || systemctl is-active --quiet caddy 2>/dev/null; then
  echo "检测到本机同时运行管理中心，自动在防火墙放行 80/tcp 与 443/tcp..."
  ufw allow 80/tcp comment "Caddy HTTP"
  ufw allow 443/tcp comment "VPN Control Plane HTTPS"
fi

if [[ -n "${ADMIN_SSH_CIDR}" ]]; then
  ufw allow from "${ADMIN_SSH_CIDR}" to any port 22 proto tcp comment "Restricted Admin SSH"
else
  ufw allow 22/tcp
fi
ufw --force enable

echo "[6/6] 启动节点同步守护服务（自动向管理后台上报公钥与公网出口 IP）..."
DETECTED_IPV4="$(curl -4 -fsSL --max-time 5 https://api4.ipify.org || true)"

cat >/etc/wireguard/agent.env <<EOF
VPN_CONTROL_URL=${VPN_CONTROL_URL}
VPN_NODE_ID=${VPN_NODE_ID}
VPN_NODE_TOKEN=${VPN_NODE_TOKEN}
VPN_WG_INTERFACE=${WG_INTERFACE}
VPN_AGENT_MODE=wireguard
VPN_EGRESS_IPV4=${DETECTED_IPV4}
EOF
chmod 600 /etc/wireguard/agent.env

cat >/etc/systemd/system/wg-node-agent.service <<EOF
[Unit]
Description=WireGuard Multi-Node Sync Agent
After=network-online.target wg-quick@${WG_INTERFACE}.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/wireguard/agent.env
WorkingDirectory=${APP_DIR}/packages/node-agent
ExecStart=/usr/bin/node dist/index.js
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wg-node-agent

echo "========================================================"
echo "✅ 节点部署完成并已自动上线！"
echo "节点 ID:      ${VPN_NODE_ID}"
echo "出口 IPv4:    ${DETECTED_IPV4:-自动检测}"
echo "服务器公钥:   $(cat "/etc/wireguard/${WG_INTERFACE}.pub")"
echo "（公钥与在线状态已自动同步至管理后台，无需手动填写）"
echo "========================================================"
