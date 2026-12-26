#!/usr/bin/env bash
set -euo pipefail

ROLE="${APP_ROLE:-server}"

if [[ "${ROLE}" == "server" ]]; then
  echo "[Entrypoint] Starting VPN HTTPS Control Plane & Admin Web..."
  exec node /app/packages/server/dist/index.js
elif [[ "${ROLE}" == "demo" ]]; then
  echo "[Entrypoint] Starting VPN Control Plane with Local Mock Nodes..."
  exec node /app/packages/server/dist/demo.js
elif [[ "${ROLE}" == "agent" ]]; then
  WG_IFACE="${VPN_WG_INTERFACE:-wg0}"
  WG_PORT="${VPN_WG_PORT:-51820}"
  WG_CIDR="${VPN_WG_IPV4_CIDR:-10.66.0.1/16}"

  if [[ "${AUTO_SETUP_WG:-true}" == "true" ]]; then
    umask 077
    mkdir -p /etc/wireguard
    if [[ ! -f "/etc/wireguard/${WG_IFACE}.key" ]]; then
      wg genkey | tee "/etc/wireguard/${WG_IFACE}.key" | wg pubkey > "/etc/wireguard/${WG_IFACE}.pub"
    fi
    if [[ ! -f "/etc/wireguard/${WG_IFACE}.conf" ]]; then
      PRIV_KEY="$(cat "/etc/wireguard/${WG_IFACE}.key")"
      DEF_NIC="$(ip route show default | awk '/default/ {print $5; exit}')"
      cat >"/etc/wireguard/${WG_IFACE}.conf" <<EOF
[Interface]
Address = ${WG_CIDR}
ListenPort = ${WG_PORT}
PrivateKey = ${PRIV_KEY}
PostUp = iptables -t nat -A POSTROUTING -s 10.66.0.0/16 -o ${DEF_NIC} -j MASQUERADE; iptables -A FORWARD -i ${WG_IFACE} -j ACCEPT; iptables -A FORWARD -o ${WG_IFACE} -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s 10.66.0.0/16 -o ${DEF_NIC} -j MASQUERADE; iptables -D FORWARD -i ${WG_IFACE} -j ACCEPT; iptables -D FORWARD -o ${WG_IFACE} -j ACCEPT
EOF
    fi
    wg-quick down "${WG_IFACE}" 2>/dev/null || true
    wg-quick up "${WG_IFACE}"
  fi

  if [[ -z "${VPN_EGRESS_IPV4:-}" ]]; then
    export VPN_EGRESS_IPV4="$(curl -4 -fsSL --max-time 5 https://api4.ipify.org || true)"
  fi

  echo "[Entrypoint] Starting WireGuard Node Sync Agent (${VPN_NODE_ID:-unknown})..."
  exec node /app/packages/node-agent/dist/index.js
else
  exec "$@"
fi
