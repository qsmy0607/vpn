#!/usr/bin/env bash
# ==============================================================================
# 控制中心 SQLite WAL 数据库与节点配置定时加密备份脚本
# 建议通过 crontab 每日凌晨执行:
#   0 3 * * * /opt/vpn/deploy/backup.sh >> /var/log/vpn-backup.log 2>&1
# ==============================================================================
set -euo pipefail

VPN_DATA_DIR="${VPN_DATA_DIR:-/opt/vpn/data}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/wg-vpn}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
WORK_DIR="$(mktemp -d)"

umask 077
mkdir -p "${BACKUP_ROOT}"

echo "[$(date -Iseconds)] 开始备份 VPN 数据库与主密钥..."

# 使用 SQLite 在线热备份 (安全兼容 WAL 模式，不锁表)
if command -v sqlite3 >/dev/null 2>&1 && [[ -f "${VPN_DATA_DIR}/vpn.sqlite" ]]; then
  sqlite3 "${VPN_DATA_DIR}/vpn.sqlite" ".backup '${WORK_DIR}/vpn.sqlite'"
elif [[ -f "${VPN_DATA_DIR}/vpn.sqlite" ]]; then
  cp -a "${VPN_DATA_DIR}/vpn.sqlite"* "${WORK_DIR}/"
fi

# 备份加密主密钥与若本机存在的 WireGuard 节点配置
[[ -f "${VPN_DATA_DIR}/master.key" ]] && cp -a "${VPN_DATA_DIR}/master.key" "${WORK_DIR}/"
if [[ -d "/etc/wireguard" ]]; then
  mkdir -p "${WORK_DIR}/wireguard"
  cp -a /etc/wireguard/*.conf "${WORK_DIR}/wireguard/" 2>/dev/null || true
fi

ARCHIVE_PATH="${BACKUP_ROOT}/vpn-backup-${TIMESTAMP}.tar.gz"
tar -czf "${ARCHIVE_PATH}" -C "${WORK_DIR}" .
rm -rf "${WORK_DIR}"

# 如果配置了 BACKUP_PASSPHRASE，则进一步使用 OpenSSL AES-256 加密归档包
if [[ -n "${BACKUP_PASSPHRASE:-}" ]]; then
  openssl enc -aes-256-cbc -pbkdf2 -salt \
    -in "${ARCHIVE_PATH}" \
    -out "${ARCHIVE_PATH}.enc" \
    -pass env:BACKUP_PASSPHRASE
  rm -f "${ARCHIVE_PATH}"
  ARCHIVE_PATH="${ARCHIVE_PATH}.enc"
fi

# 清理超过保留天数的历史备份
find "${BACKUP_ROOT}" -type f -name "vpn-backup-*" -mtime +"${RETENTION_DAYS}" -delete

echo "[$(date -Iseconds)] 备份完成: ${ARCHIVE_PATH}"
