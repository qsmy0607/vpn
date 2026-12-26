# 部署与安全加固运维指南（第一阶段）

本文档说明如何按照第 5 节《安全要求》部署控制中心与多地区 WireGuard 节点服务器。

---

## 1. 安全基线清单对照

| 安全要求 | 实现机制 |
| :--- | :--- |
| **每个用户/设备使用独立密钥** | Windows 客户端每台设备本地生成独立 Curve25519 密钥对并分配唯一 `/32` 内网 IP；后台手动生成配置同样每设备一密钥 |
| **私钥加密存储，绝不写入普通日志** | 服务端仅以 `AES-256-GCM` (`v1:iv:tag:cipher`) 存储托管密钥；Windows 客户端使用系统 `DPAPI` (`CryptProtectData`) 加密；Fastify Pino 全局配置 `redact` 规则拦截私钥与配置文本 |
| **管理后台强制使用 HTTPS** | 服务端默认启用 TLS (`https://localhost:8443`) 并输出 HSTS 响应头；生产环境配合 `deploy/Caddyfile` 自动签发 Let's Encrypt HTTPS 证书 |
| **管理员双因素认证 (2FA)** | 管理员首次登录强制绑定 TOTP 动态口令（兼容 Google / Microsoft Authenticator），未通过 2FA 的令牌无法访问任何节点或用户管理接口 |
| **节点 API 管理员身份认证** | `/api/admin/nodes/*` 全量强制校验管理员 2FA JWT；`/api/agent/nodes/*` 强制校验管理员签发的节点专属凭证或管理员 JWT |
| **数据库不直接暴露公网** | 第一阶段采用本地文件型 **SQLite WAL 模式**，无公网监听端口；配合 Caddy 反代时控制中心仅绑定 `127.0.0.1:8443` |
| **SSH 限制来源地址** | `deploy/setup-node.sh` 通过 `ADMIN_SSH_CIDR` 配置 UFW 防火墙白名单，仅允许堡垒机/固定运维 IP 访问 `22/tcp` |
| **立即撤销用户配置** | 后台禁用用户、重置配置或撤销设备时，`token_version` 与全局 `peer_sync_version` 立即递增：配置拉取接口即时返回 `403 DEVICE_REVOKED`，各节点 Agent 秒级执行 `wg set wg0 peer <pubKey> remove` |
| **定期备份与管理员操作日志** | `deploy/backup.sh` 支持 SQLite WAL 在线热备份与 OpenSSL AES-256 归档加密；所有后台操作均写入 `admin_audit_logs` |

---

## 2. 管理服务器部署步骤

1. 在管理服务器上安装 **Node.js 22.5+ / 24 LTS** 与 **Caddy**。
2. 构建项目：
   ```bash
   npm install
   npm run build
   ```
3. 启动控制中心（仅监听本机回环，交由 Caddy 提供公网 HTTPS）：
   ```bash
   VPN_BIND_HOST=127.0.0.1 VPN_HTTPS_PORT=8443 VPN_ADMIN_USER=admin VPN_ADMIN_PASS='<强密码>' node packages/server/dist/index.js
   ```
4. 配置 `deploy/Caddyfile` 中的域名并重载 Caddy：
   ```bash
   sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
   sudo systemctl reload caddy
   ```
5. 配置每日自动加密备份：
   ```bash
   sudo chmod +x deploy/backup.sh
   echo "0 3 * * * root BACKUP_PASSPHRASE='<备份密码>' /opt/vpn/deploy/backup.sh >> /var/log/vpn-backup.log 2>&1" | sudo tee /etc/cron.d/wg-vpn-backup
   ```

---

## 3. 多地区节点服务器部署与域名切换

1. 在管理后台添加节点（建议使用域名，例如 `hk1.vpn.example.com:51820`、`jp1.vpn.example.com:51820`、`sg1.vpn.example.com:51820`）。
2. 点击节点右侧**钥匙图标**获取 `VPN_NODE_ID` 与 `VPN_NODE_TOKEN`。
3. 在对应地区 Linux 服务器运行 `deploy/setup-node.sh` 完成内核转发、防火墙限制 SSH 来源与 `wg-node-agent` 守护进程启动。
4. **更换节点服务器时**：在新服务器运行初始化脚本后，直接在 DNS 服务商处将 `hk1.vpn.example.com` 的 A 记录指向新服务器公网 IP，Windows 客户端重连或刷新时会自动解析新地址，用户无需修改任何配置。
