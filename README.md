# 自建多节点 WireGuard VPN 系统（第一阶段）

一套完整的自建多节点 WireGuard VPN 系统，包含 **HTTPS 控制中心 API + Web 管理后台 + 多地区节点同步 Agent + Windows 原生客户端 (.NET 8 WPF)**。

## 核心特性（第一阶段）

- **多地区节点管理**：内置香港、日本、新加坡 3 个初始地区节点，支持后台随时扩展美国、欧洲等节点；连接地址优先使用域名，换机只需改 DNS。
- **高安全标准**：
  - **私钥加密与零日志**：服务端采用 `AES-256-GCM` 加密存储，Windows 客户端采用系统 `DPAPI` 本机加密，全局日志拦截器杜绝私钥写入普通日志。
  - **强制 HTTPS 与管理员 2FA**：管理后台与 API 默认启用 HTTPS + HSTS，管理员首次登录强制绑定 TOTP 双因素认证。
  - **节点 API 认证隔离**：所有节点管理接口强制要求管理员 2FA 身份认证。
  - **SQLite WAL 模式**：初期单机轻量部署，零公网数据库端口暴露，后续可平滑升级 PostgreSQL。
  - **秒级撤销**：禁用用户、重置配置或撤销设备后，配置下发接口即时拒绝，在线节点 Agent 自动移除对应 WireGuard Peer。
- **Windows 原生客户端 (.NET 8 WPF)**：
  - 无需手动编辑 `.conf` 或复制订阅链接，登录后一键连接、一键断开、无缝切换地区节点。
  - 支持并发延迟测速、断线提示与自动重连、开机自动启动、已登录设备管理、修改密码。
  - 默认全局 IPv4 模式 (`AllowedIPs = 0.0.0.0/0`)，内置公网 IPv4 出口检测与 **IPv6 防泄漏阻断/告警**。

---

## 目录结构

- [docs/requirements.md](file:///d:/vpn/docs/requirements.md)：第一阶段需求文档
- [docs/deployment-security.md](file:///d:/vpn/docs/deployment-security.md)：生产环境部署、HTTPS、SSH 加固与定时备份指南
- `packages/shared`：共享 TypeScript 类型契约
- `packages/server`：控制中心 HTTPS API 服务（Fastify + SQLite WAL + TOTP 2FA + IPAM）
- `packages/node-agent`：WireGuard 节点守护同步服务（支持 Linux `wg` 命令与本地多节点模拟集群）
- `packages/admin-web`：React + Tailwind 管理后台前端
- `client-windows/VpnClient`：Windows 原生桌面客户端（.NET 8 WPF）
- `deploy/`：Caddy HTTPS 配置、Linux 节点初始化加固脚本与自动备份脚本

---

## 本地快速启动与体验

### 1. 构建并启动 HTTPS 控制中心（含管理后台）

```powershell
cd d:\vpn
npm.cmd install
npm.cmd run build
npm.cmd run dev:server
```

- 管理后台访问地址：`https://localhost:8443`
- 默认初始管理员账号：`admin` / `Admin@123456`（首次登录将引导扫码绑定双因素认证 2FA）
- 默认测试用户账号：`alice` / `User@123456`

### 2. 运行端到端全链路验收测试

```powershell
npm.cmd run test --workspace=@vpn/server
```

### 3. 启动 Windows 原生客户端 (.NET 8 WPF)

```powershell
cd d:\vpn\client-windows\VpnClient
dotnet run -c Release
```
