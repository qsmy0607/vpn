import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import QRCode from 'qrcode';
import { z } from 'zod';
import type { AdminAuditLogItem, ConnectionLogItem, UserAccount, UserDevice, VpnNode } from '@vpn/shared';
import { APP_CONFIG } from '../config.js';
import { requireAdminAuth, requireAdminPre2FA } from '../auth-hooks.js';
import {
  allocateInternalAddresses,
  bumpPeerSyncVersion,
  db,
  recordAdminAudit,
  recordConnectionLog,
} from '../db.js';
import {
  decryptSecret,
  encryptSecret,
  generateTotpSecret,
  generateWireGuardKeyPair,
  hashPassword,
  isValidWireGuardPublicKey,
  sha256Hex,
  signJwt,
  verifyPassword,
  verifyTotpCode,
} from '../security.js';
import { buildWireGuardClientConfig, generateConfigQrDataUrl } from '../wg-config.js';

function mapNodeRow(row: Record<string, unknown>): VpnNode {
  return {
    id: String(row.id),
    name: String(row.name),
    region: String(row.region),
    host: String(row.host),
    wgPort: Number(row.wg_port),
    serverPublicKey: String(row.server_public_key),
    onlineStatus: (row.online_status as 'online' | 'offline') || 'offline',
    latencyMs: row.latency_ms === null || row.latency_ms === undefined ? null : Number(row.latency_ms),
    currentLoad: Number(row.current_load || 0),
    activePeers: Number(row.active_peers || 0),
    isMaintenance: Boolean(row.is_maintenance),
    dnsServers: String(row.dns_servers),
    ipv6Supported: Boolean(row.ipv6_supported),
    egressIpv4: row.egress_ipv4 ? String(row.egress_ipv4) : null,
    lastHeartbeatAt: row.last_heartbeat_at ? String(row.last_heartbeat_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapDeviceRow(row: Record<string, unknown>): UserDevice {
  return {
    id: String(row.id),
    userId: String(row.user_id),
    username: row.username ? String(row.username) : undefined,
    deviceName: String(row.device_name),
    platform: String(row.platform),
    deviceFingerprint: String(row.device_fingerprint),
    wgPublicKey: String(row.wg_public_key),
    hasManagedPrivateKey: Boolean(row.wg_private_key_enc),
    assignedIpv4: String(row.assigned_ipv4),
    assignedIpv6: row.assigned_ipv6 ? String(row.assigned_ipv6) : null,
    status: (row.status as 'active' | 'revoked') || 'active',
    lastNodeId: row.last_node_id ? String(row.last_node_id) : null,
    lastNodeName: row.last_node_name ? String(row.last_node_name) : null,
    lastConnectedAt: row.last_connected_at ? String(row.last_connected_at) : null,
    lastSeenAt: row.last_seen_at ? String(row.last_seen_at) : null,
    createdAt: String(row.created_at),
  };
}

export async function registerAdminRoutes(app: FastifyInstance): Promise<void> {
  // 1. Admin Login (Step 1: Password check -> requires 2FA verification or initial 2FA setup)
  app.post('/api/admin/auth/login', async (req, reply) => {
    const schema = z.object({
      username: z.string().min(1),
      password: z.string().min(1),
      totpCode: z.string().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '请输入管理员账号和密码' });
    }

    const admin = db
      .prepare(
        `SELECT id, username, password_hash, totp_secret_enc, totp_enabled, token_version
         FROM admins WHERE username = ?`
      )
      .get(parsed.data.username) as
      | {
          id: string;
          username: string;
          password_hash: string;
          totp_secret_enc: string | null;
          totp_enabled: number;
          token_version: number;
        }
      | undefined;

    if (!admin || !verifyPassword(parsed.data.password, admin.password_hash)) {
      return reply.code(401).send({ error: 'INVALID_CREDENTIALS', message: '账号或密码错误' });
    }

    // If 2FA is already enabled and user submitted totpCode in one step:
    if (admin.totp_enabled && admin.totp_secret_enc && parsed.data.totpCode) {
      const secret = decryptSecret(admin.totp_secret_enc);
      if (!verifyTotpCode(secret, parsed.data.totpCode)) {
        return reply.code(401).send({ error: 'INVALID_2FA_CODE', message: '双因素验证码错误' });
      }
      db.prepare(`UPDATE admins SET last_login_at = ? WHERE id = ?`).run(
        new Date().toISOString(),
        admin.id
      );
      recordAdminAudit({
        adminId: admin.id,
        adminUsername: admin.username,
        action: 'ADMIN_LOGIN',
        targetType: 'admin',
        targetId: admin.id,
        ipAddress: req.ip,
        summary: '管理员通过密码+2FA登录管理后台',
      });
      const token = signJwt({
        sub: admin.id,
        role: 'admin',
        username: admin.username,
        tokenVersion: admin.token_version,
        totpVerified: true,
      });
      return {
        status: 'authenticated',
        token,
        admin: { id: admin.id, username: admin.username, totpEnabled: true },
      };
    }

    // Issue short-lived pre-2FA token (10 minutes)
    const pre2faToken = signJwt(
      {
        sub: admin.id,
        role: 'admin_pre2fa',
        username: admin.username,
        tokenVersion: admin.token_version,
        totpVerified: false,
      },
      600
    );

    return {
      status: admin.totp_enabled ? 'requires_2fa_verify' : 'requires_2fa_setup',
      pre2faToken,
      totpEnabled: Boolean(admin.totp_enabled),
    };
  });

  // 2. Setup TOTP 2FA (generates encrypted secret & QR code for Authenticator app)
  app.post('/api/admin/auth/2fa/setup', { preHandler: [requireAdminPre2FA] }, async (req, reply) => {
    const claims = req.authClaims!;
    const admin = db
      .prepare(`SELECT id, username, totp_enabled FROM admins WHERE id = ?`)
      .get(claims.sub) as { id: string; username: string; totp_enabled: number } | undefined;

    if (!admin) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '管理员不存在' });
    }
    if (admin.totp_enabled && claims.role !== 'admin') {
      return reply.code(400).send({ error: 'ALREADY_ENABLED', message: '双因素认证已启用，请直接输入验证码' });
    }

    const secret = generateTotpSecret();
    const encSecret = encryptSecret(secret);
    db.prepare(`UPDATE admins SET totp_secret_enc = ? WHERE id = ?`).run(encSecret, admin.id);

    const otpauthUrl = `otpauth://totp/WireGuardVPN:${encodeURIComponent(
      admin.username
    )}?secret=${secret}&issuer=WireGuardVPN&algorithm=SHA1&digits=6&period=30`;
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUrl, { width: 240, margin: 2 });

    return {
      secret,
      otpauthUrl,
      qrCodeDataUrl,
    };
  });

  // 3. Verify TOTP 2FA & complete Admin Authentication
  app.post('/api/admin/auth/2fa/verify', { preHandler: [requireAdminPre2FA] }, async (req, reply) => {
    const schema = z.object({ code: z.string().length(6) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '请输入 6 位数字验证码' });
    }

    const claims = req.authClaims!;
    const admin = db
      .prepare(
        `SELECT id, username, totp_secret_enc, totp_enabled, token_version FROM admins WHERE id = ?`
      )
      .get(claims.sub) as
      | {
          id: string;
          username: string;
          totp_secret_enc: string | null;
          totp_enabled: number;
          token_version: number;
        }
      | undefined;

    if (!admin || !admin.totp_secret_enc) {
      return reply.code(400).send({ error: '2FA_NOT_INITIALIZED', message: '请先初始化 2FA 密钥' });
    }

    const secret = decryptSecret(admin.totp_secret_enc);
    if (!verifyTotpCode(secret, parsed.data.code)) {
      return reply.code(401).send({ error: 'INVALID_2FA_CODE', message: '双因素验证码错误或已过期' });
    }

    const firstSetup = !admin.totp_enabled;
    db.prepare(`UPDATE admins SET totp_enabled = 1, last_login_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      admin.id
    );

    recordAdminAudit({
      adminId: admin.id,
      adminUsername: admin.username,
      action: firstSetup ? 'ADMIN_ENABLE_2FA' : 'ADMIN_LOGIN_2FA',
      targetType: 'admin',
      targetId: admin.id,
      ipAddress: req.ip,
      summary: firstSetup ? '管理员首次绑定并启用双因素认证 (2FA)' : '管理员完成双因素认证登录',
    });

    const token = signJwt({
      sub: admin.id,
      role: 'admin',
      username: admin.username,
      tokenVersion: admin.token_version,
      totpVerified: true,
    });

    return {
      status: 'authenticated',
      token,
      admin: { id: admin.id, username: admin.username, totpEnabled: true },
    };
  });

  // 4. Dashboard overview (Strictly Admin Authenticated)
  app.get('/api/admin/dashboard', { preHandler: [requireAdminAuth] }, async () => {
    const nodeStats = db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(CASE WHEN online_status = 'online' THEN 1 ELSE 0 END) AS online,
                SUM(CASE WHEN is_maintenance = 1 THEN 1 ELSE 0 END) AS maintenance
         FROM nodes`
      )
      .get() as { total: number; online: number | null; maintenance: number | null };

    const userStats = db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active
         FROM users`
      )
      .get() as { total: number; active: number | null };

    const deviceStats = db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active
         FROM devices`
      )
      .get() as { total: number; active: number | null };

    return {
      nodes: {
        total: nodeStats.total,
        online: nodeStats.online || 0,
        maintenance: nodeStats.maintenance || 0,
      },
      users: {
        total: userStats.total,
        active: userStats.active || 0,
      },
      devices: {
        total: deviceStats.total,
        active: deviceStats.active || 0,
      },
    };
  });

  // 5. Node Management APIs (All require Administrator Authentication)
  app.get('/api/admin/nodes', { preHandler: [requireAdminAuth] }, async () => {
    const rows = db
      .prepare(`SELECT * FROM nodes ORDER BY region ASC, name ASC`)
      .all() as Array<Record<string, unknown>>;
    return { nodes: rows.map(mapNodeRow) };
  });

  app.post('/api/admin/nodes', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const schema = z.object({
      name: z.string().min(1).max(64),
      region: z.string().min(1).max(32),
      host: z.string().min(1).max(255),
      wgPort: z.number().int().min(1).max(65535).default(51820),
      serverPublicKey: z.string().optional(),
      dnsServers: z.string().default(APP_CONFIG.defaultDns),
      ipv6Supported: z.boolean().default(false),
      egressIpv4: z.string().optional(),
      isMaintenance: z.boolean().default(false),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'VALIDATION_ERROR',
        message: '节点参数不合法',
        details: parsed.error.flatten(),
      });
    }

    const d = parsed.data;
    let pubKey = d.serverPublicKey?.trim();
    let encPrivKey: string | null = null;

    if (pubKey) {
      if (!isValidWireGuardPublicKey(pubKey)) {
        return reply.code(400).send({ error: 'INVALID_PUBLIC_KEY', message: '服务器 WireGuard 公钥格式不正确' });
      }
    } else {
      const kp = generateWireGuardKeyPair();
      pubKey = kp.publicKey;
      encPrivKey = encryptSecret(kp.privateKey);
    }

    const id = `node-${crypto.randomUUID().slice(0, 8)}`;
    const rawAgentToken = `agt_${id}_${crypto.randomBytes(18).toString('hex')}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO nodes
       (id, name, region, host, wg_port, server_public_key, server_private_key_enc,
        agent_token_hash, agent_token_enc, online_status, latency_ms, current_load,
        active_peers, is_maintenance, dns_servers, ipv6_supported, egress_ipv4, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'offline', NULL, 0, 0, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      d.name.trim(),
      d.region.trim(),
      d.host.trim(),
      d.wgPort,
      pubKey,
      encPrivKey,
      sha256Hex(rawAgentToken),
      encryptSecret(rawAgentToken),
      d.isMaintenance ? 1 : 0,
      d.dnsServers.trim(),
      d.ipv6Supported ? 1 : 0,
      d.egressIpv4?.trim() || null,
      now,
      now
    );

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'CREATE_NODE',
      targetType: 'node',
      targetId: id,
      ipAddress: req.ip,
      summary: `添加节点 [${d.region}] ${d.name} (${d.host}:${d.wgPort})`,
    });

    const created = db.prepare(`SELECT * FROM nodes WHERE id = ?`).get(id) as Record<string, unknown>;
    return reply.code(201).send({
      node: mapNodeRow(created),
      agentToken: rawAgentToken,
    });
  });

  app.patch('/api/admin/nodes/:id', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = db.prepare(`SELECT * FROM nodes WHERE id = ?`).get(id) as
      | Record<string, unknown>
      | undefined;
    if (!existing) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '节点不存在' });
    }

    const schema = z.object({
      name: z.string().min(1).max(64).optional(),
      region: z.string().min(1).max(32).optional(),
      host: z.string().min(1).max(255).optional(),
      wgPort: z.number().int().min(1).max(65535).optional(),
      serverPublicKey: z.string().optional(),
      isMaintenance: z.boolean().optional(),
      dnsServers: z.string().optional(),
      ipv6Supported: z.boolean().optional(),
      egressIpv4: z.string().nullable().optional(),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '节点修改参数不合法' });
    }
    const d = parsed.data;
    if (d.serverPublicKey && !isValidWireGuardPublicKey(d.serverPublicKey)) {
      return reply.code(400).send({ error: 'INVALID_PUBLIC_KEY', message: '公钥格式不合法' });
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE nodes
       SET name = ?, region = ?, host = ?, wg_port = ?, server_public_key = ?,
           is_maintenance = ?, dns_servers = ?, ipv6_supported = ?, egress_ipv4 = ?, updated_at = ?
       WHERE id = ?`
    ).run(
      d.name?.trim() ?? String(existing.name),
      d.region?.trim() ?? String(existing.region),
      d.host?.trim() ?? String(existing.host),
      d.wgPort ?? Number(existing.wg_port),
      d.serverPublicKey ?? String(existing.server_public_key),
      d.isMaintenance !== undefined ? (d.isMaintenance ? 1 : 0) : Number(existing.is_maintenance),
      d.dnsServers?.trim() ?? String(existing.dns_servers),
      d.ipv6Supported !== undefined ? (d.ipv6Supported ? 1 : 0) : Number(existing.ipv6_supported),
      d.egressIpv4 !== undefined ? d.egressIpv4 : (existing.egress_ipv4 ? String(existing.egress_ipv4) : null),
      now,
      id
    );

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'UPDATE_NODE',
      targetType: 'node',
      targetId: id,
      ipAddress: req.ip,
      summary: `更新节点 ${d.name ?? existing.name} (维护状态=${
        d.isMaintenance !== undefined ? d.isMaintenance : Boolean(existing.is_maintenance)
      }, 地址=${d.host ?? existing.host})`,
    });

    const updated = db.prepare(`SELECT * FROM nodes WHERE id = ?`).get(id) as Record<string, unknown>;
    return { node: mapNodeRow(updated) };
  });

  app.delete('/api/admin/nodes/:id', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = db.prepare(`SELECT id, name, region FROM nodes WHERE id = ?`).get(id) as
      | { id: string; name: string; region: string }
      | undefined;
    if (!existing) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '节点不存在' });
    }

    db.prepare(`DELETE FROM nodes WHERE id = ?`).run(id);
    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'DELETE_NODE',
      targetType: 'node',
      targetId: id,
      ipAddress: req.ip,
      summary: `删除节点 [${existing.region}] ${existing.name}`,
    });
    return { ok: true };
  });

  app.get(
    '/api/admin/nodes/:id/agent-credentials',
    { preHandler: [requireAdminAuth] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const row = db
        .prepare(
          `SELECT id, name, wg_port, server_public_key, agent_token_enc FROM nodes WHERE id = ?`
        )
        .get(id) as
        | {
            id: string;
            name: string;
            wg_port: number;
            server_public_key: string;
            agent_token_enc: string;
          }
        | undefined;
      if (!row) {
        return reply.code(404).send({ error: 'NOT_FOUND', message: '节点不存在' });
      }
      const claims = req.authClaims!;
      recordAdminAudit({
        adminId: claims.sub,
        adminUsername: claims.username,
        action: 'VIEW_NODE_AGENT_TOKEN',
        targetType: 'node',
        targetId: id,
        ipAddress: req.ip,
        summary: `查看节点 ${row.name} 的同步 Agent 部署凭证`,
      });
      return {
        nodeId: row.id,
        agentToken: decryptSecret(row.agent_token_enc),
        wgPort: row.wg_port,
        serverPublicKey: row.server_public_key,
      };
    }
  );

  // 6. User Management APIs
  app.get('/api/admin/users', { preHandler: [requireAdminAuth] }, async () => {
    const rows = db
      .prepare(
        `SELECT u.*,
                COUNT(d.id) AS device_count,
                SUM(CASE WHEN d.status = 'active' THEN 1 ELSE 0 END) AS active_device_count
         FROM users u
         LEFT JOIN devices d ON d.user_id = u.id
         GROUP BY u.id
         ORDER BY u.created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const users: UserAccount[] = rows.map((r) => ({
      id: String(r.id),
      username: String(r.username),
      displayName: String(r.display_name),
      status: (r.status as 'active' | 'disabled') || 'active',
      remark: String(r.remark || ''),
      deviceCount: Number(r.device_count || 0),
      activeDeviceCount: Number(r.active_device_count || 0),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
    return { users };
  });

  app.post('/api/admin/users', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const schema = z.object({
      username: z
        .string()
        .min(3)
        .max(32)
        .regex(/^[a-zA-Z0-9_.-]+$/),
      displayName: z.string().min(1).max(64).optional(),
      password: z.string().min(6).max(128),
      remark: z.string().max(255).default(''),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'VALIDATION_ERROR',
        message: '用户名需为3-32位字母数字，密码至少6位',
      });
    }

    const d = parsed.data;
    const exists = db
      .prepare(`SELECT id FROM users WHERE username = ?`)
      .get(d.username.trim());
    if (exists) {
      return reply.code(409).send({ error: 'USERNAME_TAKEN', message: '该用户名已存在' });
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO users (id, username, display_name, password_hash, status, token_version, remark, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'active', 1, ?, ?, ?)`
    ).run(
      id,
      d.username.trim(),
      (d.displayName || d.username).trim(),
      hashPassword(d.password),
      d.remark.trim(),
      now,
      now
    );

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'CREATE_USER',
      targetType: 'user',
      targetId: id,
      ipAddress: req.ip,
      summary: `创建用户 ${d.username.trim()}`,
    });

    return reply.code(201).send({
      user: {
        id,
        username: d.username.trim(),
        displayName: (d.displayName || d.username).trim(),
        status: 'active',
        remark: d.remark.trim(),
        deviceCount: 0,
        activeDeviceCount: 0,
        createdAt: now,
        updatedAt: now,
      },
    });
  });

  app.patch('/api/admin/users/:id/status', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const schema = z.object({ status: z.enum(['active', 'disabled']) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '状态参数错误' });
    }

    const user = db.prepare(`SELECT id, username, status FROM users WHERE id = ?`).get(id) as
      | { id: string; username: string; status: string }
      | undefined;
    if (!user) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '用户不存在' });
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE users SET status = ?, token_version = token_version + 1, updated_at = ?,
       remark = CASE WHEN ? = 'active' AND remark = '自助注册 · 待审核' THEN '自助注册' ELSE remark END WHERE id = ?`
    ).run(parsed.data.status, now, parsed.data.status, id);

    const syncVersion = bumpPeerSyncVersion();

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: parsed.data.status === 'disabled' ? 'DISABLE_USER' : 'ENABLE_USER',
      targetType: 'user',
      targetId: id,
      ipAddress: req.ip,
      summary: `${parsed.data.status === 'disabled' ? '禁用' : '启用'}用户 ${user.username} (Peer同步版本 #${syncVersion})`,
    });

    return { ok: true, status: parsed.data.status, syncVersion };
  });

  // Reset user configuration (revokes all devices/keys and invalidates active sessions)
  app.post('/api/admin/users/:id/reset-config', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const schema = z.object({ newPassword: z.string().min(6).max(128).optional() }).optional();
    const parsed = schema.safeParse(req.body);

    const user = db.prepare(`SELECT id, username FROM users WHERE id = ?`).get(id) as
      | { id: string; username: string }
      | undefined;
    if (!user) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '用户不存在' });
    }

    const now = new Date().toISOString();
    if (parsed.success && parsed.data?.newPassword) {
      db.prepare(
        `UPDATE users SET password_hash = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?`
      ).run(hashPassword(parsed.data.newPassword), now, id);
    } else {
      db.prepare(
        `UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?`
      ).run(now, id);
    }

    const activeDevices = db
      .prepare(`SELECT id, device_name, last_node_id FROM devices WHERE user_id = ? AND status = 'active'`)
      .all(id) as Array<{ id: string; device_name: string; last_node_id: string | null }>;

    db.prepare(`UPDATE devices SET status = 'revoked' WHERE user_id = ? AND status = 'active'`).run(id);
    const syncVersion = bumpPeerSyncVersion();

    for (const dev of activeDevices) {
      recordConnectionLog({
        userId: user.id,
        username: user.username,
        deviceId: dev.id,
        deviceName: dev.device_name,
        nodeId: dev.last_node_id,
        nodeName: null,
        action: 'revoked_kick',
        clientIpSummary: '管理员重置用户配置',
      });
    }

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'RESET_USER_CONFIG',
      targetType: 'user',
      targetId: id,
      ipAddress: req.ip,
      summary: `重置用户 ${user.username} 配置，吊销 ${activeDevices.length} 台设备密钥 (同步版本 #${syncVersion})`,
    });

    return { ok: true, revokedDevices: activeDevices.length, syncVersion };
  });

  // 7. Device & WireGuard Configuration / QR Code Management
  app.get('/api/admin/devices', { preHandler: [requireAdminAuth] }, async (req) => {
    const query = req.query as { userId?: string };
    const sql = query.userId
      ? `SELECT d.*, u.username, n.name AS last_node_name
         FROM devices d
         INNER JOIN users u ON u.id = d.user_id
         LEFT JOIN nodes n ON n.id = d.last_node_id
         WHERE d.user_id = ?
         ORDER BY d.created_at DESC`
      : `SELECT d.*, u.username, n.name AS last_node_name
         FROM devices d
         INNER JOIN users u ON u.id = d.user_id
         LEFT JOIN nodes n ON n.id = d.last_node_id
         ORDER BY d.created_at DESC`;

    const rows = (
      query.userId ? db.prepare(sql).all(query.userId) : db.prepare(sql).all()
    ) as Array<Record<string, unknown>>;

    return { devices: rows.map(mapDeviceRow) };
  });

  // Admin creates a new managed device configuration & QR code for a user
  app.post('/api/admin/users/:id/devices', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const { id: userId } = req.params as { id: string };
    const schema = z.object({
      deviceName: z.string().min(1).max(64),
      platform: z.string().default('Windows'),
      nodeId: z.string().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '请输入设备名称' });
    }

    const user = db.prepare(`SELECT id, username, status FROM users WHERE id = ?`).get(userId) as
      | { id: string; username: string; status: string }
      | undefined;
    if (!user) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '用户不存在' });
    }

    const nodeRow = (
      parsed.data.nodeId
        ? db.prepare(`SELECT * FROM nodes WHERE id = ?`).get(parsed.data.nodeId)
        : db.prepare(`SELECT * FROM nodes WHERE is_maintenance = 0 ORDER BY created_at ASC LIMIT 1`).get()
    ) as Record<string, unknown> | undefined;

    if (!nodeRow) {
      return reply.code(400).send({ error: 'NO_AVAILABLE_NODE', message: '当前没有可用节点来生成配置' });
    }

    const kp = generateWireGuardKeyPair();
    const { ipv4, ipv6 } = allocateInternalAddresses();
    const deviceId = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO devices
       (id, user_id, device_name, platform, device_fingerprint, wg_public_key, wg_private_key_enc,
        assigned_ipv4, assigned_ipv6, status, token_version, last_node_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)`
    ).run(
      deviceId,
      userId,
      parsed.data.deviceName.trim(),
      parsed.data.platform.trim(),
      `managed-${crypto.randomUUID().slice(0, 8)}`,
      kp.publicKey,
      encryptSecret(kp.privateKey),
      ipv4,
      ipv6,
      String(nodeRow.id),
      now
    );

    const syncVersion = bumpPeerSyncVersion();

    const cfg = buildWireGuardClientConfig({
      clientPrivateKey: kp.privateKey,
      assignedIpv4: ipv4,
      assignedIpv6: ipv6,
      dnsServers: String(nodeRow.dns_servers),
      serverPublicKey: String(nodeRow.server_public_key),
      host: String(nodeRow.host),
      wgPort: Number(nodeRow.wg_port),
      ipv6Supported: Boolean(nodeRow.ipv6_supported),
    });

    const qrCodeDataUrl = cfg.configText
      ? await generateConfigQrDataUrl(cfg.configText)
      : undefined;

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'GENERATE_DEVICE_CONFIG',
      targetType: 'device',
      targetId: deviceId,
      ipAddress: req.ip,
      summary: `为用户 ${user.username} 生成设备 [${parsed.data.deviceName}] 配置与二维码 (${ipv4}, 同步版本 #${syncVersion})`,
    });

    const createdRow = db
      .prepare(
        `SELECT d.*, u.username, n.name AS last_node_name
         FROM devices d
         INNER JOIN users u ON u.id = d.user_id
         LEFT JOIN nodes n ON n.id = d.last_node_id
         WHERE d.id = ?`
      )
      .get(deviceId) as Record<string, unknown>;

    return reply.code(201).send({
      device: mapDeviceRow(createdRow),
      configBundle: {
        deviceId,
        nodeId: String(nodeRow.id),
        nodeName: String(nodeRow.name),
        region: String(nodeRow.region),
        endpoint: cfg.endpoint,
        assignedIpv4: ipv4,
        assignedIpv6: ipv6,
        dnsServers: String(nodeRow.dns_servers),
        allowedIps: cfg.allowedIps,
        serverPublicKey: String(nodeRow.server_public_key),
        clientPublicKey: kp.publicKey,
        configText: cfg.configText,
        qrCodeDataUrl,
        ipv6Supported: Boolean(nodeRow.ipv6_supported),
        killSwitchRecommended: !nodeRow.ipv6_supported,
      },
    });
  });

  // View / export .conf & QR code for an active managed device
  app.get('/api/admin/devices/:id/config', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { nodeId } = req.query as { nodeId?: string };

    const device = db
      .prepare(
        `SELECT d.*, u.username, u.status AS user_status
         FROM devices d
         INNER JOIN users u ON u.id = d.user_id
         WHERE d.id = ?`
      )
      .get(id) as Record<string, unknown> | undefined;

    if (!device) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '设备不存在' });
    }
    if (device.status !== 'active' || device.user_status !== 'active') {
      return reply.code(403).send({ error: 'DEVICE_REVOKED', message: '已撤销设备或已禁用用户无法导出配置' });
    }
    if (!device.wg_private_key_enc) {
      return reply.code(400).send({
        error: 'CLIENT_LOCAL_KEY',
        message: '该设备私钥由 Windows 客户端本机 DPAPI 托管，服务端不持有私钥，无法导出二维码',
      });
    }

    const nodeRow = (
      nodeId
        ? db.prepare(`SELECT * FROM nodes WHERE id = ?`).get(nodeId)
        : db.prepare(`SELECT * FROM nodes ORDER BY created_at ASC LIMIT 1`).get()
    ) as Record<string, unknown> | undefined;

    if (!nodeRow) {
      return reply.code(400).send({ error: 'NO_NODE', message: '未找到节点' });
    }

    const clientPrivateKey = decryptSecret(String(device.wg_private_key_enc));
    const cfg = buildWireGuardClientConfig({
      clientPrivateKey,
      assignedIpv4: String(device.assigned_ipv4),
      assignedIpv6: device.assigned_ipv6 ? String(device.assigned_ipv6) : null,
      dnsServers: String(nodeRow.dns_servers),
      serverPublicKey: String(nodeRow.server_public_key),
      host: String(nodeRow.host),
      wgPort: Number(nodeRow.wg_port),
      ipv6Supported: Boolean(nodeRow.ipv6_supported),
    });

    const qrCodeDataUrl = cfg.configText
      ? await generateConfigQrDataUrl(cfg.configText)
      : undefined;

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'EXPORT_DEVICE_CONFIG',
      targetType: 'device',
      targetId: id,
      ipAddress: req.ip,
      summary: `查看设备 ${device.device_name} (用户 ${device.username}) 在节点 ${nodeRow.name} 的配置与二维码`,
    });

    return {
      configBundle: {
        deviceId: id,
        nodeId: String(nodeRow.id),
        nodeName: String(nodeRow.name),
        region: String(nodeRow.region),
        endpoint: cfg.endpoint,
        assignedIpv4: String(device.assigned_ipv4),
        assignedIpv6: device.assigned_ipv6 ? String(device.assigned_ipv6) : null,
        dnsServers: String(nodeRow.dns_servers),
        allowedIps: cfg.allowedIps,
        serverPublicKey: String(nodeRow.server_public_key),
        clientPublicKey: String(device.wg_public_key),
        configText: cfg.configText,
        qrCodeDataUrl,
        ipv6Supported: Boolean(nodeRow.ipv6_supported),
        killSwitchRecommended: !nodeRow.ipv6_supported,
      },
    };
  });

  // Immediately revoke a device key & peer across all nodes
  app.post('/api/admin/devices/:id/revoke', { preHandler: [requireAdminAuth] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const device = db
      .prepare(
        `SELECT d.*, u.username
         FROM devices d
         INNER JOIN users u ON u.id = d.user_id
         WHERE d.id = ?`
      )
      .get(id) as Record<string, unknown> | undefined;

    if (!device) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '设备不存在' });
    }

    db.prepare(
      `UPDATE devices SET status = 'revoked', token_version = token_version + 1 WHERE id = ?`
    ).run(id);
    const syncVersion = bumpPeerSyncVersion();

    recordConnectionLog({
      userId: String(device.user_id),
      username: String(device.username),
      deviceId: id,
      deviceName: String(device.device_name),
      nodeId: device.last_node_id ? String(device.last_node_id) : null,
      nodeName: null,
      action: 'revoked_kick',
      clientIpSummary: '管理员后台立即撤销设备密钥',
    });

    const claims = req.authClaims!;
    recordAdminAudit({
      adminId: claims.sub,
      adminUsername: claims.username,
      action: 'REVOKE_DEVICE',
      targetType: 'device',
      targetId: id,
      ipAddress: req.ip,
      summary: `撤销用户 ${device.username} 的设备 [${device.device_name}] (${device.assigned_ipv4}, 同步版本 #${syncVersion})`,
    });

    return { ok: true, syncVersion };
  });

  // 8. Logs APIs
  app.get('/api/admin/logs/connections', { preHandler: [requireAdminAuth] }, async () => {
    const rows = db
      .prepare(`SELECT * FROM connection_logs ORDER BY created_at DESC LIMIT 200`)
      .all() as Array<Record<string, unknown>>;

    const logs: ConnectionLogItem[] = rows.map((r) => ({
      id: String(r.id),
      userId: String(r.user_id),
      username: String(r.username),
      deviceId: String(r.device_id),
      deviceName: String(r.device_name),
      nodeId: r.node_id ? String(r.node_id) : null,
      nodeName: r.node_name ? String(r.node_name) : null,
      action: r.action as ConnectionLogItem['action'],
      clientIpSummary: String(r.client_ip_summary || ''),
      createdAt: String(r.created_at),
    }));
    return { logs };
  });

  app.get('/api/admin/logs/audits', { preHandler: [requireAdminAuth] }, async () => {
    const rows = db
      .prepare(`SELECT * FROM admin_audit_logs ORDER BY created_at DESC LIMIT 200`)
      .all() as Array<Record<string, unknown>>;

    const logs: AdminAuditLogItem[] = rows.map((r) => ({
      id: String(r.id),
      adminId: String(r.admin_id),
      adminUsername: String(r.admin_username),
      action: String(r.action),
      targetType: String(r.target_type),
      targetId: String(r.target_id),
      ipAddress: String(r.ip_address),
      summary: String(r.summary),
      createdAt: String(r.created_at),
    }));
    return { logs };
  });
}
