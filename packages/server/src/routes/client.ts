import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { ClientNodeView, DeviceConfigBundle, UserDevice } from '@vpn/shared';
import { requireClientAuth } from '../auth-hooks.js';
import {
  allocateInternalAddresses,
  bumpPeerSyncVersion,
  db,
  recordConnectionLog,
} from '../db.js';
import {
  decryptSecret,
  encryptSecret,
  generateWireGuardKeyPair,
  hashPassword,
  isValidWireGuardPublicKey,
  signJwt,
  verifyPassword,
} from '../security.js';
import { buildWireGuardClientConfig } from '../wg-config.js';

export async function registerClientRoutes(app: FastifyInstance): Promise<void> {
  const attempts = new Map<string, number>();
  let resetAt = 0;
  let total = 0;
  app.post('/api/client/auth/register', { bodyLimit: 2048 }, async (req, reply) => {
    const now = Date.now();
    if (now >= resetAt) {
      attempts.clear();
      total = 0;
      resetAt = now + 600_000;
    }
    const count = attempts.get(req.ip) ?? 0;
    if (count >= 6 || total >= 200) {
      return reply.header('Retry-After', Math.ceil((resetAt - now) / 1000)).code(429)
        .send({ error: 'RATE_LIMIT', message: '注册请求过多，请稍后再试。' });
    }
    attempts.set(req.ip, count + 1);
    total++;
    const parsed = z.object({
      username: z.string().trim().regex(/^[a-zA-Z0-9_]{4,32}$/),
      password: z.string().min(10).max(128).refine(s => s.trim().length >= 10),
    }).strict().safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({
      error: 'VALIDATION_ERROR', message: '账号限 4–32 位字母、数字或下划线，密码需 10–128 位。'
    });
    const { username, password } = parsed.data;
    const time = new Date(now).toISOString();
    const result = db.prepare(`INSERT INTO users
      (id, username, display_name, password_hash, status, remark, created_at, updated_at)
      VALUES (?, ?, ?, ?, 'disabled', '自助注册 · 待审核', ?, ?) ON CONFLICT(username) DO NOTHING`)
      .run(crypto.randomUUID(), username, username, hashPassword(password), time, time);
    if (!result.changes) return reply.code(409).send({ error: 'USERNAME_TAKEN', message: '该账号已被使用，请更换账号。' });
    return reply.code(201).send({ status: 'pending' });
  });

  // 1. Client Login & Automatic Device Key Registration
  app.post('/api/client/auth/login', async (req, reply) => {
    const schema = z.object({
      username: z.string().min(1),
      password: z.string().min(1),
      deviceName: z.string().min(1).max(64).default('Windows PC'),
      platform: z.string().min(1).max(32).default('Windows'),
      deviceFingerprint: z.string().min(4).max(128),
      wgPublicKey: z.string().optional(),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '登录参数不完整' });
    }
    const d = parsed.data;

    const user = db
      .prepare(
        `SELECT id, username, display_name, password_hash, status, token_version, remark
         FROM users WHERE username = ?`
      )
      .get(d.username.trim()) as
      | {
          id: string;
          username: string;
          display_name: string;
          password_hash: string;
          remark: string;
          status: string;
          token_version: number;
        }
      | undefined;

    if (!user || !verifyPassword(d.password, user.password_hash)) {
      return reply.code(401).send({ error: 'INVALID_CREDENTIALS', message: '用户名或密码错误' });
    }

    if (user.status !== 'active') {
      if (user.remark === '自助注册 · 待审核')
        return reply.code(403).send({ error: 'PENDING_APPROVAL', message: '账号正在等待管理员启用，请稍后登录。' });
      return reply.code(403).send({ error: 'USER_DISABLED', message: '该账号已被管理员禁用' });
    }

    if (d.wgPublicKey && !isValidWireGuardPublicKey(d.wgPublicKey)) {
      return reply.code(400).send({ error: 'INVALID_PUBLIC_KEY', message: '客户端 WireGuard 公钥格式无效' });
    }

    const now = new Date().toISOString();

    // Check if an active device with the same fingerprint already exists for this user
    let device = db
      .prepare(
        `SELECT * FROM devices
         WHERE user_id = ? AND device_fingerprint = ? AND status = 'active'
         LIMIT 1`
      )
      .get(user.id, d.deviceFingerprint) as Record<string, unknown> | undefined;

    let peerChanged = false;

    if (device) {
      if (d.wgPublicKey && d.wgPublicKey !== device.wg_public_key) {
        // Ensure no collision with another device's public key
        const dup = db
          .prepare(`SELECT id FROM devices WHERE wg_public_key = ? AND id != ?`)
          .get(d.wgPublicKey, String(device.id));
        if (dup) {
          return reply.code(409).send({ error: 'DUPLICATE_KEY', message: '客户端公钥冲突，请重新生成密钥' });
        }
        db.prepare(
          `UPDATE devices
           SET wg_public_key = ?, wg_private_key_enc = NULL, device_name = ?, last_seen_at = ?
           WHERE id = ?`
        ).run(d.wgPublicKey, d.deviceName.trim(), now, String(device.id));
        peerChanged = true;
      } else {
        db.prepare(`UPDATE devices SET device_name = ?, last_seen_at = ? WHERE id = ?`).run(
          d.deviceName.trim(),
          now,
          String(device.id)
        );
      }
      device = db.prepare(`SELECT * FROM devices WHERE id = ?`).get(String(device.id)) as Record<
        string,
        unknown
      >;
    } else {
      // Register new independent device entry & internal IP
      let pubKey = d.wgPublicKey;
      let encPrivKey: string | null = null;
      if (!pubKey) {
        const kp = generateWireGuardKeyPair();
        pubKey = kp.publicKey;
        encPrivKey = encryptSecret(kp.privateKey);
      } else {
        // If a previously revoked device had the exact same wgPublicKey, reject reuse to enforce fresh key rotation
        const oldKey = db.prepare(`SELECT id FROM devices WHERE wg_public_key = ?`).get(pubKey);
        if (oldKey) {
          return reply.code(409).send({
            error: 'KEY_ALREADY_USED_OR_REVOKED',
            message: '该设备旧密钥已被撤销，请客户端自动轮换新密钥后重试',
          });
        }
      }

      const { ipv4, ipv6 } = allocateInternalAddresses();
      const deviceId = crypto.randomUUID();
      db.prepare(
        `INSERT INTO devices
         (id, user_id, device_name, platform, device_fingerprint, wg_public_key, wg_private_key_enc,
          assigned_ipv4, assigned_ipv6, status, token_version, last_seen_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)`
      ).run(
        deviceId,
        user.id,
        d.deviceName.trim(),
        d.platform.trim(),
        d.deviceFingerprint,
        pubKey,
        encPrivKey,
        ipv4,
        ipv6,
        now,
        now
      );
      device = db.prepare(`SELECT * FROM devices WHERE id = ?`).get(deviceId) as Record<
        string,
        unknown
      >;
      peerChanged = true;
    }

    if (peerChanged) {
      bumpPeerSyncVersion();
    }

    const token = signJwt(
      {
        sub: user.id,
        role: 'user',
        username: user.username,
        tokenVersion: user.token_version,
        deviceId: String(device.id),
      },
      7 * 24 * 3600
    );

    return {
      token,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.display_name,
      },
      device: {
        id: String(device.id),
        deviceName: String(device.device_name),
        assignedIpv4: String(device.assigned_ipv4),
        assignedIpv6: device.assigned_ipv6 ? String(device.assigned_ipv6) : null,
        wgPublicKey: String(device.wg_public_key),
      },
    };
  });

  // 2. Client Logout
  app.post('/api/client/auth/logout', { preHandler: [requireClientAuth] }, async (req) => {
    const claims = req.authClaims!;
    db.prepare(`UPDATE devices SET last_seen_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      claims.deviceId!
    );
    return { ok: true };
  });

  // 3. Change User Password
  app.post('/api/client/account/password', { preHandler: [requireClientAuth] }, async (req, reply) => {
    const schema = z.object({
      oldPassword: z.string().min(1),
      newPassword: z.string().min(6).max(128),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '新密码长度至少为 6 位' });
    }

    const claims = req.authClaims!;
    const user = db
      .prepare(`SELECT id, username, password_hash, token_version FROM users WHERE id = ?`)
      .get(claims.sub) as
      | { id: string; username: string; password_hash: string; token_version: number }
      | undefined;

    if (!user || !verifyPassword(parsed.data.oldPassword, user.password_hash)) {
      return reply.code(400).send({ error: 'WRONG_PASSWORD', message: '原密码不正确' });
    }

    const nextVersion = user.token_version + 1;
    db.prepare(
      `UPDATE users SET password_hash = ?, token_version = ?, updated_at = ? WHERE id = ?`
    ).run(hashPassword(parsed.data.newPassword), nextVersion, new Date().toISOString(), user.id);

    const freshToken = signJwt(
      {
        sub: user.id,
        role: 'user',
        username: user.username,
        tokenVersion: nextVersion,
        deviceId: claims.deviceId,
      },
      7 * 24 * 3600
    );

    return { ok: true, token: freshToken };
  });

  // 4. Manage User's Logged-in Devices
  app.get('/api/client/devices', { preHandler: [requireClientAuth] }, async (req) => {
    const claims = req.authClaims!;
    const rows = db
      .prepare(
        `SELECT d.*, n.name AS last_node_name
         FROM devices d
         LEFT JOIN nodes n ON n.id = d.last_node_id
         WHERE d.user_id = ? AND d.status = 'active'
         ORDER BY d.created_at DESC`
      )
      .all(claims.sub) as Array<Record<string, unknown>>;

    const devices: Array<UserDevice & { isCurrent: boolean }> = rows.map((r) => ({
      id: String(r.id),
      userId: String(r.user_id),
      deviceName: String(r.device_name),
      platform: String(r.platform),
      deviceFingerprint: String(r.device_fingerprint),
      wgPublicKey: String(r.wg_public_key),
      hasManagedPrivateKey: Boolean(r.wg_private_key_enc),
      assignedIpv4: String(r.assigned_ipv4),
      assignedIpv6: r.assigned_ipv6 ? String(r.assigned_ipv6) : null,
      status: 'active',
      lastNodeId: r.last_node_id ? String(r.last_node_id) : null,
      lastNodeName: r.last_node_name ? String(r.last_node_name) : null,
      lastConnectedAt: r.last_connected_at ? String(r.last_connected_at) : null,
      lastSeenAt: r.last_seen_at ? String(r.last_seen_at) : null,
      createdAt: String(r.created_at),
      isCurrent: String(r.id) === claims.deviceId,
    }));

    return { devices };
  });

  app.post('/api/client/devices/:id/revoke', { preHandler: [requireClientAuth] }, async (req, reply) => {
    const claims = req.authClaims!;
    const { id } = req.params as { id: string };
    const row = db
      .prepare(`SELECT id, device_name FROM devices WHERE id = ? AND user_id = ?`)
      .get(id, claims.sub) as { id: string; device_name: string } | undefined;

    if (!row) {
      return reply.code(404).send({ error: 'NOT_FOUND', message: '未找到该设备' });
    }

    db.prepare(`UPDATE devices SET status = 'revoked', token_version = token_version + 1 WHERE id = ?`).run(
      id
    );
    bumpPeerSyncVersion();

    recordConnectionLog({
      userId: claims.sub,
      username: claims.username,
      deviceId: id,
      deviceName: row.device_name,
      nodeId: null,
      nodeName: null,
      action: 'revoked_kick',
      clientIpSummary: '用户自助下线设备',
    });

    return { ok: true };
  });

  // 5. Fetch Available Regional Nodes
  app.get('/api/client/nodes', { preHandler: [requireClientAuth] }, async (req) => {
    const claims = req.authClaims!;
    db.prepare(`UPDATE devices SET last_seen_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      claims.deviceId!
    );

    const rows = db
      .prepare(`SELECT * FROM nodes ORDER BY region ASC, name ASC`)
      .all() as Array<Record<string, unknown>>;

    const nodes: ClientNodeView[] = rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      region: String(r.region),
      host: String(r.host),
      wgPort: Number(r.wg_port),
      endpoint: `${r.host}:${r.wg_port}`,
      serverPublicKey: String(r.server_public_key),
      onlineStatus: (r.online_status as 'online' | 'offline') || 'offline',
      latencyMs: r.latency_ms === null || r.latency_ms === undefined ? null : Number(r.latency_ms),
      currentLoad: Number(r.current_load || 0),
      isMaintenance: Boolean(r.is_maintenance),
      ipv6Supported: Boolean(r.ipv6_supported),
      egressIpv4: r.egress_ipv4 ? String(r.egress_ipv4) : null,
    }));

    return { nodes };
  });

  // 6. Pull Latest WireGuard Config for Selected Node (Supports Instant Device Revocation Check!)
  app.post('/api/client/config', { preHandler: [requireClientAuth] }, async (req, reply) => {
    const schema = z.object({
      nodeId: z.string().min(1),
      action: z.enum(['connect', 'switch', 'refresh']).default('connect'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '请选择要连接的节点' });
    }

    const claims = req.authClaims!;
    const device = db
      .prepare(`SELECT * FROM devices WHERE id = ? AND user_id = ?`)
      .get(claims.deviceId!, claims.sub) as Record<string, unknown> | undefined;

    if (!device || device.status !== 'active') {
      return reply.code(403).send({
        error: 'DEVICE_REVOKED',
        message: '当前设备配置已被撤销，禁止下发隧道配置',
      });
    }

    const node = db
      .prepare(`SELECT * FROM nodes WHERE id = ?`)
      .get(parsed.data.nodeId) as Record<string, unknown> | undefined;

    if (!node) {
      return reply.code(404).send({ error: 'NODE_NOT_FOUND', message: '所选节点不存在' });
    }
    if (node.is_maintenance) {
      return reply.code(503).send({
        error: 'NODE_IN_MAINTENANCE',
        message: `节点 [${node.name}] 正在维护中，请切换其他地区节点`,
      });
    }

    const managedPrivKey = device.wg_private_key_enc
      ? decryptSecret(String(device.wg_private_key_enc))
      : undefined;

    const built = buildWireGuardClientConfig({
      clientPrivateKey: managedPrivKey,
      assignedIpv4: String(device.assigned_ipv4),
      assignedIpv6: device.assigned_ipv6 ? String(device.assigned_ipv6) : null,
      dnsServers: String(node.dns_servers),
      serverPublicKey: String(node.server_public_key),
      host: String(node.host),
      wgPort: Number(node.wg_port),
      ipv6Supported: Boolean(node.ipv6_supported),
    });

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE devices SET last_node_id = ?, last_connected_at = ?, last_seen_at = ? WHERE id = ?`
    ).run(String(node.id), now, now, String(device.id));

    if (parsed.data.action === 'connect' || parsed.data.action === 'switch') {
      recordConnectionLog({
        userId: claims.sub,
        username: claims.username,
        deviceId: String(device.id),
        deviceName: String(device.device_name),
        nodeId: String(node.id),
        nodeName: String(node.name),
        action: parsed.data.action,
        clientIpSummary: req.ip,
      });
    }

    const configBundle: DeviceConfigBundle = {
      deviceId: String(device.id),
      nodeId: String(node.id),
      nodeName: String(node.name),
      region: String(node.region),
      endpoint: built.endpoint,
      assignedIpv4: String(device.assigned_ipv4),
      assignedIpv6: device.assigned_ipv6 ? String(device.assigned_ipv6) : null,
      dnsServers: String(node.dns_servers),
      allowedIps: built.allowedIps,
      serverPublicKey: String(node.server_public_key),
      clientPublicKey: String(device.wg_public_key),
      configText: built.configText,
      ipv6Supported: Boolean(node.ipv6_supported),
      killSwitchRecommended: !node.ipv6_supported,
    };

    return { config: configBundle };
  });

  // 7. Client Connection Status / Disconnect Event Reporting & Live Session Validation
  app.post('/api/client/events', { preHandler: [requireClientAuth] }, async (req, reply) => {
    const schema = z.object({
      nodeId: z.string().nullable().optional(),
      action: z.enum(['connect', 'disconnect', 'switch', 'heartbeat']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '参数错误' });
    }

    const claims = req.authClaims!;
    const device = db
      .prepare(`SELECT id, device_name FROM devices WHERE id = ?`)
      .get(claims.deviceId!) as { id: string; device_name: string } | undefined;

    if (!device) {
      return reply.code(403).send({ error: 'DEVICE_REVOKED', message: '设备已失效' });
    }

    db.prepare(`UPDATE devices SET last_seen_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      device.id
    );

    if (parsed.data.action !== 'heartbeat') {
      const node = parsed.data.nodeId
        ? (db
            .prepare(`SELECT id, name FROM nodes WHERE id = ?`)
            .get(parsed.data.nodeId) as { id: string; name: string } | undefined)
        : undefined;

      recordConnectionLog({
        userId: claims.sub,
        username: claims.username,
        deviceId: device.id,
        deviceName: device.device_name,
        nodeId: node?.id ?? null,
        nodeName: node?.name ?? null,
        action: parsed.data.action,
        clientIpSummary: req.ip,
      });
    }

    return { ok: true };
  });

  // 8. Egress IP Echo Helper
  app.get('/api/client/egress-check', async (req) => {
    const ip = req.ip;
    const isIpv6 = ip.includes(':') && !ip.startsWith('::ffff:');
    return {
      ip: ip.replace(/^::ffff:/, ''),
      family: isIpv6 ? 'IPv6' : 'IPv4',
      timestamp: new Date().toISOString(),
    };
  });
}
