import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import { APP_CONFIG } from './config.js';
import {
  encryptSecret,
  generateWireGuardKeyPair,
  hashPassword,
  sha256Hex,
} from './security.js';

export const db = new DatabaseSync(APP_CONFIG.dbPath);

export function initDatabase(): void {
  // Enable SQLite WAL mode & strict foreign key constraints
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS system_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS admins (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      totp_secret_enc TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      token_version INTEGER NOT NULL DEFAULT 1,
      last_login_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
      token_version INTEGER NOT NULL DEFAULT 1,
      remark TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS nodes (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      region TEXT NOT NULL,
      host TEXT NOT NULL,
      wg_port INTEGER NOT NULL DEFAULT 51820,
      server_public_key TEXT NOT NULL,
      server_private_key_enc TEXT,
      agent_token_hash TEXT NOT NULL,
      agent_token_enc TEXT NOT NULL,
      online_status TEXT NOT NULL DEFAULT 'offline' CHECK (online_status IN ('online', 'offline')),
      latency_ms INTEGER,
      current_load INTEGER NOT NULL DEFAULT 0,
      active_peers INTEGER NOT NULL DEFAULT 0,
      is_maintenance INTEGER NOT NULL DEFAULT 0,
      dns_servers TEXT NOT NULL DEFAULT '1.1.1.1, 8.8.8.8',
      ipv6_supported INTEGER NOT NULL DEFAULT 0,
      egress_ipv4 TEXT,
      last_heartbeat_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      device_name TEXT NOT NULL,
      platform TEXT NOT NULL DEFAULT 'Windows',
      device_fingerprint TEXT NOT NULL,
      wg_public_key TEXT NOT NULL UNIQUE,
      wg_private_key_enc TEXT,
      assigned_ipv4 TEXT NOT NULL UNIQUE,
      assigned_ipv6 TEXT,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
      token_version INTEGER NOT NULL DEFAULT 1,
      last_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
      last_connected_at TEXT,
      last_seen_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS connection_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      username TEXT NOT NULL,
      device_id TEXT NOT NULL,
      device_name TEXT NOT NULL,
      node_id TEXT,
      node_name TEXT,
      action TEXT NOT NULL,
      client_ip_summary TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS admin_audit_logs (
      id TEXT PRIMARY KEY,
      admin_id TEXT NOT NULL,
      admin_username TEXT NOT NULL,
      action TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      summary TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);
    CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
    CREATE INDEX IF NOT EXISTS idx_conn_logs_created ON connection_logs(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON admin_audit_logs(created_at DESC);
  `);

  const syncMeta = db
    .prepare(`SELECT value FROM system_meta WHERE key = 'peer_sync_version'`)
    .get() as { value: string } | undefined;
  if (!syncMeta) {
    db.prepare(`INSERT INTO system_meta (key, value) VALUES ('peer_sync_version', '1')`).run();
  }

  seedInitialData();
}

export function bumpPeerSyncVersion(): number {
  const row = db
    .prepare(`SELECT value FROM system_meta WHERE key = 'peer_sync_version'`)
    .get() as { value: string } | undefined;
  const next = (row ? Number(row.value) : 0) + 1;
  db.prepare(
    `INSERT INTO system_meta (key, value) VALUES ('peer_sync_version', ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`
  ).run(String(next));
  return next;
}

export function getPeerSyncVersion(): number {
  const row = db
    .prepare(`SELECT value FROM system_meta WHERE key = 'peer_sync_version'`)
    .get() as { value: string } | undefined;
  return row ? Number(row.value) : 1;
}

/**
 * Allocates the next available internal VPN IPv4 (10.66.x.y) and matching ULA IPv6.
 */
export function allocateInternalAddresses(): { ipv4: string; ipv6: string } {
  const rows = db.prepare(`SELECT assigned_ipv4 FROM devices`).all() as Array<{
    assigned_ipv4: string;
  }>;
  const used = new Set(rows.map((r) => r.assigned_ipv4.split('/')[0]));

  for (let third = 0; third <= 254; third++) {
    const startFourth = third === 0 ? 2 : 1; // 10.66.0.1 is server gateway
    for (let fourth = startFourth; fourth <= 254; fourth++) {
      const candidate = `${APP_CONFIG.vpnSubnetPrefix}.${third}.${fourth}`;
      if (!used.has(candidate)) {
        const hexSuffix = ((third << 8) | fourth).toString(16);
        return {
          ipv4: `${candidate}/32`,
          ipv6: `${APP_CONFIG.vpnIpv6Prefix}${hexSuffix}/128`,
        };
      }
    }
  }
  throw new Error('VPN internal IPv4 pool exhausted');
}

export function recordAdminAudit(params: {
  adminId: string;
  adminUsername: string;
  action: string;
  targetType: string;
  targetId: string;
  ipAddress: string;
  summary: string;
}): void {
  db.prepare(
    `INSERT INTO admin_audit_logs
     (id, admin_id, admin_username, action, target_type, target_id, ip_address, summary, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.adminId,
    params.adminUsername,
    params.action,
    params.targetType,
    params.targetId,
    params.ipAddress,
    params.summary,
    new Date().toISOString()
  );
}

export function recordConnectionLog(params: {
  userId: string;
  username: string;
  deviceId: string;
  deviceName: string;
  nodeId: string | null;
  nodeName: string | null;
  action: 'connect' | 'disconnect' | 'switch' | 'revoked_kick';
  clientIpSummary: string;
}): void {
  db.prepare(
    `INSERT INTO connection_logs
     (id, user_id, username, device_id, device_name, node_id, node_name, action, client_ip_summary, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.userId,
    params.username,
    params.deviceId,
    params.deviceName,
    params.nodeId,
    params.nodeName,
    params.action,
    params.clientIpSummary,
    new Date().toISOString()
  );
}

function seedInitialData(): void {
  const now = new Date().toISOString();

  // 1. Seed default bootstrap administrator
  const adminCount = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM admins`).get() as { cnt: number }
  ).cnt;
  if (adminCount === 0) {
    db.prepare(
      `INSERT INTO admins (id, username, password_hash, totp_enabled, token_version, created_at)
       VALUES (?, ?, ?, 0, 1, ?)`
    ).run(
      crypto.randomUUID(),
      APP_CONFIG.bootstrapAdminUser,
      hashPassword(APP_CONFIG.bootstrapAdminPass),
      now
    );
  }

  // 2. Seed initial 3 regional nodes (Hong Kong, Japan, Singapore) for Phase 1
  const nodeCount = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM nodes`).get() as { cnt: number }
  ).cnt;
  if (nodeCount === 0) {
    const initialNodes = [
      {
        id: 'node-hk-01',
        name: '香港 BGP-01',
        region: '香港',
        host: 'hk1.vpn.example.com',
        wgPort: 51820,
        egressIpv4: '203.0.113.11',
        ipv6Supported: 0,
      },
      {
        id: 'node-jp-01',
        name: '日本 东京-01',
        region: '日本',
        host: 'jp1.vpn.example.com',
        wgPort: 51820,
        egressIpv4: '198.51.100.22',
        ipv6Supported: 1,
      },
      {
        id: 'node-sg-01',
        name: '新加坡 直连-01',
        region: '新加坡',
        host: 'sg1.vpn.example.com',
        wgPort: 51820,
        egressIpv4: '192.0.2.33',
        ipv6Supported: 0,
      },
    ];

    const insertNode = db.prepare(
      `INSERT INTO nodes
       (id, name, region, host, wg_port, server_public_key, server_private_key_enc,
        agent_token_hash, agent_token_enc, online_status, latency_ms, current_load,
        active_peers, is_maintenance, dns_servers, ipv6_supported, egress_ipv4, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'offline', NULL, 0, 0, 0, ?, ?, ?, ?, ?)`
    );

    for (const n of initialNodes) {
      const kp = generateWireGuardKeyPair();
      const rawAgentToken = `agt_${n.id}_${crypto.randomBytes(18).toString('hex')}`;
      insertNode.run(
        n.id,
        n.name,
        n.region,
        n.host,
        n.wgPort,
        kp.publicKey,
        encryptSecret(kp.privateKey),
        sha256Hex(rawAgentToken),
        encryptSecret(rawAgentToken),
        APP_CONFIG.defaultDns,
        n.ipv6Supported,
        n.egressIpv4,
        now,
        now
      );
    }
  }

  // 3. Seed one initial test user so Windows client can log in out of the box
  const userCount = (
    db.prepare(`SELECT COUNT(*) AS cnt FROM users`).get() as { cnt: number }
  ).cnt;
  if (userCount === 0) {
    db.prepare(
      `INSERT INTO users (id, username, display_name, password_hash, status, token_version, remark, created_at, updated_at)
       VALUES (?, 'alice', '测试用户 Alice', ?, 'active', 1, '首期默认测试账号', ?, ?)`
    ).run(crypto.randomUUID(), hashPassword('User@123456'), now, now);
  }
}
