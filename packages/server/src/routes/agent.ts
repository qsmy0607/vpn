import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { NodeSyncResponse } from '@vpn/shared';
import { APP_CONFIG } from '../config.js';
import { requireAdminAuth, requireNodeOrAdminAuth } from '../auth-hooks.js';
import { db, getPeerSyncVersion } from '../db.js';
import { decryptSecret } from '../security.js';
import { getActivePeersForNode } from '../wg-config.js';

export async function registerAgentRoutes(app: FastifyInstance): Promise<void> {
  // 1. Pull Desired WireGuard Interface & Peer State for a Node
  app.get(
    '/api/agent/nodes/:id/sync',
    { preHandler: [requireNodeOrAdminAuth] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const node = db.prepare(`SELECT * FROM nodes WHERE id = ?`).get(id) as
        | Record<string, unknown>
        | undefined;

      if (!node) {
        return reply.code(404).send({ error: 'NODE_NOT_FOUND', message: '节点不存在' });
      }

      const ipv6Supported = Boolean(node.ipv6_supported);
      const peers = node.is_maintenance ? [] : getActivePeersForNode(ipv6Supported);
      const syncVersion = getPeerSyncVersion();

      const payload: NodeSyncResponse = {
        nodeId: String(node.id),
        name: String(node.name),
        wgPort: Number(node.wg_port),
        interfaceCidr: ipv6Supported
          ? `${APP_CONFIG.vpnServerGatewayIpv4}, ${APP_CONFIG.vpnIpv6Prefix}1/64`
          : APP_CONFIG.vpnServerGatewayIpv4,
        isMaintenance: Boolean(node.is_maintenance),
        syncVersion,
        peers,
      };

      return payload;
    }
  );

  // 2. Node Heartbeat & Live Status Reporting
  app.post(
    '/api/agent/nodes/:id/heartbeat',
    { preHandler: [requireNodeOrAdminAuth] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const schema = z.object({
        latencyMs: z.number().int().min(0).max(10000),
        currentLoad: z.number().int().min(0).max(100),
        activePeers: z.number().int().min(0),
        egressIpv4: z.string().optional(),
        wgPublicKey: z.string().optional(),
      });

      const parsed = schema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'VALIDATION_ERROR', message: '心跳负载格式不合法' });
      }

      const node = db.prepare(`SELECT id, egress_ipv4, server_public_key FROM nodes WHERE id = ?`).get(id) as
        | { id: string; egress_ipv4: string | null; server_public_key: string }
        | undefined;
      if (!node) {
        return reply.code(404).send({ error: 'NODE_NOT_FOUND', message: '节点不存在' });
      }

      const d = parsed.data;
      const now = new Date().toISOString();
      db.prepare(
        `UPDATE nodes
         SET online_status = 'online',
             latency_ms = ?,
             current_load = ?,
             active_peers = ?,
             egress_ipv4 = COALESCE(?, egress_ipv4),
             server_public_key = COALESCE(?, server_public_key),
             last_heartbeat_at = ?,
             updated_at = ?
         WHERE id = ?`
      ).run(
        d.latencyMs,
        d.currentLoad,
        d.activePeers,
        d.egressIpv4 ?? null,
        d.wgPublicKey ?? null,
        now,
        now,
        id
      );

      return {
        ok: true,
        syncVersion: getPeerSyncVersion(),
      };
    }
  );

  // 3. Admin-authenticated cluster credentials list (used to launch multi-node agents cleanly)
  app.get('/api/admin/agent-cluster-config', { preHandler: [requireAdminAuth] }, async () => {
    const rows = db
      .prepare(`SELECT id, name, region, host, wg_port, egress_ipv4, agent_token_enc FROM nodes`)
      .all() as Array<Record<string, unknown>>;

    return {
      nodes: rows.map((r) => ({
        nodeId: String(r.id),
        name: String(r.name),
        region: String(r.region),
        host: String(r.host),
        wgPort: Number(r.wg_port),
        egressIpv4: r.egress_ipv4 ? String(r.egress_ipv4) : null,
        agentToken: decryptSecret(String(r.agent_token_enc)),
      })),
    };
  });
}

/**
 * Periodically marks nodes offline if they haven't sent a heartbeat within 45 seconds.
 */
export function startNodeHealthSweep(): NodeJS.Timeout {
  const timer = setInterval(() => {
    const cutoff = new Date(Date.now() - 45_000).toISOString();
    db.prepare(
      `UPDATE nodes
       SET online_status = 'offline', active_peers = 0
       WHERE online_status = 'online' AND (last_heartbeat_at IS NULL OR last_heartbeat_at < ?)`
    ).run(cutoff);
  }, 15_000);
  timer.unref();
  return timer;
}
