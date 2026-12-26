import https from 'node:https';
import { WireGuardNodeAgent } from './agent.js';

const REGION_LATENCY_MAP: Record<string, number> = {
  香港: 31,
  日本: 54,
  新加坡: 69,
  美国: 158,
  欧洲: 192,
};

interface ClusterNodeDescriptor {
  nodeId: string;
  name: string;
  region: string;
  host: string;
  wgPort: number;
  egressIpv4: string | null;
  agentToken: string;
}

/**
 * Local Multi-Node Mock Cluster Manager:
 * Authenticates via Admin JWT (or node tokens) to run live simulated WireGuard Node Agents
 * for all configured regional nodes (HK, JP, SG, plus any dynamically added nodes).
 */
export async function startMockCluster(params: {
  controlPlaneUrl: string;
  adminJwt: string;
  allowInsecureTls?: boolean;
  pollIntervalMs?: number;
}): Promise<{ stopAll: () => void; agents: Map<string, WireGuardNodeAgent> }> {
  const agents = new Map<string, WireGuardNodeAgent>();
  const allowInsecureTls = params.allowInsecureTls ?? true;
  const pollIntervalMs = params.pollIntervalMs ?? 3000;

  async function refreshClusterNodes(): Promise<void> {
    const res = await fetchAdminClusterConfig(
      params.controlPlaneUrl,
      params.adminJwt,
      allowInsecureTls
    );
    const activeIds = new Set(res.nodes.map((n) => n.nodeId));

    for (const [existingId, agent] of Array.from(agents.entries())) {
      if (!activeIds.has(existingId)) {
        agent.stop();
        agents.delete(existingId);
      }
    }

    for (const n of res.nodes) {
      if (!agents.has(n.nodeId)) {
        const agent = new WireGuardNodeAgent({
          controlPlaneUrl: params.controlPlaneUrl,
          nodeId: n.nodeId,
          authToken: n.agentToken,
          wgInterface: 'wg0',
          mode: 'mock',
          allowInsecureTls,
          pollIntervalMs,
          simulatedBaseLatencyMs: REGION_LATENCY_MAP[n.region] ?? 85,
          egressIpv4: n.egressIpv4 ?? undefined,
        });
        agents.set(n.nodeId, agent);
        await agent.start();
      }
    }
  }

  await refreshClusterNodes();
  const discoveryTimer = setInterval(() => {
    refreshClusterNodes().catch(() => {});
  }, 5000);

  return {
    agents,
    stopAll: () => {
      clearInterval(discoveryTimer);
      for (const a of agents.values()) a.stop();
      agents.clear();
    },
  };
}

function fetchAdminClusterConfig(
  baseUrl: string,
  adminJwt: string,
  allowInsecureTls: boolean
): Promise<{ nodes: ClusterNodeDescriptor[] }> {
  const url = new URL('/api/admin/agent-cluster-config', baseUrl);
  return new Promise((resolve, reject) => {
    const req = https.request(
      url,
      {
        method: 'GET',
        rejectUnauthorized: !allowInsecureTls,
        headers: { Authorization: `Bearer ${adminJwt}` },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.from(c)));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if ((res.statusCode || 500) >= 400) {
            reject(new Error(`Cluster config HTTP ${res.statusCode}: ${text}`));
            return;
          }
          resolve(JSON.parse(text));
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('mock-cluster.ts') || process.argv[1].endsWith('mock-cluster.js'));

if (isMain) {
  const controlPlaneUrl = process.env.VPN_CONTROL_URL || 'https://localhost:8443';
  const adminJwt = process.env.VPN_ADMIN_JWT;
  if (!adminJwt) {
    console.error('Set VPN_ADMIN_JWT to an authenticated 2FA Admin JWT to launch mock cluster.');
    process.exit(1);
  }
  startMockCluster({ controlPlaneUrl, adminJwt, allowInsecureTls: true })
    .then(({ agents }) => {
      console.log(`[MockCluster] Running ${agents.size} simulated regional WireGuard nodes.`);
    })
    .catch((err) => {
      console.error('[MockCluster] Failed:', err);
      process.exit(1);
    });
}
