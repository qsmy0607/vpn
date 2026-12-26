import { APP_CONFIG } from './config.js';
import { db } from './db.js';
import { decryptSecret } from './security.js';
import { buildServer } from './index.js';
import { startNodeHealthSweep } from './routes/agent.js';
import { WireGuardNodeAgent } from '@vpn/node-agent';

const REGION_LATENCY: Record<string, number> = {
  香港: 31,
  日本: 54,
  新加坡: 69,
  美国: 158,
  欧洲: 192,
};

async function startLocalDemo(): Promise<void> {
  const app = await buildServer({ enableHttps: true });
  startNodeHealthSweep();

  await app.listen({
    host: APP_CONFIG.host,
    port: APP_CONFIG.httpsPort,
  });

  const baseUrl = `https://localhost:${APP_CONFIG.httpsPort}`;
  console.log(`\n========================================================`);
  console.log(`🚀 VPN 控制中心与管理后台已启动: ${baseUrl}`);
  console.log(`🔑 初始管理员账号: ${APP_CONFIG.bootstrapAdminUser} / ${APP_CONFIG.bootstrapAdminPass}`);
  console.log(`👤 默认客户端测试账号: alice / User@123456`);
  console.log(`========================================================\n`);

  // Automatically sync local mock agents with all DB nodes so local testing shows live online nodes
  const agents = new Map<string, WireGuardNodeAgent>();

  const syncLocalAgents = async () => {
    const rows = db
      .prepare(`SELECT id, region, egress_ipv4, agent_token_enc FROM nodes`)
      .all() as Array<{
      id: string;
      region: string;
      egress_ipv4: string | null;
      agent_token_enc: string;
    }>;

    const currentIds = new Set(rows.map((r) => r.id));
    for (const [id, ag] of Array.from(agents.entries())) {
      if (!currentIds.has(id)) {
        ag.stop();
        agents.delete(id);
      }
    }

    for (const row of rows) {
      if (!agents.has(row.id)) {
        const token = decryptSecret(row.agent_token_enc);
        const agent = new WireGuardNodeAgent({
          controlPlaneUrl: baseUrl,
          nodeId: row.id,
          authToken: token,
          wgInterface: 'wg0',
          mode: 'mock',
          allowInsecureTls: true,
          pollIntervalMs: 4000,
          simulatedBaseLatencyMs: REGION_LATENCY[row.region] ?? 80,
          egressIpv4: row.egress_ipv4 ?? undefined,
        });
        agents.set(row.id, agent);
        await agent.start();
        console.log(`[本地模拟节点] 已上线: ${row.id} (${row.region})`);
      }
    }
  };

  await syncLocalAgents();
  setInterval(() => {
    syncLocalAgents().catch(() => {});
  }, 5000);
}

startLocalDemo().catch((err) => {
  console.error('本地演示启动失败:', err);
  process.exit(1);
});
