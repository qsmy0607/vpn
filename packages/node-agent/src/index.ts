import { WireGuardNodeAgent } from './agent.js';

export { WireGuardNodeAgent } from './agent.js';
export type { NodeAgentConfig } from './agent.js';
export { startMockCluster } from './mock-cluster.js';

async function main(): Promise<void> {
  const controlPlaneUrl = process.env.VPN_CONTROL_URL || 'https://localhost:8443';
  const nodeId = process.env.VPN_NODE_ID;
  const authToken = process.env.VPN_NODE_TOKEN;
  const wgInterface = process.env.VPN_WG_INTERFACE || 'wg0';
  const mode = (process.env.VPN_AGENT_MODE as 'wireguard' | 'mock') || 'wireguard';
  const allowInsecureTls = process.env.VPN_ALLOW_SELF_SIGNED === 'true';
  const egressIpv4 = process.env.VPN_EGRESS_IPV4 || undefined;

  if (!nodeId || !authToken) {
    console.error('Missing required env vars: VPN_NODE_ID and VPN_NODE_TOKEN');
    process.exit(1);
  }

  const agent = new WireGuardNodeAgent({
    controlPlaneUrl,
    nodeId,
    authToken,
    wgInterface,
    mode,
    allowInsecureTls,
    egressIpv4,
  });

  await agent.start();
  console.log(`[NodeAgent] Started for node ${nodeId} (${mode} mode on ${wgInterface}) -> ${controlPlaneUrl}`);
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('index.ts') || process.argv[1].endsWith('index.js'));

if (isMain) {
  main().catch((err) => {
    console.error('[NodeAgent] Fatal error:', err);
    process.exit(1);
  });
}
