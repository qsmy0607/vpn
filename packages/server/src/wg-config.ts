import QRCode from 'qrcode';
import type { NodePeerSpec } from '@vpn/shared';
import { db } from './db.js';

export interface BuildClientConfigParams {
  clientPrivateKey?: string;
  assignedIpv4: string;
  assignedIpv6?: string | null;
  dnsServers: string;
  serverPublicKey: string;
  host: string;
  wgPort: number;
  ipv6Supported: boolean;
}

/**
 * Generates a standard WireGuard .conf file in Global IPv4 Mode (AllowedIPs = 0.0.0.0/0).
 * When IPv6 is supported by the node, routes ::/0 through tunnel as well.
 */
export function buildWireGuardClientConfig(params: BuildClientConfigParams): {
  allowedIps: string;
  endpoint: string;
  configText?: string;
} {
  const endpoint = `${params.host}:${params.wgPort}`;
  const allowedIps = params.ipv6Supported ? '0.0.0.0/0, ::/0' : '0.0.0.0/0';
  const addressLine =
    params.ipv6Supported && params.assignedIpv6
      ? `${params.assignedIpv4}, ${params.assignedIpv6}`
      : params.assignedIpv4;

  if (!params.clientPrivateKey) {
    return { allowedIps, endpoint };
  }

  const lines = [
    '[Interface]',
    `PrivateKey = ${params.clientPrivateKey}`,
    `Address = ${addressLine}`,
    `DNS = ${params.dnsServers}`,
    '',
    '[Peer]',
    `PublicKey = ${params.serverPublicKey}`,
    `Endpoint = ${endpoint}`,
    `AllowedIPs = ${allowedIps}`,
    'PersistentKeepalive = 25',
    '',
  ];

  return {
    allowedIps,
    endpoint,
    configText: lines.join('\n'),
  };
}

export async function generateConfigQrDataUrl(configText: string): Promise<string> {
  return QRCode.toDataURL(configText, {
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 320,
  });
}

/**
 * Queries all active peers across active users & active devices.
 * Disabled users and revoked devices are immediately excluded.
 */
export function getActivePeersForNode(ipv6Supported: boolean): NodePeerSpec[] {
  const rows = db
    .prepare(
      `SELECT d.id AS device_id, d.user_id, d.wg_public_key, d.assigned_ipv4, d.assigned_ipv6
       FROM devices d
       INNER JOIN users u ON u.id = d.user_id
       WHERE d.status = 'active' AND u.status = 'active'
       ORDER BY d.created_at ASC`
    )
    .all() as Array<{
    device_id: string;
    user_id: string;
    wg_public_key: string;
    assigned_ipv4: string;
    assigned_ipv6: string | null;
  }>;

  return rows.map((r) => ({
    deviceId: r.device_id,
    userId: r.user_id,
    publicKey: r.wg_public_key,
    allowedIps:
      ipv6Supported && r.assigned_ipv6
        ? `${r.assigned_ipv4}, ${r.assigned_ipv6}`
        : r.assigned_ipv4,
  }));
}
