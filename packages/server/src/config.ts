import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '../../../');
export const DATA_DIR = process.env.VPN_DATA_DIR
  ? path.resolve(process.env.VPN_DATA_DIR)
  : path.join(ROOT_DIR, 'data');

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadOrCreateSecret(filename: string, byteLength = 32): Buffer {
  const filePath = path.join(DATA_DIR, filename);
  if (fs.existsSync(filePath)) {
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    return Buffer.from(raw, 'hex');
  }
  const buf = crypto.randomBytes(byteLength);
  fs.writeFileSync(filePath, buf.toString('hex'), { mode: 0o600 });
  return buf;
}

export const APP_CONFIG = {
  host: process.env.VPN_BIND_HOST || '0.0.0.0',
  httpsPort: Number(process.env.VPN_HTTPS_PORT || 8443),
  enableHttps: process.env.VPN_ENABLE_HTTPS !== 'false',
  dbPath: process.env.VPN_DB_PATH || path.join(DATA_DIR, 'vpn.sqlite'),
  certDir: path.join(DATA_DIR, 'certs'),
  masterKey: process.env.VPN_MASTER_KEY
    ? crypto.createHash('sha256').update(process.env.VPN_MASTER_KEY).digest()
    : loadOrCreateSecret('master.key', 32),
  jwtSecret: process.env.VPN_JWT_SECRET
    ? Buffer.from(process.env.VPN_JWT_SECRET, 'utf8')
    : loadOrCreateSecret('jwt.key', 32),
  vpnSubnetPrefix: '10.66',
  vpnServerGatewayIpv4: '10.66.0.1/16',
  vpnIpv6Prefix: 'fd42:66:66::',
  defaultDns: '1.1.1.1, 8.8.8.8',
  bootstrapAdminUser: process.env.VPN_ADMIN_USER || 'admin',
  bootstrapAdminPass: process.env.VPN_ADMIN_PASS || 'Admin@123456',
  requireAdmin2FA: process.env.VPN_REQUIRE_ADMIN_2FA !== 'false',
};
