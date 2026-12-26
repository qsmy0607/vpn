import fs from 'node:fs';
import path from 'node:path';
import selfsigned from 'selfsigned';
import { APP_CONFIG } from './config.js';

export interface TlsMaterial {
  key: string;
  cert: string;
}

/**
 * Loads existing PEM certificates or generates a local self-signed X.509 TLS certificate
 * so the Admin Console & API run over HTTPS out of the box.
 */
export function loadOrCreateTlsCert(): TlsMaterial {
  fs.mkdirSync(APP_CONFIG.certDir, { recursive: true });
  const keyPath = path.join(APP_CONFIG.certDir, 'server.key');
  const certPath = path.join(APP_CONFIG.certDir, 'server.crt');

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    return {
      key: fs.readFileSync(keyPath, 'utf8'),
      cert: fs.readFileSync(certPath, 'utf8'),
    };
  }

  const attrs = [{ name: 'commonName', value: 'localhost' }];
  const pems = selfsigned.generate(attrs, {
    algorithm: 'sha256',
    days: 825,
    keySize: 2048,
    extensions: [
      {
        name: 'subjectAltName',
        altNames: [
          { type: 2, value: 'localhost' },
          { type: 7, ip: '127.0.0.1' },
        ],
      },
    ],
  });

  fs.writeFileSync(keyPath, pems.private, { mode: 0o600 });
  fs.writeFileSync(certPath, pems.cert, { mode: 0o644 });

  return {
    key: pems.private,
    cert: pems.cert,
  };
}
