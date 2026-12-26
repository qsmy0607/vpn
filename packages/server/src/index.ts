import fs from 'node:fs';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import { APP_CONFIG, ROOT_DIR } from './config.js';
import { initDatabase } from './db.js';
import { loadOrCreateTlsCert } from './tls.js';
import { registerAdminRoutes } from './routes/admin.js';
import { registerClientRoutes } from './routes/client.js';
import { registerAgentRoutes, startNodeHealthSweep } from './routes/agent.js';

export interface BuildServerOptions {
  enableHttps?: boolean;
  silentLogger?: boolean;
}

export async function buildServer(opts: BuildServerOptions = {}): Promise<FastifyInstance> {
  initDatabase();

  const useHttps = opts.enableHttps ?? APP_CONFIG.enableHttps;
  const tlsOptions = useHttps ? loadOrCreateTlsCert() : undefined;

  const app = Fastify({
    ...(tlsOptions ? { https: tlsOptions } : {}),
    trustProxy: true,
    logger: opts.silentLogger
      ? false
      : {
          level: 'info',
          // Enforce strict log redaction: WireGuard private keys & credentials NEVER enter logs
          redact: {
            paths: [
              'req.headers.authorization',
              'body.password',
              'body.oldPassword',
              'body.newPassword',
              'body.privateKey',
              'body.wgPrivateKey',
              'res.privateKey',
              'res.configText',
              'res.qrCodeDataUrl',
              '*.privateKey',
              '*.wg_private_key_enc',
              '*.configText',
              '*.qrCodeDataUrl',
              '*.agentToken',
            ],
            censor: '[REDACTED]',
          },
        },
  });

  await app.register(cors, {
    origin: true,
    credentials: true,
  });

  // Security Headers (HSTS & anti-framing for HTTPS Admin Backend)
  app.addHook('onSend', async (_req, reply, payload) => {
    reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    return payload;
  });

  app.get('/api/health', async () => ({
    status: 'ok',
    https: useHttps,
    dbMode: 'sqlite-wal',
    phase: 1,
    timestamp: new Date().toISOString(),
  }));

  await registerAdminRoutes(app);
  await registerClientRoutes(app);
  await registerAgentRoutes(app);

  // Serve built Admin Web SPA over the exact same HTTPS port when built
  const adminDistDir = path.join(ROOT_DIR, 'packages', 'admin-web', 'dist');
  if (fs.existsSync(adminDistDir)) {
    await app.register(fastifyStatic, {
      root: adminDistDir,
      prefix: '/',
    });

    app.setNotFoundHandler(async (req, reply) => {
      if (req.url.startsWith('/api/')) {
        return reply.code(404).send({ error: 'NOT_FOUND', message: 'API 路径不存在' });
      }
      return reply.sendFile('index.html');
    });
  }

  return app;
}

async function main(): Promise<void> {
  const app = await buildServer();
  startNodeHealthSweep();

  const address = await app.listen({
    host: APP_CONFIG.host,
    port: APP_CONFIG.httpsPort,
  });

  console.log(`[VPN Control Plane] Running at ${address} (SQLite WAL: ${APP_CONFIG.dbPath})`);
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('index.ts') || process.argv[1].endsWith('index.js'));

if (isMain) {
  main().catch((err) => {
    console.error('Failed to start VPN server:', err);
    process.exit(1);
  });
}
