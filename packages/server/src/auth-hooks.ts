import type { FastifyReply, FastifyRequest } from 'fastify';
import { db } from './db.js';
import { sha256Hex, verifyJwt, type JwtClaims } from './security.js';

declare module 'fastify' {
  interface FastifyRequest {
    authClaims?: JwtClaims;
    authedNodeId?: string;
  }
}

function extractBearerToken(req: FastifyRequest): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  return authHeader.slice('Bearer '.length).trim();
}

/**
 * Requires an authenticated Administrator with 2FA completed.
 */
export async function requireAdminAuth(
  req: FastifyRequest,
  reply: FastifyReply
): Promise<void> {
  const token = extractBearerToken(req);
  if (!token) {
    reply.code(401).send({ error: 'UNAUTHORIZED', message: '需要管理员登录凭证' });
    return;
  }
  const claims = verifyJwt(token);
  if (!claims || claims.role !== 'admin' || !claims.totpVerified) {
    reply.code(401).send({ error: 'ADMIN_2FA_REQUIRED', message: '需要完成管理员双因素认证 (2FA)' });
    return;
  }

  const admin = db
    .prepare(`SELECT id, token_version, totp_enabled FROM admins WHERE id = ?`)
    .get(claims.sub) as
    | { id: string; token_version: number; totp_enabled: number }
    | undefined;

  if (!admin || admin.token_version !== claims.tokenVersion || !admin.totp_enabled) {
    reply.code(401).send({ error: 'SESSION_EXPIRED', message: '管理员会话已失效，请重新登录' });
    return;
  }

  req.authClaims = claims;
}

/**
 * Allows pre-2FA admin token exclusively for initial 2FA setup or 2FA code verification.
 */
export async function requireAdminPre2FA(
  req: FastifyRequest,
  reply: FastifyReply
): Promise<void> {
  const token = extractBearerToken(req);
  if (!token) {
    reply.code(401).send({ error: 'UNAUTHORIZED', message: '缺少认证令牌' });
    return;
  }
  const claims = verifyJwt(token);
  if (!claims || (claims.role !== 'admin_pre2fa' && claims.role !== 'admin')) {
    reply.code(401).send({ error: 'INVALID_TOKEN', message: '认证令牌无效或已过期' });
    return;
  }
  const admin = db
    .prepare(`SELECT id, token_version FROM admins WHERE id = ?`)
    .get(claims.sub) as { id: string; token_version: number } | undefined;

  if (!admin || admin.token_version !== claims.tokenVersion) {
    reply.code(401).send({ error: 'SESSION_EXPIRED', message: '会话已失效' });
    return;
  }
  req.authClaims = claims;
}

/**
 * Requires an active User AND an active (unrevoked) Device.
 * If the user is disabled or the device is revoked by an administrator, immediately rejects with 403.
 */
export async function requireClientAuth(
  req: FastifyRequest,
  reply: FastifyReply
): Promise<void> {
  const token = extractBearerToken(req);
  if (!token) {
    reply.code(401).send({ error: 'UNAUTHORIZED', message: '请先登录客户端' });
    return;
  }
  const claims = verifyJwt(token);
  if (!claims || claims.role !== 'user' || !claims.deviceId) {
    reply.code(401).send({ error: 'INVALID_TOKEN', message: '登录状态已过期，请重新登录' });
    return;
  }

  const user = db
    .prepare(`SELECT id, status, token_version FROM users WHERE id = ?`)
    .get(claims.sub) as
    | { id: string; status: string; token_version: number }
    | undefined;

  if (!user || user.status !== 'active') {
    reply.code(403).send({ error: 'USER_DISABLED', message: '当前账号已被管理员禁用' });
    return;
  }
  if (user.token_version !== claims.tokenVersion) {
    reply.code(401).send({ error: 'USER_SESSION_RESET', message: '账号凭证已重置，请重新登录' });
    return;
  }

  const device = db
    .prepare(`SELECT id, status FROM devices WHERE id = ? AND user_id = ?`)
    .get(claims.deviceId, claims.sub) as { id: string; status: string } | undefined;

  if (!device || device.status !== 'active') {
    reply.code(403).send({ error: 'DEVICE_REVOKED', message: '当前设备配置已被撤销，请重新登录授权' });
    return;
  }

  req.authClaims = claims;
}

/**
 * Authenticates Node Agent synchronization/heartbeat requests.
 * Accepts either:
 * 1) Admin-issued Node Agent Token (Bearer agt_...) matching target nodeId
 * 2) Full Admin JWT (with 2FA verified)
 */
export async function requireNodeOrAdminAuth(
  req: FastifyRequest,
  reply: FastifyReply
): Promise<void> {
  const token = extractBearerToken(req);
  if (!token) {
    reply.code(401).send({ error: 'UNAUTHORIZED', message: '缺少节点或管理员认证凭证' });
    return;
  }

  const params = req.params as { id?: string };
  const nodeId = params.id;

  if (token.startsWith('agt_') && nodeId) {
    const node = db
      .prepare(`SELECT id, agent_token_hash FROM nodes WHERE id = ?`)
      .get(nodeId) as { id: string; agent_token_hash: string } | undefined;

    if (!node || node.agent_token_hash !== sha256Hex(token)) {
      reply.code(401).send({ error: 'INVALID_NODE_TOKEN', message: '节点认证密钥无效' });
      return;
    }
    req.authedNodeId = node.id;
    return;
  }

  // Fallback: verify full Admin JWT
  const claims = verifyJwt(token);
  if (!claims || claims.role !== 'admin' || !claims.totpVerified) {
    reply.code(401).send({ error: 'UNAUTHORIZED', message: '节点 API 需要管理员身份认证或管理员签发的节点凭证' });
    return;
  }
  const admin = db
    .prepare(`SELECT id, token_version, totp_enabled FROM admins WHERE id = ?`)
    .get(claims.sub) as
    | { id: string; token_version: number; totp_enabled: number }
    | undefined;
  if (!admin || admin.token_version !== claims.tokenVersion || !admin.totp_enabled) {
    reply.code(401).send({ error: 'SESSION_EXPIRED', message: '管理员凭证已失效' });
    return;
  }
  req.authClaims = claims;
}
