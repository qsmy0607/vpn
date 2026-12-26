import crypto from 'node:crypto';
import { APP_CONFIG } from './config.js';

const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

/**
 * Generates an RFC 7748 clamped Curve25519 keypair 100% compatible with WireGuard.
 */
export function generateWireGuardKeyPair(): { privateKey: string; publicKey: string } {
  const privBytes = crypto.randomBytes(32);
  privBytes[0] &= 248;
  privBytes[31] &= 127;
  privBytes[31] |= 64;

  const privateKeyBase64 = privBytes.toString('base64');
  const publicKeyBase64 = deriveWireGuardPublicKey(privateKeyBase64);
  return {
    privateKey: privateKeyBase64,
    publicKey: publicKeyBase64,
  };
}

export function deriveWireGuardPublicKey(privateKeyBase64: string): string {
  const privBytes = Buffer.from(privateKeyBase64, 'base64');
  if (privBytes.length !== 32) {
    throw new Error('Invalid WireGuard private key length');
  }
  const clamped = Buffer.from(privBytes);
  clamped[0] &= 248;
  clamped[31] &= 127;
  clamped[31] |= 64;

  const keyObj = crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, clamped]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubSpki = crypto.createPublicKey(keyObj).export({ format: 'der', type: 'spki' }) as Buffer;
  return pubSpki.subarray(pubSpki.length - 32).toString('base64');
}

export function isValidWireGuardPublicKey(pubKey: string): boolean {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(pubKey)) {
    return false;
  }
  try {
    return Buffer.from(pubKey, 'base64').length === 32;
  } catch {
    return false;
  }
}

/**
 * Encrypts sensitive secrets (such as WireGuard private keys or TOTP secrets) using AES-256-GCM.
 * Plaintext private keys are NEVER stored on disk or written to logs.
 */
export function encryptSecret(plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', APP_CONFIG.masterKey, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `v1:${iv.toString('base64')}:${authTag.toString('base64')}:${encrypted.toString('base64')}`;
}

export function decryptSecret(payload: string): string {
  const parts = payload.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Unsupported encrypted secret format');
  }
  const iv = Buffer.from(parts[1], 'base64');
  const authTag = Buffer.from(parts[2], 'base64');
  const ciphertext = Buffer.from(parts[3], 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', APP_CONFIG.masterKey, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

/**
 * Password hashing using scrypt + random 16-byte salt.
 */
export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64);
  return `scrypt:${salt.toString('hex')}:${derived.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const [algo, saltHex, hashHex] = storedHash.split(':');
  if (algo !== 'scrypt' || !saltHex || !hashHex) return false;
  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(password, salt, expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

/**
 * Minimal, dependency-free JWT (HS256) implementation with role & revocation version claims.
 */
export interface JwtClaims {
  sub: string;
  role: 'admin' | 'admin_pre2fa' | 'user';
  username: string;
  tokenVersion: number;
  deviceId?: string;
  totpVerified?: boolean;
  iat: number;
  exp: number;
}

export function signJwt(
  claims: Omit<JwtClaims, 'iat' | 'exp'>,
  expiresInSeconds = 12 * 3600
): string {
  const now = Math.floor(Date.now() / 1000);
  const fullClaims: JwtClaims = {
    ...claims,
    iat: now,
    exp: now + expiresInSeconds,
  };
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(fullClaims)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', APP_CONFIG.jwtSecret)
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');
  return `${headerB64}.${payloadB64}.${sig}`;
}

export function verifyJwt(token: string): JwtClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', APP_CONFIG.jwtSecret)
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as JwtClaims;
    const now = Math.floor(Date.now() / 1000);
    if (claims.exp <= now) return null;
    return claims;
  } catch {
    return null;
  }
}

/**
 * RFC 6238 TOTP (Google / Microsoft Authenticator compatible)
 */
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(byteLen = 20): string {
  const bytes = crypto.randomBytes(byteLen);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function decodeBase32(base32: string): Buffer {
  const clean = base32.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpCode(secretBase32: string, timestampMs = Date.now()): string {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1_000_000;
  return code.toString().padStart(6, '0');
}

export function verifyTotpCode(secretBase32: string, code: string, window = 1): boolean {
  const normalized = code.trim();
  if (!/^\d{6}$/.test(normalized)) return false;
  const now = Date.now();
  for (let w = -window; w <= window; w++) {
    const candidate = generateTotpCode(secretBase32, now + w * 30_000);
    if (candidate === normalized) return true;
  }
  return false;
}

/**
 * Redacts sensitive strings & WireGuard PrivateKey fields so secrets NEVER enter plain logs.
 */
const SENSITIVE_KEYS = new Set([
  'privatekey',
  'wgprivatekey',
  'wg_private_key_enc',
  'serverprivatekey',
  'password',
  'newpassword',
  'oldpassword',
  'totpsecret',
  'configtext',
  'qrcodedataurl',
  'agenttoken',
  'authorization',
]);

export function sanitizeForLog(input: unknown): unknown {
  if (typeof input === 'string') {
    return input.replace(/(PrivateKey\s*=\s*)([^\r\n]+)/gi, '$1[REDACTED]');
  }
  if (Array.isArray(input)) {
    return input.map(sanitizeForLog);
  }
  if (input && typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (SENSITIVE_KEYS.has(k.toLowerCase())) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeForLog(v);
      }
    }
    return out;
  }
  return input;
}
