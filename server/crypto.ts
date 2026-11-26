import crypto from 'node:crypto';
import path from 'node:path';
import type { NexusManifest } from '../shared/types';

export interface Ed25519KeyPair {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  fingerprint: string;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function computePublicKeyFingerprint(publicKeyPem: string): string {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const der = keyObj.export({ type: 'spki', format: 'der' });
  return sha256Hex(Buffer.from(der));
}

export function generateEd25519KeyPair(prefix = 'key'): Ed25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const fingerprint = computePublicKeyFingerprint(publicKey);
  const keyId = `${prefix}_${fingerprint.slice(0, 16)}`;
  return {
    keyId,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    fingerprint,
  };
}

export function signPayloadEd25519(payload: string | Buffer, privateKeyPem: string): string {
  const buf = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload;
  const sig = crypto.sign(null, buf, crypto.createPrivateKey(privateKeyPem));
  return sig.toString('hex');
}

export function verifyPayloadEd25519(
  payload: string | Buffer,
  signatureHex: string,
  publicKeyPem: string
): boolean {
  try {
    if (!/^[0-9a-fA-F]+$/.test(signatureHex) || signatureHex.length !== 128) {
      return false;
    }
    const buf = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload;
    const sig = Buffer.from(signatureHex, 'hex');
    return crypto.verify(null, buf, crypto.createPublicKey(publicKeyPem), sig);
  } catch {
    return false;
  }
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$16384$8$1$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const [, nStr, rStr, pStr, salt, expectedHex] = parts;
  const N = Number(nStr);
  const r = Number(rStr);
  const p = Number(pStr);
  if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p)) {
    return false;
  }
  try {
    const derived = crypto.scryptSync(password, salt, 64, { N, r, p });
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function canonicalizeObject(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeObject(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeObject(obj[k])}`).join(',')}}`;
}

export function canonicalManifestBody(manifest: Omit<NexusManifest, 'release_signature'>): string {
  return canonicalizeObject(manifest);
}

export function computeArtifactCid(content: Buffer): string {
  // Deterministic content-addressed CID-like identifier anchored to SHA-256 digest
  return `cidv1-sha256-${sha256Hex(content)}`;
}

export function computeChainHash(prevHash: string, entryUuid: string, category: string, actor: string, payloadJson: string, createdAt: string): string {
  return sha256Hex(`${prevHash}|${entryUuid}|${category}|${actor}|${payloadJson}|${createdAt}`);
}

export function generateSecureToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('hex');
}

export function hmacSha256Hex(secret: string, message: string): string {
  return crypto.createHmac('sha256', secret).update(message).digest('hex');
}

export function safeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

/**
 * Archive integrity & path-traversal / duplicate-entry / bomb guard.
 * Validates archive entry descriptors before unpacking or registering packages.
 */
export interface ArchiveEntryDescriptor {
  path: string;
  uncompressedBytes: number;
  compressedBytes: number;
}

export function validateArchiveEntries(
  entries: ArchiveEntryDescriptor[],
  baseDir: string,
  limits = { maxEntries: 500, maxTotalBytes: 50 * 1024 * 1024, maxCompressionRatio: 50 }
): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (entries.length === 0) {
    errors.push('Archive contains zero entries');
    return { ok: false, errors };
  }
  if (entries.length > limits.maxEntries) {
    errors.push(`Archive entry count ${entries.length} exceeds limit ${limits.maxEntries}`);
  }
  const seen = new Set<string>();
  let totalUncompressed = 0;
  const resolvedBase = path.resolve(baseDir);

  for (const entry of entries) {
    if (!entry.path || entry.path.includes('\0')) {
      errors.push('Archive contains empty or NUL-byte entry path');
      continue;
    }
    if (path.isAbsolute(entry.path) || /^[a-zA-Z]:/.test(entry.path)) {
      errors.push(`Absolute path rejected in archive: ${entry.path}`);
      continue;
    }
    const normalized = path.posix.normalize(entry.path.replace(/\\/g, '/'));
    if (normalized === '..' || normalized.startsWith('../')) {
      errors.push(`Path traversal rejected in archive: ${entry.path}`);
      continue;
    }
    const resolvedTarget = path.resolve(resolvedBase, normalized);
    if (resolvedTarget !== resolvedBase && !resolvedTarget.startsWith(resolvedBase + path.sep)) {
      errors.push(`Resolved archive path escapes target directory: ${entry.path}`);
      continue;
    }
    if (seen.has(normalized)) {
      errors.push(`Duplicate archive entry detected: ${normalized}`);
      continue;
    }
    seen.add(normalized);

    if (entry.uncompressedBytes < 0 || entry.compressedBytes < 0) {
      errors.push(`Negative size rejected for ${normalized}`);
      continue;
    }
    totalUncompressed += entry.uncompressedBytes;
    if (entry.compressedBytes > 0) {
      const ratio = entry.uncompressedBytes / entry.compressedBytes;
      if (ratio > limits.maxCompressionRatio) {
        errors.push(`Potential ZIP bomb detected (${ratio.toFixed(1)}x ratio) on ${normalized}`);
      }
    }
  }

  if (totalUncompressed > limits.maxTotalBytes) {
    errors.push(`Total uncompressed size ${totalUncompressed} exceeds limit ${limits.maxTotalBytes}`);
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Semantic version comparison for downgrade protection.
 * Returns -1 if a < b, 0 if equal, 1 if a > b.
 */
export function compareSemver(a: string, b: string): number {
  const parse = (v: string) =>
    v
      .replace(/^v/, '')
      .split('-')[0]
      .split('.')
      .map((n) => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i++) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

/**
 * Permissive/copyleft OSI licenses that explicitly allow derivative forks.
 */
export const FORK_ALLOWED_LICENSES = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'GPL-3.0-only',
  'GPL-3.0-or-later',
  'LGPL-3.0-only',
  'MPL-2.0',
  'ISC',
  'Unlicense',
]);

export function isLicenseForkAllowed(spdx: string | null | undefined): boolean {
  if (!spdx) return false;
  return FORK_ALLOWED_LICENSES.has(spdx.trim());
}
