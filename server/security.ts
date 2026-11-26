import net from 'node:net';
import path from 'node:path';
import type { Request, Response, NextFunction } from 'express';

/**
 * Validates outbound URLs against SSRF (blocks loopback, private, link-local,
 * cloud metadata IPs, non-http/https schemes, and credentials in URL).
 */
export function validateSafeExternalUrl(rawUrl: string): { ok: boolean; reason?: string; parsed?: URL } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'Malformed URL' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: `Disallowed URL scheme: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Credentials in URL are prohibited' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '::'
  ) {
    return { ok: false, reason: `Blocked internal/loopback hostname: ${host}` };
  }

  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    const octets = host.split('.').map((n) => Number.parseInt(n, 10));
    const [a, b] = octets;
    if (
      a === 127 ||
      a === 10 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return { ok: false, reason: `Blocked private/loopback/metadata IPv4: ${host}` };
    }
  } else if (ipVersion === 6) {
    const lower = host.toLowerCase();
    if (
      lower === '::1' ||
      lower.startsWith('fe80:') ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('::ffff:127.') ||
      lower.startsWith('::ffff:10.') ||
      lower.startsWith('::ffff:169.254.') ||
      lower.startsWith('::ffff:192.168.')
    ) {
      return { ok: false, reason: `Blocked private/loopback IPv6: ${host}` };
    }
  }

  return { ok: true, parsed };
}

/**
 * Validates that a filesystem path stays strictly inside baseDir.
 */
export function confinePath(baseDir: string, userSubPath: string): { ok: boolean; resolved?: string; reason?: string } {
  if (!userSubPath || userSubPath.includes('\0')) {
    return { ok: false, reason: 'Invalid empty or NUL path' };
  }
  const base = path.resolve(baseDir);
  const resolved = path.resolve(base, userSubPath);
  if (resolved !== base && !resolved.startsWith(base + path.sep)) {
    return { ok: false, reason: 'Path escapes confined workspace directory' };
  }
  return { ok: true, resolved };
}

/**
 * Validates startup executable and arguments to prevent command injection or
 * arbitrary host shell execution.
 */
const SHELL_METACHAR_PATTERN = /[;&|`$<>\\!\n\r]/;
const ALLOWED_EXECUTABLES = new Set([
  './bin/defense-engine',
  './bin/egis-quorum-runner',
  './bin/packet-guard',
  './bin/ids-agent',
  'sandbox-defense-runner',
]);

export function validateStartupCommand(
  executable: string,
  args: string[],
  workingDirectory: string
): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!executable || typeof executable !== 'string') {
    errors.push('Startup executable is required');
  } else {
    if (SHELL_METACHAR_PATTERN.test(executable)) {
      errors.push('Shell metacharacters are forbidden in startup executable');
    }
    if (!ALLOWED_EXECUTABLES.has(executable.trim())) {
      errors.push(
        `Executable "${executable}" is not in the approved sandbox runner allowlist (${Array.from(ALLOWED_EXECUTABLES).join(', ')})`
      );
    }
  }

  if (!Array.isArray(args)) {
    errors.push('Startup arguments must be a structured string array, never a raw shell string');
  } else {
    if (args.length > 16) {
      errors.push('Too many startup arguments (max 16)');
    }
    for (const arg of args) {
      if (typeof arg !== 'string' || SHELL_METACHAR_PATTERN.test(arg) || arg.length > 128) {
        errors.push(`Disallowed startup argument: "${String(arg)}"`);
      }
    }
  }

  if (!workingDirectory || typeof workingDirectory !== 'string') {
    errors.push('Working directory is required');
  } else if (!workingDirectory.startsWith('/workspace/defense/') || workingDirectory.includes('..') || SHELL_METACHAR_PATTERN.test(workingDirectory)) {
    errors.push('Working directory must be confined under /workspace/defense/<name> without traversal');
  }

  return { ok: errors.length === 0, errors };
}

/**
 * DNS Rebinding & Host Header Injection middleware.
 */
export function hostHeaderGuard(req: Request, res: Response, next: NextFunction): void {
  const host = (req.headers.host || '').toLowerCase();
  if (!host) {
    res.status(400).json({ error: 'Missing Host header' });
    return;
  }
  const hostname = host.split(':')[0];
  const allowedEnv = (process.env.BMDDOS_ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const isLocal =
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '[::1]' ||
    hostname === '0.0.0.0';
  const isAiStudioPreview = hostname.endsWith('.run.app');
  const isEnvAllowed = allowedEnv.some((origin) => {
    try {
      return new URL(origin).hostname.toLowerCase() === hostname;
    } catch {
      return origin === hostname;
    }
  });

  if (!isLocal && !isAiStudioPreview && !isEnvAllowed) {
    res.status(403).json({ error: 'Host header rejected (DNS rebinding protection)' });
    return;
  }
  next();
}

/**
 * Origin & CSRF custom-header guard for mutating API routes.
 */
export function csrfAndOriginGuard(req: Request, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string) || req.headers.host || '';
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const targetHost = host.toLowerCase();
      const originHostname = new URL(origin).hostname.toLowerCase();
      const isLoopbackOrigin = originHostname === 'localhost' || originHostname === '127.0.0.1';
      const isPreviewOrigin = originHostname.endsWith('.run.app');
      if (originHost !== targetHost && !isLoopbackOrigin && !isPreviewOrigin) {
        res.status(403).json({ error: 'Cross-origin mutation rejected by Origin allowlist' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Malformed Origin header' });
      return;
    }
  }

  // Require explicit anti-CSRF header on API state-changing calls
  const csrfHeader = req.headers['x-bmddos-csrf'];
  if (csrfHeader !== '1') {
    res.status(403).json({ error: 'Missing required X-BMDDOS-CSRF header' });
    return;
  }

  next();
}

/**
 * In-memory sliding-window rate limiter keyed by IP + route bucket.
 */
export class RateLimiter {
  private hits = new Map<string, number[]>();

  check(key: string, maxHits: number, windowMs: number): { allowed: boolean; remaining: number; retryAfterSec: number } {
    const now = Date.now();
    const cutoff = now - windowMs;
    const arr = (this.hits.get(key) || []).filter((ts) => ts > cutoff);
    if (arr.length >= maxHits) {
      const oldest = arr[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      this.hits.set(key, arr);
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    arr.push(now);
    this.hits.set(key, arr);
    return { allowed: true, remaining: maxHits - arr.length, retryAfterSec: 0 };
  }

  reset(): void {
    this.hits.clear();
  }
}

export function validatePasswordStrength(password: string): { ok: boolean; reason?: string } {
  if (typeof password !== 'string' || password.length < 10) {
    return { ok: false, reason: 'Password must be at least 10 characters long' };
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
    return { ok: false, reason: 'Password must include uppercase, lowercase, and numeric characters' };
  }
  const commonLeaked = ['admin123', 'password123', 'bmddos123', 'ChangeMe123!'];
  if (commonLeaked.includes(password)) {
    return { ok: false, reason: 'Password is on the published/compromised denylist' };
  }
  return { ok: true };
}
