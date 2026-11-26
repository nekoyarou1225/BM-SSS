import express, { type Express, type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import {
  appendEvidence,
  backupDatabase,
  listTrustStoreKeys,
  logAuditEvent,
  openDatabase,
  verifyEvidenceChain,
  type DbContext,
} from './db';
import {
  generateSecureToken,
  hashPassword,
  sha256Hex,
  verifyPassword,
  validateArchiveEntries,
} from './crypto';
import {
  csrfAndOriginGuard,
  hostHeaderGuard,
  RateLimiter,
  validatePasswordStrength,
  validateSafeExternalUrl,
} from './security';
import { DefenseRuntimeManager } from './defenseRuntime';
import { LocalP2PNetwork } from './p2pNetwork';
import { NexusService } from './nexusService';
import { ConnectorAndExtensionsService } from './connectorAndExtensions';
import { seedInitialData } from './seed';
import type { BadgeType, CoreRole, ExtensionPermission, NexusCategory } from '../shared/types';
import { NEXUS_CATEGORIES } from '../shared/types';

export interface AppRuntime {
  app: Express;
  ctx: DbContext;
  defense: DefenseRuntimeManager;
  p2p: LocalP2PNetwork;
  nexus: NexusService;
  connector: ConnectorAndExtensionsService;
  shutdown: () => Promise<void>;
}

interface CoreAuthUser {
  id: string;
  username: string;
  role: CoreRole;
  must_change_password: boolean;
}

interface NexusAuthUser {
  id: string;
  handle: string;
  email: string;
  display_name: string;
  role: 'user' | 'developer' | 'moderator';
  developer_mode: boolean;
  email_verified: boolean;
  email_verification_status: string;
}

declare global {
  namespace Express {
    interface Request {
      coreUser?: CoreAuthUser;
      nexusUser?: NexusAuthUser;
    }
  }
}

export async function createBmddosApp(options: { dbPath?: string; storageRoot?: string } = {}): Promise<AppRuntime> {
  const ctx = openDatabase(options.dbPath);
  const p2p = new LocalP2PNetwork(ctx);
  await p2p.start();
  seedInitialData(ctx, p2p);

  const defense = new DefenseRuntimeManager(ctx);
  const nexus = new NexusService(ctx, p2p);
  const connector = new ConnectorAndExtensionsService(ctx, p2p, nexus, options.storageRoot);
  const rateLimiter = new RateLimiter();

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // Baseline security headers (avoid X-Frame-Options to remain compatible with preview iframe)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // Protect all /api/* routes with Host header validation (DNS rebinding guard) and Origin/CSRF checks
  app.use('/api', hostHeaderGuard);
  app.use('/api', csrfAndOriginGuard);

  function paramStr(v: string | string[] | undefined): string {
    return Array.isArray(v) ? String(v[0] ?? '') : String(v ?? '');
  }

  function extractBearer(req: Request, headerName = 'authorization'): string | null {
    const raw = req.headers[headerName];
    if (typeof raw !== 'string') return null;
    if (headerName === 'authorization') {
      const m = raw.match(/^Bearer\s+(.+)$/i);
      return m ? m[1].trim() : null;
    }
    return raw.trim() || null;
  }

  function resolveCoreUser(req: Request): CoreAuthUser | null {
    const token = extractBearer(req, 'authorization');
    if (!token) return null;
    const tokenHash = sha256Hex(token);
    const row = ctx.db
      .prepare(
        `SELECT s.expires_at, s.revoked, u.id, u.username, u.role, u.must_change_password
         FROM core_sessions s JOIN core_users u ON u.id = s.user_id
         WHERE s.token_hash = ?`
      )
      .get(tokenHash) as Record<string, unknown> | undefined;
    if (!row || Boolean(row.revoked)) return null;
    if (new Date(String(row.expires_at)).getTime() < Date.now()) return null;
    return {
      id: String(row.id),
      username: String(row.username),
      role: String(row.role) as CoreRole,
      must_change_password: Boolean(row.must_change_password),
    };
  }

  function resolveNexusUser(req: Request): NexusAuthUser | null {
    const token = extractBearer(req, 'x-nexus-token');
    if (!token) return null;
    const tokenHash = sha256Hex(token);
    const row = ctx.db
      .prepare(
        `SELECT s.expires_at, s.revoked, u.id, u.handle, u.email, u.display_name, u.role, u.developer_mode, u.email_verified, u.email_verification_status
         FROM nexus_sessions s JOIN nexus_users u ON u.id = s.user_id
         WHERE s.token_hash = ?`
      )
      .get(tokenHash) as Record<string, unknown> | undefined;
    if (!row || Boolean(row.revoked)) return null;
    if (new Date(String(row.expires_at)).getTime() < Date.now()) return null;
    return {
      id: String(row.id),
      handle: String(row.handle),
      email: String(row.email),
      display_name: String(row.display_name),
      role: String(row.role) as NexusAuthUser['role'],
      developer_mode: Boolean(row.developer_mode),
      email_verified: Boolean(row.email_verified),
      email_verification_status: String(row.email_verification_status),
    };
  }

  function requireCoreAuth(allowedRoles?: CoreRole[]) {
    return (req: Request, res: Response, next: NextFunction) => {
      const user = resolveCoreUser(req);
      if (!user) {
        res.status(401).json({ error: 'Core authentication required' });
        return;
      }
      if (allowedRoles && !allowedRoles.includes(user.role)) {
        logAuditEvent(ctx, 'CORE', user.username, 'RBAC_DENIED', req.path, 'FORBIDDEN', {
          role: user.role,
          allowedRoles,
        });
        res.status(403).json({ error: `Insufficient Core RBAC role (${user.role}). Required: ${allowedRoles.join(' or ')}` });
        return;
      }
      req.coreUser = user;
      next();
    };
  }

  function requireNexusAuth(requireDev = false) {
    return (req: Request, res: Response, next: NextFunction) => {
      const user = resolveNexusUser(req);
      if (!user) {
        res.status(401).json({ error: 'Nexus account authentication required' });
        return;
      }
      if (requireDev && !user.developer_mode) {
        res.status(403).json({ error: 'Developer mode must be enabled on your Nexus account to perform this action' });
        return;
      }
      req.nexusUser = user;
      next();
    };
  }

  // ==================== SYSTEM HEALTH & BOOTSTRAP STATUS ====================
  app.get('/api/v1/health', (_req, res) => {
    const adminRow = ctx.db.prepare("SELECT COUNT(*) as cnt FROM core_users WHERE role = 'admin'").get() as { cnt: number };
    const envPasscodeSet = Boolean(process.env.BMDDOS_ADMIN_PASSCODE && process.env.BMDDOS_ADMIN_PASSCODE.trim().length > 0);
    res.json({
      ok: true,
      version: '2.0.0',
      admin_initialized: adminRow.cnt > 0 || envPasscodeSet,
      env_passcode_override: envPasscodeSet,
      runtime_capabilities: defense.getEnvironmentCapabilities(),
      p2p_online_peers: p2p.getPeers().filter((p) => p.status === 'ONLINE').length,
      timestamp: new Date().toISOString(),
    });
  });

  // ==================== CORE AUTHENTICATION (FIRST-RUN CLAIM + HARDENED LOGIN) ====================
  app.post('/api/v1/auth/core/bootstrap', (req, res) => {
    const adminCount = (ctx.db.prepare("SELECT COUNT(*) as cnt FROM core_users WHERE role = 'admin'").get() as { cnt: number }).cnt;
    if (adminCount > 0) {
      res.status(409).json({ error: 'Core Admin already initialized. Bootstrap route is permanently locked.' });
      return;
    }

    const username = String(req.body?.username || 'admin').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!/^[a-z0-9_-]{3,32}$/.test(username)) {
      res.status(400).json({ error: 'Username must be 3-32 lowercase alphanumeric characters' });
      return;
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) {
      res.status(400).json({ error: pwCheck.reason });
      return;
    }

    const now = new Date().toISOString();
    const adminId = `cusr_${crypto.randomBytes(6).toString('hex')}`;
    const opId = `cusr_${crypto.randomBytes(6).toString('hex')}`;
    const audId = `cusr_${crypto.randomBytes(6).toString('hex')}`;

    ctx.db
      .prepare(
        `INSERT INTO core_users (id, username, role, password_hash, must_change_password, created_at, updated_at)
         VALUES (?, ?, 'admin', ?, 0, ?, ?)`
      )
      .run(adminId, username, hashPassword(password), now, now);

    // Also create least-privilege operator & auditor accounts with distinct random hashes (admin can reset or provision)
    ctx.db
      .prepare(
        `INSERT INTO core_users (id, username, role, password_hash, must_change_password, created_at, updated_at)
         VALUES (?, 'operator', 'operator', ?, 1, ?, ?), (?, 'auditor', 'auditor', ?, 1, ?, ?)`
      )
      .run(
        opId,
        hashPassword(generateSecureToken(20)),
        now,
        now,
        audId,
        hashPassword(generateSecureToken(20)),
        now,
        now
      );

    // Issue immediate session for the newly claimed Core Admin
    const rawToken = generateSecureToken(32);
    const expiresAt = new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString();
    ctx.db
      .prepare(
        `INSERT INTO core_sessions (token_hash, user_id, role, ip_address, user_agent, expires_at, created_at)
         VALUES (?, ?, 'admin', ?, ?, ?, ?)`
      )
      .run(sha256Hex(rawToken), adminId, req.ip || '127.0.0.1', req.headers['user-agent'] || '', expiresAt, now);

    logAuditEvent(ctx, 'CORE', username, 'CORE_ADMIN_CLAIMED', adminId, 'SUCCESS', {
      note: 'First-run admin account securely initialized with scrypt hash; bootstrap locked.',
    });
    appendEvidence(ctx, 'CORE_AUTH_INITIALIZED', username, { admin_id: adminId, username });

    res.status(201).json({
      token: rawToken,
      expires_at: expiresAt,
      user: { id: adminId, username, role: 'admin', must_change_password: false },
    });
  });

  app.post('/api/v1/auth/core/login', (req, res) => {
    const ip = req.ip || '127.0.0.1';
    const rl = rateLimiter.check(`core_login:${ip}`, 10, 60_000);
    if (!rl.allowed) {
      res.status(429).json({ error: `Too many login attempts. Retry in ${rl.retryAfterSec}s.` });
      return;
    }

    const username = String(req.body?.username || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const envPasscode = process.env.BMDDOS_ADMIN_PASSCODE?.trim();

    let userRow = ctx.db.prepare('SELECT * FROM core_users WHERE username = ?').get(username) as
      | Record<string, unknown>
      | undefined;

    // Support configured env admin passcode override
    if (envPasscode && username === 'admin' && password === envPasscode) {
      if (!userRow) {
        const now = new Date().toISOString();
        const adminId = `cusr_${crypto.randomBytes(6).toString('hex')}`;
        ctx.db
          .prepare(
            `INSERT INTO core_users (id, username, role, password_hash, must_change_password, created_at, updated_at)
             VALUES (?, 'admin', 'admin', ?, 0, ?, ?)`
          )
          .run(adminId, hashPassword(envPasscode), now, now);
        userRow = ctx.db.prepare('SELECT * FROM core_users WHERE id = ?').get(adminId) as Record<string, unknown>;
      }
    }

    if (!userRow) {
      logAuditEvent(ctx, 'CORE', username || 'unknown', 'LOGIN_FAILED', 'core_auth', 'INVALID_USER', {}, ip);
      res.status(401).json({ error: 'Invalid credentials' });
      return;
    }

    if (userRow.locked_until && new Date(String(userRow.locked_until)).getTime() > Date.now()) {
      res.status(423).json({ error: 'Account temporarily locked due to repeated failed attempts' });
      return;
    }

    const envMatch = Boolean(envPasscode && userRow.role === 'admin' && password === envPasscode);
    const hashMatch = verifyPassword(password, String(userRow.password_hash));

    if (!envMatch && !hashMatch) {
      const nextFails = Number(userRow.failed_attempts || 0) + 1;
      const lockedUntil = nextFails >= 5 ? new Date(Date.now() + 5 * 60 * 1000).toISOString() : null;
      ctx.db
        .prepare('UPDATE core_users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?')
        .run(nextFails, lockedUntil, new Date().toISOString(), String(userRow.id));
      logAuditEvent(ctx, 'CORE', username, 'LOGIN_FAILED', String(userRow.id), lockedUntil ? 'LOCKED' : 'BAD_PASSWORD', {
        attempts: nextFails,
      }, ip);
      res.status(401).json({ error: lockedUntil ? 'Account locked for 5 minutes after 5 failed attempts' : 'Invalid credentials' });
      return;
    }

    // Reset lockout counters and rotate fresh session token (prevents session fixation)
    ctx.db
      .prepare('UPDATE core_users SET failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?')
      .run(new Date().toISOString(), String(userRow.id));

    const rawToken = generateSecureToken(32);
    const expiresAt = new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString();
    ctx.db
      .prepare(
        `INSERT INTO core_sessions (token_hash, user_id, role, ip_address, user_agent, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        sha256Hex(rawToken),
        String(userRow.id),
        String(userRow.role),
        ip,
        req.headers['user-agent'] || '',
        expiresAt,
        new Date().toISOString()
      );

    logAuditEvent(ctx, 'CORE', username, 'LOGIN_SUCCESS', String(userRow.id), 'SUCCESS', { role: userRow.role }, ip);

    res.json({
      token: rawToken,
      expires_at: expiresAt,
      user: {
        id: String(userRow.id),
        username: String(userRow.username),
        role: String(userRow.role),
        must_change_password: Boolean(userRow.must_change_password),
      },
    });
  });

  app.post('/api/v1/auth/core/logout', requireCoreAuth(), (req, res) => {
    const token = extractBearer(req, 'authorization');
    if (token) {
      ctx.db.prepare('UPDATE core_sessions SET revoked = 1 WHERE token_hash = ?').run(sha256Hex(token));
    }
    logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'LOGOUT', req.coreUser!.id, 'SUCCESS', {});
    res.json({ ok: true });
  });

  app.post('/api/v1/auth/core/change-password', requireCoreAuth(), (req, res) => {
    const currentPassword = String(req.body?.current_password || '');
    const newPassword = String(req.body?.new_password || '');
    const pwCheck = validatePasswordStrength(newPassword);
    if (!pwCheck.ok) {
      res.status(400).json({ error: pwCheck.reason });
      return;
    }
    const row = ctx.db.prepare('SELECT password_hash FROM core_users WHERE id = ?').get(req.coreUser!.id) as { password_hash: string };
    if (!verifyPassword(currentPassword, row.password_hash)) {
      res.status(401).json({ error: 'Current password is incorrect' });
      return;
    }
    ctx.db
      .prepare('UPDATE core_users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?')
      .run(hashPassword(newPassword), new Date().toISOString(), req.coreUser!.id);
    logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'PASSWORD_CHANGED', req.coreUser!.id, 'SUCCESS', {});
    res.json({ ok: true });
  });

  app.get('/api/v1/auth/core/me', requireCoreAuth(), (req, res) => {
    res.json({ user: req.coreUser });
  });

  // Core Admin RBAC user provisioning (create/update operator or auditor)
  app.get('/api/v1/core/users', requireCoreAuth(['admin', 'auditor']), (_req, res) => {
    const rows = ctx.db
      .prepare('SELECT id, username, role, must_change_password, mfa_enabled, failed_attempts, locked_until, created_at FROM core_users ORDER BY created_at ASC')
      .all();
    res.json({ users: rows });
  });

  app.post('/api/v1/core/users', requireCoreAuth(['admin']), (req, res) => {
    const username = String(req.body?.username || '').trim().toLowerCase();
    const role = String(req.body?.role || 'operator') as CoreRole;
    const password = String(req.body?.password || '');
    if (!['admin', 'operator', 'auditor'].includes(role)) {
      res.status(400).json({ error: 'Invalid Core role' });
      return;
    }
    if (!/^[a-z0-9_-]{3,32}$/.test(username)) {
      res.status(400).json({ error: 'Invalid username format' });
      return;
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) {
      res.status(400).json({ error: pwCheck.reason });
      return;
    }
    const now = new Date().toISOString();
    const id = `cusr_${crypto.randomBytes(6).toString('hex')}`;
    try {
      ctx.db
        .prepare(
          `INSERT INTO core_users (id, username, role, password_hash, must_change_password, created_at, updated_at)
           VALUES (?, ?, ?, ?, 1, ?, ?)`
        )
        .run(id, username, role, hashPassword(password), now, now);
      logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'CORE_USER_CREATED', id, 'SUCCESS', { username, role });
      res.status(201).json({ id, username, role, must_change_password: true });
    } catch {
      res.status(409).json({ error: 'Username already exists' });
    }
  });

  // ==================== CORE COMMAND CENTER: MISSIONS, RED/BLUE TEAM, AI, EVIDENCE, TRUST STORE, AUDIT ====================
  app.get('/api/v1/core/overview', requireCoreAuth(['admin', 'operator', 'auditor']), (_req, res) => {
    const missions = ctx.db.prepare('SELECT * FROM missions ORDER BY created_at DESC').all();
    const redTeamRuns = (ctx.db.prepare('SELECT * FROM red_team_runs ORDER BY started_at DESC LIMIT 30').all() as Array<Record<string, unknown>>).map((r) => ({
      id: r.id,
      mission_id: r.mission_id,
      defense_id: r.defense_id,
      test_case: r.test_case,
      status: r.status,
      classification: r.classification,
      target_defense_metrics: JSON.parse(String(r.target_defense_metrics_json)),
      blue_team_observation: JSON.parse(String(r.blue_team_observation_json)),
      started_at: r.started_at,
      ended_at: r.ended_at,
    }));
    const aiFindings = ctx.db.prepare('SELECT * FROM ai_findings ORDER BY created_at DESC').all();
    const evidenceCheck = verifyEvidenceChain(ctx);
    const trustKeys = listTrustStoreKeys(ctx);
    const defenses = defense.listDefenseSystems();

    res.json({
      missions,
      red_team_runs: redTeamRuns,
      ai_findings: aiFindings,
      evidence_integrity: evidenceCheck,
      trust_store_keys: trustKeys,
      defense_systems: defenses,
      runtime_capabilities: defense.getEnvironmentCapabilities(),
    });
  });

  app.post('/api/v1/core/missions', requireCoreAuth(['admin', 'operator']), (req, res) => {
    const name = String(req.body?.name || '').trim();
    const targetDefenseId = String(req.body?.target_defense_id || '').trim();
    const scope = String(req.body?.scope || 'Isolated loopback sandbox (127.0.0.1 only)').trim();
    if (!name || name.length < 3) {
      res.status(400).json({ error: 'Mission name must be at least 3 characters' });
      return;
    }
    // Block any external IP/domain target in mission scope
    if (/https?:\/\/(?!127\.0\.0\.1|localhost)/i.test(scope)) {
      res.status(403).json({ error: 'External network targets are strictly prohibited. Use isolated local loopback scope only.' });
      return;
    }
    const id = `msn_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    ctx.db
      .prepare('INSERT INTO missions (id, name, target_defense_id, scope, status, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, name, targetDefenseId || null, scope, 'READY_FOR_GATE', req.coreUser!.username, now, now);
    logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'MISSION_CREATED', id, 'SUCCESS', { name, targetDefenseId });
    res.status(201).json({ id, name, target_defense_id: targetDefenseId, scope, status: 'READY_FOR_GATE' });
  });

  app.post('/api/v1/core/red-team/run', requireCoreAuth(['admin', 'operator']), async (req, res) => {
    try {
      const missionId = String(req.body?.mission_id || 'msn_local_egis_01');
      const defenseId = String(req.body?.defense_id || '');
      const testCase = String(req.body?.test_case || 'SYN_FLOOD_LOCAL_PROBE');
      const allowedCases = ['SYN_FLOOD_LOCAL_PROBE', 'HTTP_BURST_LOCAL_PROBE', 'LOW_AND_SLOW_EVASION_PROBE', 'MALFORMED_HEADER_PROBE'];
      if (!allowedCases.includes(testCase)) {
        res.status(400).json({ error: `Unsupported safe local test case. Allowed: ${allowedCases.join(', ')}` });
        return;
      }
      const result = await defense.runGatedRedTeamTest({ mission_id: missionId, defense_id: defenseId, test_case: testCase }, req.coreUser!.username);

      // Record an empirical ACTUAL_TEST_EVIDENCE finding if evasion bypassed blocking
      if (result.target_defense_metrics.detected && !result.target_defense_metrics.blocked) {
        ctx.db
          .prepare(
            `INSERT INTO ai_findings (id, mission_id, source_engine, status, severity, title, summary, evidence_ref, created_at)
             VALUES (?, ?, 'ACTUAL_TEST_EVIDENCE', 'CONFIRMED_EVIDENCE', 'high', ?, ?, ?, ?)`
          )
          .run(
            `fnd_${crypto.randomBytes(6).toString('hex')}`,
            missionId,
            `Detected but NOT Blocked: ${testCase}`,
            `Empirical test ${result.id} confirmed target defense detected ${testCase} (MTTD=${result.target_defense_metrics.mttd_ms}ms) without blocking.`,
            result.blue_team_observation.evidence_hash,
            new Date().toISOString()
          );
      }

      res.json({ result });
    } catch (err: unknown) {
      const e = err as Error & { statusCode?: number };
      res.status(e.statusCode || 400).json({ error: e.message });
    }
  });

  // Local Heuristic Analyzer (explicitly labeled LOCAL_HEURISTIC / UNCONFIRMED_AI_FINDING — never faked as LLM!)
  app.post('/api/v1/core/ai/heuristic-scan', requireCoreAuth(['admin', 'operator']), (req, res) => {
    const missionId = String(req.body?.mission_id || 'msn_local_egis_01');
    const id = `fnd_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    ctx.db
      .prepare(
        `INSERT INTO ai_findings (id, mission_id, source_engine, status, severity, title, summary, evidence_ref, created_at)
         VALUES (?, ?, 'LOCAL_HEURISTIC', 'UNCONFIRMED_AI_FINDING', 'medium', ?, ?, NULL, ?)`
      )
      .run(
        id,
        missionId,
        'Local Heuristic Hypothesis: Check Burst Threshold Sensitivity',
        'Generated by deterministic local rule-based adapter (NOT an external LLM). Marked UNCONFIRMED_AI_FINDING until confirmed by empirical Red Team test evidence.',
        now
      );
    res.status(201).json({
      id,
      source_engine: 'LOCAL_HEURISTIC',
      status: 'UNCONFIRMED_AI_FINDING',
    });
  });

  // Evidence Vault & Independent Verification
  app.get('/api/v1/core/evidence', requireCoreAuth(['admin', 'operator', 'auditor']), (_req, res) => {
    const entries = ctx.db.prepare('SELECT * FROM evidence_chain ORDER BY id DESC LIMIT 100').all();
    const verification = verifyEvidenceChain(ctx);
    res.json({ entries, verification });
  });

  app.post('/api/v1/core/evidence/export', requireCoreAuth(['admin', 'auditor']), (req, res) => {
    const entries = ctx.db.prepare('SELECT * FROM evidence_chain ORDER BY id ASC').all();
    const verification = verifyEvidenceChain(ctx);
    const trustKeys = listTrustStoreKeys(ctx);
    logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'EVIDENCE_EXPORTED', 'evidence_chain', 'SUCCESS', {
      entries: entries.length,
      valid: verification.valid,
    });
    res.json({
      exported_at: new Date().toISOString(),
      exported_by: req.coreUser!.username,
      integrity_verification: verification,
      trust_anchor_fingerprints: trustKeys.map((k) => ({ key_id: k.key_id, fingerprint: k.fingerprint, status: k.status })),
      entries,
    });
  });

  // Trust Store Key Revocation (Core Admin only)
  app.get('/api/v1/core/trust-store', requireCoreAuth(['admin', 'operator', 'auditor']), (_req, res) => {
    res.json({ keys: listTrustStoreKeys(ctx) });
  });

  app.post('/api/v1/core/trust-store/:keyId/revoke', requireCoreAuth(['admin']), (req, res) => {
    const keyId = paramStr(req.params.keyId);
    const reason = String(req.body?.reason || 'Revoked by Core Administrator').slice(0, 200);
    const key = ctx.db.prepare('SELECT * FROM trust_store_keys WHERE key_id = ?').get(keyId) as Record<string, unknown> | undefined;
    if (!key) {
      res.status(404).json({ error: 'Key not found in Trust Store' });
      return;
    }
    if (key.owner_type === 'CORE_AUTHORITY') {
      res.status(400).json({ error: 'Rotate Core Authority key before revoking active root anchor' });
      return;
    }
    const now = new Date().toISOString();
    ctx.db
      .prepare("UPDATE trust_store_keys SET status = 'REVOKED', revoked_reason = ?, updated_at = ? WHERE key_id = ?")
      .run(reason, now, keyId);
    ctx.db.prepare("UPDATE publisher_keys SET status = 'REVOKED' WHERE key_id = ?").run(keyId);
    logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'TRUST_KEY_REVOKED', keyId, 'REVOKED', { reason });
    appendEvidence(ctx, 'TRUST_KEY_REVOKED', req.coreUser!.username, { key_id: keyId, reason });
    res.json({ ok: true, key_id: keyId, status: 'REVOKED' });
  });

  app.get('/api/v1/core/audit', requireCoreAuth(['admin', 'auditor']), (_req, res) => {
    const events = ctx.db.prepare('SELECT * FROM audit_events ORDER BY id DESC LIMIT 150').all();
    res.json({ events });
  });

  app.post('/api/v1/core/backup', requireCoreAuth(['admin']), (req, res) => {
    try {
      const result = backupDatabase(ctx);
      logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'DB_BACKUP_CREATED', result.backupPath, 'SUCCESS', result);
      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // Archive & SSRF self-check utility endpoints for auditors
  app.post('/api/v1/core/security/validate-archive', requireCoreAuth(['admin', 'auditor']), (req, res) => {
    const entries = Array.isArray(req.body?.entries) ? req.body.entries : [];
    const result = validateArchiveEntries(entries, '/tmp/bmddos_sandbox_unpack');
    res.json(result);
  });

  app.post('/api/v1/core/security/validate-url', requireCoreAuth(['admin', 'auditor']), (req, res) => {
    const result = validateSafeExternalUrl(String(req.body?.url || ''));
    res.json(result);
  });

  // ==================== DEFENSE RUNTIME MANAGER API ====================
  app.get('/api/v1/defense', requireCoreAuth(['admin', 'operator', 'auditor']), (_req, res) => {
    res.json({
      capabilities: defense.getEnvironmentCapabilities(),
      defense_systems: defense.listDefenseSystems(),
    });
  });

  app.post('/api/v1/defense', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      const record = defense.registerDefenseSystem(req.body, req.coreUser!.username);
      res.status(201).json({ defense: record });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.put('/api/v1/defense/:id/startup-config', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      const updated = defense.updateStartupConfig(paramStr(req.params.id), req.body, req.coreUser!.username);
      res.json({ defense: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get('/api/v1/defense/:id/preflight', requireCoreAuth(['admin', 'operator', 'auditor']), (req, res) => {
    try {
      res.json(defense.runPreflight(paramStr(req.params.id)));
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/runtime/:id/start', requireCoreAuth(['admin', 'operator']), async (req, res) => {
    try {
      const result = await defense.startDefense(paramStr(req.params.id), req.coreUser!.username);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/runtime/:id/health-check', requireCoreAuth(['admin', 'operator', 'auditor']), async (req, res) => {
    try {
      const defId = paramStr(req.params.id);
      const health = await defense.performHealthCheck(defId);
      res.json({ health, defense: defense.getDefenseSystem(defId) });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/runtime/:id/stop', requireCoreAuth(['admin', 'operator']), async (req, res) => {
    try {
      const record = await defense.stopDefense(paramStr(req.params.id), req.coreUser!.username);
      res.json({ defense: record });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/runtime/:id/fault', requireCoreAuth(['admin']), async (req, res) => {
    try {
      const fault = req.body?.fault === 'crash' ? 'crash' : 'degrade';
      const result = await defense.injectFault(paramStr(req.params.id), fault, req.coreUser!.username);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get('/api/v1/runtime/:id/telemetry', requireCoreAuth(['admin', 'operator', 'auditor']), (req, res) => {
    const defId = paramStr(req.params.id);
    res.json({
      logs: defense.getLogs(defId),
      events: defense.getEvents(defId),
      health_history: defense.getHealthHistory(defId),
    });
  });

  // ==================== NEXUS ACCOUNTS (STRICTLY ISOLATED FROM CORE ADMIN) ====================
  app.post('/api/v1/auth/nexus/signup', (req, res) => {
    const ip = req.ip || '127.0.0.1';
    const rl = rateLimiter.check(`nexus_signup:${ip}`, 10, 60_000);
    if (!rl.allowed) {
      res.status(429).json({ error: `Rate limit exceeded. Retry in ${rl.retryAfterSec}s.` });
      return;
    }

    const handle = String(req.body?.handle || '').trim().toLowerCase();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const displayName = String(req.body?.display_name || '').trim();
    const password = String(req.body?.password || '');

    if (!/^[a-z0-9-]{3,24}$/.test(handle)) {
      res.status(400).json({ error: 'Handle must be 3-24 lowercase letters, digits, or hyphens' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Valid email address required' });
      return;
    }
    if (displayName.length < 2 || displayName.length > 60) {
      res.status(400).json({ error: 'Display name must be 2-60 characters' });
      return;
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) {
      res.status(400).json({ error: pwCheck.reason });
      return;
    }

    const id = `nusr_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const smtpConfigured = Boolean(process.env.SMTP_HOST);
    const emailStatus = smtpConfigured ? 'PENDING_VERIFICATION' : 'UNVERIFIED_NO_SMTP';

    try {
      // Self-signup ALWAYS assigns least-privilege role='user', NEVER moderator/admin!
      ctx.db
        .prepare(
          `INSERT INTO nexus_users
          (id, handle, email, display_name, password_hash, role, developer_mode, email_verified, email_verification_status, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, 'user', 0, 0, ?, ?, ?)`
        )
        .run(id, handle, email, displayName, hashPassword(password), emailStatus, now, now);
    } catch {
      res.status(409).json({ error: 'Handle or email is already registered' });
      return;
    }

    const rawToken = generateSecureToken(32);
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    ctx.db
      .prepare(
        `INSERT INTO nexus_sessions (token_hash, user_id, device_label, ip_address, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(sha256Hex(rawToken), id, 'Web Browser Session', ip, expiresAt, now);

    logAuditEvent(ctx, 'NEXUS', handle, 'NEXUS_SIGNUP', id, 'SUCCESS', { emailStatus }, ip);

    res.status(201).json({
      token: rawToken,
      expires_at: expiresAt,
      user: {
        id,
        handle,
        email,
        display_name: displayName,
        role: 'user',
        developer_mode: false,
        email_verified: false,
        email_verification_status: emailStatus,
      },
    });
  });

  app.post('/api/v1/auth/nexus/login', (req, res) => {
    const ip = req.ip || '127.0.0.1';
    const rl = rateLimiter.check(`nexus_login:${ip}`, 12, 60_000);
    if (!rl.allowed) {
      res.status(429).json({ error: `Rate limit exceeded. Retry in ${rl.retryAfterSec}s.` });
      return;
    }

    const identifier = String(req.body?.identifier || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    const userRow = ctx.db
      .prepare('SELECT * FROM nexus_users WHERE handle = ? OR email = ?')
      .get(identifier, identifier) as Record<string, unknown> | undefined;

    if (!userRow || !verifyPassword(password, String(userRow.password_hash))) {
      res.status(401).json({ error: 'Invalid Nexus credentials' });
      return;
    }

    const rawToken = generateSecureToken(32);
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    ctx.db
      .prepare(
        `INSERT INTO nexus_sessions (token_hash, user_id, device_label, ip_address, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(sha256Hex(rawToken), String(userRow.id), 'Web Browser Session', ip, expiresAt, new Date().toISOString());

    res.json({
      token: rawToken,
      expires_at: expiresAt,
      user: {
        id: String(userRow.id),
        handle: String(userRow.handle),
        email: String(userRow.email),
        display_name: String(userRow.display_name),
        role: String(userRow.role),
        developer_mode: Boolean(userRow.developer_mode),
        email_verified: Boolean(userRow.email_verified),
        email_verification_status: String(userRow.email_verification_status),
      },
    });
  });

  app.post('/api/v1/auth/nexus/logout', requireNexusAuth(), (req, res) => {
    const token = extractBearer(req, 'x-nexus-token');
    if (token) {
      ctx.db.prepare('UPDATE nexus_sessions SET revoked = 1 WHERE token_hash = ?').run(sha256Hex(token));
    }
    res.json({ ok: true });
  });

  app.get('/api/v1/users/me', requireNexusAuth(), (req, res) => {
    const sessions = ctx.db
      .prepare('SELECT device_label, ip_address, expires_at, revoked, created_at FROM nexus_sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 10')
      .all(req.nexusUser!.id);
    const favorites = ctx.db
      .prepare('SELECT project_id, created_at FROM favorites WHERE user_id = ?')
      .all(req.nexusUser!.id);
    const keys = ctx.db
      .prepare('SELECT key_id, fingerprint, status, created_at FROM publisher_keys WHERE developer_id = ? ORDER BY created_at DESC')
      .all(req.nexusUser!.id);
    const notifications = ctx.db
      .prepare('SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 20')
      .all(req.nexusUser!.id);

    res.json({
      user: req.nexusUser,
      sessions,
      favorites,
      signing_keys: keys,
      notifications,
    });
  });

  app.post('/api/v1/users/enable-developer', requireNexusAuth(), (req, res) => {
    ctx.db
      .prepare("UPDATE nexus_users SET developer_mode = 1, role = 'developer', updated_at = ? WHERE id = ?")
      .run(new Date().toISOString(), req.nexusUser!.id);
    const key = nexus.ensureDeveloperKey(req.nexusUser!.id);
    logAuditEvent(ctx, 'NEXUS', req.nexusUser!.handle, 'DEVELOPER_MODE_ENABLED', req.nexusUser!.id, 'SUCCESS', {
      key_id: key.key_id,
      fingerprint: key.fingerprint,
    });
    res.json({
      ok: true,
      developer_mode: true,
      signing_key: { key_id: key.key_id, fingerprint: key.fingerprint, status: 'ACTIVE' },
    });
  });

  // Public Developer Profile (strictly separates public profile from private email/sessions!)
  app.get('/api/v1/developers/:handle', (req, res) => {
    const dev = ctx.db
      .prepare('SELECT id, handle, display_name, bio, developer_mode, created_at FROM nexus_users WHERE handle = ?')
      .get(paramStr(req.params.handle)) as Record<string, unknown> | undefined;
    if (!dev) {
      res.status(404).json({ error: 'Developer profile not found' });
      return;
    }
    const projects = nexus.listProjects({ developerId: String(dev.id) });
    const badges = ctx.db
      .prepare("SELECT * FROM badges WHERE target_type = 'DEVELOPER' AND target_id = ? AND status = 'ACTIVE'")
      .all(String(dev.id));
    const followers = (ctx.db.prepare('SELECT COUNT(*) as cnt FROM follows WHERE developer_id = ?').get(String(dev.id)) as { cnt: number }).cnt;
    const keys = ctx.db
      .prepare('SELECT key_id, fingerprint, status, created_at FROM publisher_keys WHERE developer_id = ?')
      .all(String(dev.id));

    res.json({
      developer: {
        id: dev.id,
        handle: dev.handle,
        display_name: dev.display_name,
        bio: dev.bio,
        created_at: dev.created_at,
        follower_count: followers,
        badges,
        public_keys: keys,
      },
      projects,
    });
  });

  // ==================== NEXUS MARKETPLACE: PROJECTS, RELEASES, FORKS, REVIEWS, BADGES ====================
  app.get('/api/v1/projects', (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    const category = typeof req.query.category === 'string' ? req.query.category : undefined;
    const official = req.query.official === 'true';
    const sort = req.query.sort === 'trending' || req.query.sort === 'name' ? req.query.sort : 'recent';
    const projects = nexus.listProjects({ q, category, official, sort });
    res.json({ categories: NEXUS_CATEGORIES, projects });
  });

  app.get('/api/v1/projects/:id', (req, res) => {
    const detail = nexus.getProjectDetail(paramStr(req.params.id));
    if (!detail) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }
    res.json({ project: detail });
  });

  app.post('/api/v1/projects', requireNexusAuth(true), (req, res) => {
    try {
      const result = nexus.publishProjectAndRelease(req.nexusUser!.id, {
        package_id: String(req.body?.package_id || ''),
        name: String(req.body?.name || ''),
        tagline: String(req.body?.tagline || ''),
        description: String(req.body?.description || ''),
        category: (req.body?.category || 'Extensions') as NexusCategory,
        execution_model: req.body?.execution_model === 'EXTERNAL_DISTRIBUTION_ONLY' ? 'EXTERNAL_DISTRIBUTION_ONLY' : 'BMDDOS_EXECUTABLE',
        artifact_kind: req.body?.artifact_kind === 'SOURCE_PACKAGE' ? 'SOURCE_PACKAGE' : 'RUNTIME_PACKAGE',
        license_spdx: String(req.body?.license_spdx || ''),
        source_repository: String(req.body?.source_repository || ''),
        supported_platforms: Array.isArray(req.body?.supported_platforms) ? req.body.supported_platforms : ['linux-x64'],
        version: String(req.body?.version || '1.0.0'),
        release_notes: String(req.body?.release_notes || ''),
        permissions: Array.isArray(req.body?.permissions) ? (req.body.permissions as ExtensionPermission[]) : [],
        dependencies: Array.isArray(req.body?.dependencies) ? req.body.dependencies : [],
        rights_confirmed: Boolean(req.body?.rights_confirmed),
        code_content: typeof req.body?.code_content === 'string' ? req.body.code_content : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/releases/:projectId', requireNexusAuth(true), (req, res) => {
    try {
      const result = nexus.publishNewRelease(req.nexusUser!.id, paramStr(req.params.projectId), {
        version: String(req.body?.version || ''),
        release_notes: String(req.body?.release_notes || ''),
        permissions: Array.isArray(req.body?.permissions) ? req.body.permissions : undefined,
        dependencies: Array.isArray(req.body?.dependencies) ? req.body.dependencies : undefined,
        code_content: typeof req.body?.code_content === 'string' ? req.body.code_content : undefined,
      });
      res.status(201).json(result);
    } catch (err: unknown) {
      const e = err as Error & { statusCode?: number };
      res.status(e.statusCode || 400).json({ error: e.message });
    }
  });

  app.post('/api/v1/forks/:projectId', requireNexusAuth(true), (req, res) => {
    try {
      const forked = nexus.forkProject(req.nexusUser!.id, paramStr(req.params.projectId), {
        new_name: String(req.body?.new_name || ''),
        new_package_id: String(req.body?.new_package_id || ''),
        changelog: String(req.body?.changelog || ''),
        source_repository: String(req.body?.source_repository || ''),
        new_version: req.body?.new_version ? String(req.body.new_version) : undefined,
      });
      res.status(201).json({ project: forked });
    } catch (err: unknown) {
      const e = err as Error & { statusCode?: number };
      res.status(e.statusCode || 400).json({ error: e.message });
    }
  });

  app.post('/api/v1/reviews/:projectId', requireNexusAuth(), (req, res) => {
    const projectId = paramStr(req.params.projectId);
    const rating = Number(req.body?.rating);
    const comment = String(req.body?.comment || '').trim();
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      res.status(400).json({ error: 'Rating must be an integer between 1 and 5' });
      return;
    }
    if (comment.length < 4 || comment.length > 600) {
      res.status(400).json({ error: 'Review comment must be 4-600 characters' });
      return;
    }
    const now = new Date().toISOString();
    const id = `rev_${crypto.randomBytes(6).toString('hex')}`;
    // Prevent duplicate fake review manipulation: upsert 1 review per user per project
    ctx.db
      .prepare(
        `INSERT INTO reviews (id, project_id, user_id, rating, comment, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(project_id, user_id) DO UPDATE SET rating = excluded.rating, comment = excluded.comment, created_at = excluded.created_at`
      )
      .run(id, projectId, req.nexusUser!.id, rating, comment, now);
    res.status(201).json({ ok: true });
  });

  app.post('/api/v1/projects/:projectId/favorite', requireNexusAuth(), (req, res) => {
    const projectId = paramStr(req.params.projectId);
    const existing = ctx.db
      .prepare('SELECT 1 FROM favorites WHERE user_id = ? AND project_id = ?')
      .get(req.nexusUser!.id, projectId);
    if (existing) {
      ctx.db.prepare('DELETE FROM favorites WHERE user_id = ? AND project_id = ?').run(req.nexusUser!.id, projectId);
      res.json({ favorited: false });
    } else {
      ctx.db
        .prepare('INSERT INTO favorites (user_id, project_id, created_at) VALUES (?, ?, ?)')
        .run(req.nexusUser!.id, projectId, new Date().toISOString());
      res.json({ favorited: true });
    }
  });

  app.post('/api/v1/projects/:projectId/abuse', requireNexusAuth(), (req, res) => {
    const projectId = paramStr(req.params.projectId);
    const reason = String(req.body?.reason || '').trim();
    if (reason.length < 5) {
      res.status(400).json({ error: 'Please provide a clear abuse report reason' });
      return;
    }
    const id = `ab_${crypto.randomBytes(6).toString('hex')}`;
    ctx.db
      .prepare('INSERT INTO abuse_reports (id, project_id, reporter_id, reason, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, projectId, req.nexusUser!.id, reason, new Date().toISOString());
    res.status(201).json({ id, status: 'OPEN' });
  });

  // Official Verified Badge Grant / Revoke — STRICTLY CORE ADMIN ONLY (never Nexus developer!)
  app.post('/api/v1/badges/grant', requireCoreAuth(['admin']), (req, res) => {
    const targetType = String(req.body?.target_type || 'PROJECT');
    const targetId = String(req.body?.target_id || '');
    const badgeType = String(req.body?.badge_type || '') as BadgeType;
    const reviewedVersion = req.body?.reviewed_version ? String(req.body.reviewed_version) : null;
    const criteria = String(req.body?.criteria_summary || '').trim();

    if (!['VERIFIED_DEVELOPER', 'OFFICIAL_PROJECT', 'SIGNED_RELEASE', 'SECURITY_REVIEWED'].includes(badgeType)) {
      res.status(400).json({ error: 'Invalid badge type' });
      return;
    }
    if (!targetId || criteria.length < 5) {
      res.status(400).json({ error: 'target_id and criteria_summary are required' });
      return;
    }
    const id = `bdg_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    ctx.db
      .prepare(
        `INSERT INTO badges (id, target_type, target_id, badge_type, reviewed_version, criteria_summary, granted_by, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)`
      )
      .run(id, targetType, targetId, badgeType, reviewedVersion, criteria, req.coreUser!.username, now);

    if (badgeType === 'SECURITY_REVIEWED' && targetType === 'PROJECT') {
      ctx.db.prepare("UPDATE projects SET security_review_status = 'PASSED', updated_at = ? WHERE id = ?").run(now, targetId);
    }

    logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'BADGE_GRANTED', targetId, 'ACTIVE', { badgeType, reviewedVersion, criteria });
    appendEvidence(ctx, 'BADGE_GRANTED', req.coreUser!.username, { badge_id: id, target_id: targetId, badgeType, reviewedVersion });
    res.status(201).json({ id, badge_type: badgeType, status: 'ACTIVE' });
  });

  app.post('/api/v1/badges/:badgeId/revoke', requireCoreAuth(['admin']), (req, res) => {
    const badgeId = paramStr(req.params.badgeId);
    const now = new Date().toISOString();
    ctx.db.prepare("UPDATE badges SET status = 'REVOKED', revoked_at = ? WHERE id = ?").run(now, badgeId);
    logAuditEvent(ctx, 'CORE', req.coreUser!.username, 'BADGE_REVOKED', badgeId, 'REVOKED', {});
    res.json({ ok: true });
  });

  // ==================== P2P DISTRIBUTION NETWORK API ====================
  app.get('/api/v1/p2p/status', (_req, res) => {
    res.json({
      classification: 'LOCAL_LOOPBACK_MULTI_PEER',
      scope_warning:
        'Verified over real local loopback TCP/HTTP multi-peer sockets (127.0.0.1). Global WAN Kademlia DHT / WebRTC relay deployment requires external bootstrap/relay infrastructure and explicit approval.',
      peers: p2p.getPeers(),
      seeder_settings: p2p.getSeederSettings(),
    });
  });

  app.put('/api/v1/p2p/seeder-settings', requireCoreAuth(['admin', 'operator']), (req, res) => {
    const updated = p2p.updateSeederSettings(req.body || {});
    logAuditEvent(ctx, 'P2P', req.coreUser!.username, 'SEEDER_SETTINGS_UPDATED', 'p2p_seeder', 'SUCCESS', updated as unknown as Record<string, unknown>);
    res.json({ seeder_settings: updated });
  });

  app.post('/api/v1/p2p/transfer-test', requireCoreAuth(['admin', 'operator']), async (req, res) => {
    const projectId = String(req.body?.project_id || 'proj_packetlens_ext');
    const includeMalicious = Boolean(req.body?.include_malicious_peer);
    const disconnectPrimary = Boolean(req.body?.disconnect_primary);
    const detail = nexus.getProjectDetail(projectId);
    if (!detail || detail.releases.length === 0) {
      res.status(404).json({ error: 'Project or release not found' });
      return;
    }
    const rel = detail.releases[0];
    const report = await p2p.downloadAndVerify(rel.artifact_cid, rel.sha256, {
      includeMaliciousPeer: includeMalicious,
      disconnectPrimaryAfterChunk: disconnectPrimary,
    });
    const { buffer: _omitBuf, ...safeReport } = report;
    res.json({ report: safeReport });
  });

  // ==================== DESKTOP CONNECTOR & EXTENSION RUNTIME API ====================
  app.post('/api/v1/desktop/pair', (req, res) => {
    const origin = String(req.headers.origin || req.body?.origin || 'http://localhost:3000');
    res.status(201).json(connector.createPairingRequest(origin));
  });

  app.post('/api/v1/desktop/pair/:id/approve', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      res.json(connector.approvePairing(paramStr(req.params.id), req.coreUser!.username));
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get('/api/v1/desktop/state', requireCoreAuth(['admin', 'operator', 'auditor']), (_req, res) => {
    res.json({
      pairings: connector.listPairings(),
      install_intents: connector.listInstallIntents(),
    });
  });

  app.post('/api/v1/desktop/install-intent', requireCoreAuth(['admin', 'operator']), async (req, res) => {
    try {
      const intent = await connector.initiateInstallIntent(
        {
          project_id: String(req.body?.project_id || ''),
          release_version: req.body?.release_version ? String(req.body.release_version) : undefined,
          pairing_id: req.body?.pairing_id ? String(req.body.pairing_id) : undefined,
          nonce: req.body?.nonce ? String(req.body.nonce) : undefined,
          include_malicious_peer_test: Boolean(req.body?.include_malicious_peer_test),
        },
        req.coreUser!.username
      );
      res.status(201).json({ intent });
    } catch (err: unknown) {
      const e = err as Error & { statusCode?: number };
      res.status(e.statusCode || 400).json({ error: e.message });
    }
  });

  app.post('/api/v1/desktop/install-intent/:id/approve', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      const nexusUser = resolveNexusUser(req);
      const result = connector.approveInstallIntent(paramStr(req.params.id), req.coreUser!.username, nexusUser?.id);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/desktop/install-intent/:id/reject', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      const intent = connector.rejectInstallIntent(paramStr(req.params.id), req.coreUser!.username);
      res.json({ intent });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get('/api/v1/extensions', requireCoreAuth(['admin', 'operator', 'auditor']), (_req, res) => {
    res.json({
      extensions: connector.listExtensions(),
      available_updates: connector.checkUpdates(),
    });
  });

  app.post('/api/v1/extensions/:id/toggle', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      const ext = connector.toggleExtension(paramStr(req.params.id), Boolean(req.body?.enabled), req.coreUser!.username);
      res.json({ extension: ext });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/extensions/:id/capability', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      const cap = String(req.body?.capability || '') as ExtensionPermission;
      const result = connector.executeExtensionCapability(paramStr(req.params.id), cap, req.coreUser!.username);
      res.status(result.allowed ? 200 : 403).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/v1/extensions/:id/rollback', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      const ext = connector.rollbackExtension(paramStr(req.params.id), req.coreUser!.username);
      res.json({ extension: ext });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.delete('/api/v1/extensions/:id', requireCoreAuth(['admin', 'operator']), (req, res) => {
    try {
      connector.removeExtension(paramStr(req.params.id), req.coreUser!.username);
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  // ==================== CLOUDFLARE CONTROL PLANE CONFIG & COST GUARDRAILS ====================
  app.get('/api/v1/cloudflare/plan', requireCoreAuth(['admin', 'operator', 'auditor']), (_req, res) => {
    res.json({
      deployment_status: 'LOCAL_DESIGN_AND_CONFIG_ONLY_NOT_DEPLOYED',
      production_deploy_blocked_policy: true,
      architecture_split: {
        cloudflare_control_plane: [
          'Pages: Static Nexus Web UI (0 egress fees on free tier)',
          'Workers: Metadata / Account / Search / Revocation API',
          'D1: Project & release metadata, badges, reviews, moderation (ZERO private keys)',
          'KV: Read-heavy catalog cache & key revocation list',
          'Turnstile: Signup/login anti-abuse verification',
        ],
        p2p_data_plane: [
          'Package binary transfers (never routed through Workers/R2 egress)',
          'Community & developer seeders',
          'Content-addressed chunk verification (SHA-256)',
        ],
      },
      free_tier_limits_reference: [
        { service: 'Cloudflare Workers (Free)', quota: '100,000 requests/day, 10ms CPU/invocation', paid_trigger: 'Exceeding daily requests or switching to Paid ($5/mo)' },
        { service: 'Cloudflare D1 (Free)', quota: '5M rows read/day, 100K rows written/day, 5 GB total storage', paid_trigger: 'High-frequency write traffic or exceeding 5 GB' },
        { service: 'Cloudflare KV (Free)', quota: '100,000 reads/day, 1,000 writes/day, 1 GB storage', paid_trigger: 'Exceeding 1K writes/day (avoid writing per-download stats to KV)' },
        { service: 'Cloudflare Pages (Free)', quota: 'Unlimited static requests & bandwidth, 500 builds/month', paid_trigger: 'Functions count toward Workers quota' },
        { service: 'Cloudflare Durable Objects', quota: 'Requires Workers Paid plan ($5/mo minimum)', paid_trigger: 'Paid plan required before enabling Durable Objects' },
      ],
      budget_guardrails: {
        hard_stop_mode: 'WARN_AND_SHED_NON_CRITICAL_WRITES_AT_80_PERCENT',
        store_private_keys_in_cloud: false,
        store_binaries_in_d1: false,
      },
    });
  });

  const shutdown = async () => {
    await defense.shutdownAll();
    await p2p.stop();
    ctx.db.close();
  };

  return { app, ctx, defense, p2p, nexus, connector, shutdown };
}
