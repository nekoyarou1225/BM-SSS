import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  computeChainHash,
  generateEd25519KeyPair,
  signPayloadEd25519,
  verifyPayloadEd25519,
  computePublicKeyFingerprint,
} from './crypto';
import type { EvidenceEntry, TrustStoreKey } from '../shared/types';

export interface DbContext {
  db: DatabaseSync;
  dbPath: string;
  coreSigningKey: {
    keyId: string;
    publicKeyPem: string;
    privateKeyPem: string;
    fingerprint: string;
  };
}

export function openDatabase(customPath?: string): DbContext {
  const dbPath = customPath || path.resolve(process.cwd(), 'data', 'bmddos_v2.sqlite');
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');

  runMigrations(db);
  const coreSigningKey = ensureCoreSigningKey(db);

  return { db, dbPath, coreSigningKey };
}

export function backupDatabase(ctx: DbContext): { backupPath: string; sha256: string; sizeBytes: number } {
  if (ctx.dbPath === ':memory:') {
    throw new Error('Cannot create file backup for in-memory database');
  }
  const backupDir = path.resolve(path.dirname(ctx.dbPath), 'backups');
  fs.mkdirSync(backupDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const backupPath = path.join(backupDir, `bmddos_v2_${stamp}.sqlite`);
  // Flush WAL checkpoint before snapshot copy
  ctx.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  fs.copyFileSync(ctx.dbPath, backupPath);
  const bytes = fs.readFileSync(backupPath);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  return { backupPath, sha256, sizeBytes: bytes.length };
}

function runMigrations(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );

    -- ==================== BM-DDOS CORE TABLES ====================
    CREATE TABLE IF NOT EXISTS core_users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'auditor')),
      password_hash TEXT NOT NULL,
      must_change_password INTEGER NOT NULL DEFAULT 0,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS core_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      role TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      expires_at TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES core_users(id)
    );

    CREATE TABLE IF NOT EXISTS trust_store_keys (
      key_id TEXT PRIMARY KEY,
      owner_type TEXT NOT NULL CHECK(owner_type IN ('CORE_AUTHORITY', 'NEXUS_PUBLISHER')),
      owner_name TEXT NOT NULL,
      public_key_pem TEXT NOT NULL,
      private_key_pem TEXT,
      fingerprint TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL CHECK(status IN ('TRUSTED', 'REVOKED', 'ROTATED')),
      revoked_reason TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS evidence_chain (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      entry_uuid TEXT UNIQUE NOT NULL,
      category TEXT NOT NULL,
      actor TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      signer_key_id TEXT NOT NULL,
      signature_hex TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_domain TEXT NOT NULL CHECK(actor_domain IN ('CORE', 'NEXUS', 'RUNTIME', 'P2P', 'SYSTEM')),
      actor_id TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      outcome TEXT NOT NULL,
      detail_json TEXT NOT NULL,
      ip_address TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS missions (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      target_defense_id TEXT,
      scope TEXT NOT NULL,
      status TEXT NOT NULL,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS red_team_runs (
      id TEXT PRIMARY KEY,
      mission_id TEXT NOT NULL,
      defense_id TEXT NOT NULL,
      test_case TEXT NOT NULL,
      status TEXT NOT NULL,
      classification TEXT NOT NULL,
      target_defense_metrics_json TEXT NOT NULL,
      blue_team_observation_json TEXT NOT NULL,
      started_at TEXT NOT NULL,
      ended_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ai_findings (
      id TEXT PRIMARY KEY,
      mission_id TEXT NOT NULL,
      source_engine TEXT NOT NULL CHECK(source_engine IN ('LOCAL_HEURISTIC', 'DETERMINISTIC_RULE_ENGINE', 'ACTUAL_TEST_EVIDENCE')),
      status TEXT NOT NULL CHECK(status IN ('UNCONFIRMED_AI_FINDING', 'CONFIRMED_EVIDENCE', 'DETERMINISTIC_ALERT')),
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL,
      evidence_ref TEXT,
      created_at TEXT NOT NULL
    );

    -- ==================== DEFENSE RUNTIME MANAGER TABLES ====================
    CREATE TABLE IF NOT EXISTS defense_systems (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      publisher TEXT NOT NULL,
      project_id TEXT NOT NULL,
      version TEXT NOT NULL,
      package_name TEXT NOT NULL,
      package_hash TEXT NOT NULL,
      developer_signature TEXT NOT NULL,
      runtime_type TEXT NOT NULL,
      entry_point TEXT NOT NULL,
      startup_executable TEXT NOT NULL,
      startup_args_json TEXT NOT NULL,
      working_directory TEXT NOT NULL,
      env_vars_json TEXT NOT NULL,
      startup_timeout_ms INTEGER NOT NULL DEFAULT 10000,
      health_check_json TEXT NOT NULL,
      shutdown_method TEXT NOT NULL,
      resource_limits_json TEXT NOT NULL,
      network_profile TEXT NOT NULL,
      readiness_state TEXT NOT NULL,
      config_approved_by TEXT,
      config_approved_at TEXT,
      pid INTEGER,
      health_port INTEGER,
      last_health_check_at TEXT,
      last_health_summary TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS health_checks (
      id TEXT PRIMARY KEY,
      defense_id TEXT NOT NULL,
      overall_ready INTEGER NOT NULL,
      readiness_state TEXT NOT NULL,
      signals_json TEXT NOT NULL,
      checked_at TEXT NOT NULL,
      FOREIGN KEY (defense_id) REFERENCES defense_systems(id)
    );

    CREATE TABLE IF NOT EXISTS runtime_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      defense_id TEXT NOT NULL,
      source TEXT NOT NULL CHECK(source IN ('TARGET_DEFENSE', 'BLUE_TEAM_MONITOR', 'RUNTIME_MANAGER')),
      level TEXT NOT NULL,
      event_type TEXT NOT NULL,
      message TEXT NOT NULL,
      meta_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    -- ==================== BM-DDOS NEXUS TABLES (ISOLATED FROM CORE ADMIN) ====================
    CREATE TABLE IF NOT EXISTS nexus_users (
      id TEXT PRIMARY KEY,
      handle TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      bio TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('user', 'developer', 'moderator')),
      developer_mode INTEGER NOT NULL DEFAULT 0,
      email_verified INTEGER NOT NULL DEFAULT 0,
      email_verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED_NO_SMTP',
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS nexus_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      device_label TEXT NOT NULL,
      ip_address TEXT,
      expires_at TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES nexus_users(id)
    );

    CREATE TABLE IF NOT EXISTS publisher_keys (
      key_id TEXT PRIMARY KEY,
      developer_id TEXT NOT NULL,
      public_key_pem TEXT NOT NULL,
      private_key_pem TEXT NOT NULL,
      fingerprint TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'ROTATED', 'REVOKED')),
      created_at TEXT NOT NULL,
      FOREIGN KEY (developer_id) REFERENCES nexus_users(id)
    );

    CREATE TABLE IF NOT EXISTS projects (
      id TEXT PRIMARY KEY,
      package_id TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      tagline TEXT NOT NULL,
      description TEXT NOT NULL,
      category TEXT NOT NULL,
      execution_model TEXT NOT NULL CHECK(execution_model IN ('BMDDOS_EXECUTABLE', 'EXTERNAL_DISTRIBUTION_ONLY')),
      artifact_kind TEXT NOT NULL CHECK(artifact_kind IN ('SOURCE_PACKAGE', 'RUNTIME_PACKAGE')),
      developer_id TEXT NOT NULL,
      license_spdx TEXT NOT NULL,
      source_repository TEXT NOT NULL,
      supported_platforms_json TEXT NOT NULL,
      required_bmddos_api TEXT NOT NULL,
      screenshots_json TEXT NOT NULL,
      original_project_id TEXT,
      fork_parent_release TEXT,
      fork_changelog TEXT,
      security_review_status TEXT NOT NULL DEFAULT 'NOT_REVIEWED',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (developer_id) REFERENCES nexus_users(id)
    );

    CREATE TABLE IF NOT EXISTS releases (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      version TEXT NOT NULL,
      release_notes TEXT NOT NULL,
      manifest_json TEXT NOT NULL,
      artifact_cid TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      package_size INTEGER NOT NULL,
      publisher_key_id TEXT NOT NULL,
      release_signature TEXT NOT NULL,
      permissions_json TEXT NOT NULL,
      dependencies_json TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      revoked_reason TEXT,
      created_at TEXT NOT NULL,
      UNIQUE(project_id, version),
      FOREIGN KEY (project_id) REFERENCES projects(id)
    );

    CREATE TABLE IF NOT EXISTS artifacts (
      cid TEXT PRIMARY KEY,
      sha256 TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      content_base64 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS badges (
      id TEXT PRIMARY KEY,
      target_type TEXT NOT NULL CHECK(target_type IN ('DEVELOPER', 'PROJECT', 'RELEASE')),
      target_id TEXT NOT NULL,
      badge_type TEXT NOT NULL CHECK(badge_type IN ('VERIFIED_DEVELOPER', 'OFFICIAL_PROJECT', 'SIGNED_RELEASE', 'SECURITY_REVIEWED')),
      reviewed_version TEXT,
      criteria_summary TEXT NOT NULL,
      granted_by TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'REVOKED')),
      created_at TEXT NOT NULL,
      revoked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS reviews (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      rating INTEGER NOT NULL CHECK(rating >= 1 AND rating <= 5),
      comment TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE(project_id, user_id),
      FOREIGN KEY (project_id) REFERENCES projects(id),
      FOREIGN KEY (user_id) REFERENCES nexus_users(id)
    );

    CREATE TABLE IF NOT EXISTS favorites (
      user_id TEXT NOT NULL,
      project_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (user_id, project_id)
    );

    CREATE TABLE IF NOT EXISTS follows (
      follower_id TEXT NOT NULL,
      developer_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (follower_id, developer_id)
    );

    CREATE TABLE IF NOT EXISTS installs (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      release_version TEXT NOT NULL,
      user_id TEXT,
      install_source TEXT NOT NULL,
      verified_sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS abuse_reports (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      reporter_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    -- ==================== DESKTOP CONNECTOR & EXTENSION RUNTIME ====================
    CREATE TABLE IF NOT EXISTS desktop_pairings (
      id TEXT PRIMARY KEY,
      pairing_code TEXT NOT NULL,
      origin TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
      token_hash TEXT,
      approved_by TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS install_intents (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      project_name TEXT NOT NULL,
      release_version TEXT NOT NULL,
      artifact_cid TEXT NOT NULL,
      nonce TEXT UNIQUE NOT NULL,
      status TEXT NOT NULL,
      requested_permissions_json TEXT NOT NULL,
      dependencies_json TEXT NOT NULL,
      signature_verified INTEGER NOT NULL DEFAULT 0,
      trust_store_matched INTEGER NOT NULL DEFAULT 0,
      hash_verified INTEGER NOT NULL DEFAULT 0,
      p2p_summary_json TEXT,
      error_message TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS extension_installations (
      id TEXT PRIMARY KEY,
      project_id TEXT UNIQUE NOT NULL,
      package_id TEXT NOT NULL,
      project_name TEXT NOT NULL,
      version TEXT NOT NULL,
      previous_version TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      isolation_mode TEXT NOT NULL,
      granted_permissions_json TEXT NOT NULL,
      manifest_sha256 TEXT NOT NULL,
      signer_fingerprint TEXT NOT NULL,
      installed_path TEXT NOT NULL,
      status TEXT NOT NULL,
      installed_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS p2p_seeder_settings (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      enabled INTEGER NOT NULL DEFAULT 0,
      max_upload_kbps INTEGER NOT NULL DEFAULT 512,
      max_storage_mb INTEGER NOT NULL DEFAULT 512,
      schedule_window TEXT NOT NULL DEFAULT '00:00-23:59',
      max_concurrent_peers INTEGER NOT NULL DEFAULT 4,
      pause_on_metered INTEGER NOT NULL DEFAULT 1,
      pause_on_battery_saver INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );
  `);

  const existing = db.prepare('SELECT version FROM schema_migrations WHERE version = 1').get();
  if (!existing) {
    db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
      1,
      'v2_0_initial_integrated_schema',
      new Date().toISOString()
    );
  }

  const seederRow = db.prepare('SELECT id FROM p2p_seeder_settings WHERE id = 1').get();
  if (!seederRow) {
    db.prepare(
      `INSERT INTO p2p_seeder_settings
      (id, enabled, max_upload_kbps, max_storage_mb, schedule_window, max_concurrent_peers, pause_on_metered, pause_on_battery_saver, updated_at)
      VALUES (1, 0, 512, 512, '00:00-23:59', 4, 1, 1, ?)`
    ).run(new Date().toISOString());
  }
}

function ensureCoreSigningKey(db: DatabaseSync) {
  const existing = db
    .prepare(
      `SELECT key_id, public_key_pem, private_key_pem, fingerprint FROM trust_store_keys
       WHERE owner_type = 'CORE_AUTHORITY' AND status = 'TRUSTED' ORDER BY created_at DESC LIMIT 1`
    )
    .get() as
    | { key_id: string; public_key_pem: string; private_key_pem: string; fingerprint: string }
    | undefined;

  if (existing && existing.private_key_pem) {
    return {
      keyId: existing.key_id,
      publicKeyPem: existing.public_key_pem,
      privateKeyPem: existing.private_key_pem,
      fingerprint: existing.fingerprint,
    };
  }

  const kp = generateEd25519KeyPair('core_auth');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO trust_store_keys (key_id, owner_type, owner_name, public_key_pem, private_key_pem, fingerprint, status, created_at, updated_at)
     VALUES (?, 'CORE_AUTHORITY', 'BM-DDOS v2.0 Local Evidence Authority', ?, ?, ?, 'TRUSTED', ?, ?)`
  ).run(kp.keyId, kp.publicKeyPem, kp.privateKeyPem, kp.fingerprint, now, now);

  return kp;
}

export function appendEvidence(
  ctx: DbContext,
  category: string,
  actor: string,
  payload: Record<string, unknown>
): EvidenceEntry {
  const last = ctx.db
    .prepare('SELECT entry_hash FROM evidence_chain ORDER BY id DESC LIMIT 1')
    .get() as { entry_hash: string } | undefined;

  const prevHash = last ? last.entry_hash : '0'.repeat(64);
  const entryUuid = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const payloadJson = JSON.stringify(payload);
  const entryHash = computeChainHash(prevHash, entryUuid, category, actor, payloadJson, createdAt);
  const signatureHex = signPayloadEd25519(entryHash, ctx.coreSigningKey.privateKeyPem);

  const info = ctx.db
    .prepare(
      `INSERT INTO evidence_chain
      (entry_uuid, category, actor, payload_json, prev_hash, entry_hash, signer_key_id, signature_hex, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      entryUuid,
      category,
      actor,
      payloadJson,
      prevHash,
      entryHash,
      ctx.coreSigningKey.keyId,
      signatureHex,
      createdAt
    );

  return {
    id: Number(info.lastInsertRowid),
    entry_uuid: entryUuid,
    category,
    actor,
    payload_json: payloadJson,
    prev_hash: prevHash,
    entry_hash: entryHash,
    signer_key_id: ctx.coreSigningKey.keyId,
    signature_hex: signatureHex,
    created_at: createdAt,
  };
}

export function verifyEvidenceChain(ctx: DbContext): {
  valid: boolean;
  checkedEntries: number;
  failures: string[];
} {
  const rows = ctx.db
    .prepare('SELECT * FROM evidence_chain ORDER BY id ASC')
    .all() as unknown as EvidenceEntry[];

  const keys = ctx.db
    .prepare('SELECT key_id, public_key_pem, fingerprint, status FROM trust_store_keys')
    .all() as unknown as Array<{ key_id: string; public_key_pem: string; fingerprint: string; status: string }>;

  const keyMap = new Map(keys.map((k) => [k.key_id, k]));
  const failures: string[] = [];
  let expectedPrev = '0'.repeat(64);

  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      failures.push(`Entry #${row.id} (${row.entry_uuid}) prev_hash mismatch`);
    }
    const recomputed = computeChainHash(
      row.prev_hash,
      row.entry_uuid,
      row.category,
      row.actor,
      row.payload_json,
      row.created_at
    );
    if (recomputed !== row.entry_hash) {
      failures.push(`Entry #${row.id} (${row.entry_uuid}) entry_hash tampered`);
    }
    const trustKey = keyMap.get(row.signer_key_id);
    if (!trustKey) {
      failures.push(`Entry #${row.id} signed by unknown key ${row.signer_key_id} (not in Trust Store)`);
    } else {
      if (trustKey.status === 'REVOKED') {
        failures.push(`Entry #${row.id} signed by REVOKED key ${row.signer_key_id}`);
      }
      const fp = computePublicKeyFingerprint(trustKey.public_key_pem);
      if (fp !== trustKey.fingerprint) {
        failures.push(`Trust Store fingerprint mismatch for key ${row.signer_key_id}`);
      }
      if (!verifyPayloadEd25519(row.entry_hash, row.signature_hex, trustKey.public_key_pem)) {
        failures.push(`Entry #${row.id} Ed25519 signature verification failed`);
      }
    }
    expectedPrev = row.entry_hash;
  }

  return {
    valid: failures.length === 0,
    checkedEntries: rows.length,
    failures,
  };
}

export function logAuditEvent(
  ctx: DbContext,
  actorDomain: 'CORE' | 'NEXUS' | 'RUNTIME' | 'P2P' | 'SYSTEM',
  actorId: string,
  action: string,
  target: string,
  outcome: string,
  detail: Record<string, unknown>,
  ipAddress = '127.0.0.1'
): void {
  ctx.db
    .prepare(
      `INSERT INTO audit_events (actor_domain, actor_id, action, target, outcome, detail_json, ip_address, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(actorDomain, actorId, action, target, outcome, JSON.stringify(detail), ipAddress, new Date().toISOString());
}

export function listTrustStoreKeys(ctx: DbContext): TrustStoreKey[] {
  return ctx.db
    .prepare(
      `SELECT key_id, owner_type, owner_name, public_key_pem, fingerprint, status, revoked_reason, created_at, updated_at
       FROM trust_store_keys ORDER BY created_at DESC`
    )
    .all() as unknown as TrustStoreKey[];
}
