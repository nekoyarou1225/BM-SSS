import crypto from 'node:crypto';
import type { DbContext } from './db';
import { appendEvidence, logAuditEvent } from './db';
import {
  canonicalManifestBody,
  compareSemver,
  computeArtifactCid,
  computePublicKeyFingerprint,
  generateEd25519KeyPair,
  isLicenseForkAllowed,
  sha256Hex,
  signPayloadEd25519,
  verifyPayloadEd25519,
} from './crypto';
import { validateSafeExternalUrl } from './security';
import { createDeterministicPackagePayload, type LocalP2PNetwork } from './p2pNetwork';
import type {
  BadgeType,
  ExtensionPermission,
  NexusCategory,
  NexusManifest,
  NexusProjectSummary,
} from '../shared/types';

export class NexusService {
  private ctx: DbContext;
  private p2p: LocalP2PNetwork;

  constructor(ctx: DbContext, p2p: LocalP2PNetwork) {
    this.ctx = ctx;
    this.p2p = p2p;
  }

  private getProjectBadges(projectId: string, developerId: string): BadgeType[] {
    const rows = this.ctx.db
      .prepare(
        `SELECT DISTINCT badge_type FROM badges
         WHERE status = 'ACTIVE'
           AND ((target_type = 'PROJECT' AND target_id = ?) OR (target_type = 'DEVELOPER' AND target_id = ?))`
      )
      .all(projectId, developerId) as Array<{ badge_type: BadgeType }>;
    return rows.map((r) => r.badge_type);
  }

  verifyReleaseSignatureAgainstTrustStore(manifest: NexusManifest): {
    signature_status: NexusProjectSummary['signature_status'];
    trust_store_matched: boolean;
    reason: string;
  } {
    const trustRow = this.ctx.db
      .prepare('SELECT public_key_pem, fingerprint, status FROM trust_store_keys WHERE key_id = ?')
      .get(manifest.publisher_key_id) as { public_key_pem: string; fingerprint: string; status: string } | undefined;

    if (!trustRow) {
      return {
        signature_status: 'UNTRUSTED_KEY',
        trust_store_matched: false,
        reason: `Publisher key ${manifest.publisher_key_id} is not present in BM-DDOS Trust Store`,
      };
    }
    if (trustRow.status === 'REVOKED') {
      return {
        signature_status: 'KEY_REVOKED',
        trust_store_matched: false,
        reason: `Publisher key ${manifest.publisher_key_id} has been REVOKED`,
      };
    }
    const actualFp = computePublicKeyFingerprint(trustRow.public_key_pem);
    if (actualFp !== trustRow.fingerprint || actualFp !== manifest.publisher_public_key_fingerprint) {
      return {
        signature_status: 'UNTRUSTED_KEY',
        trust_store_matched: false,
        reason: 'Public key fingerprint does not match Trust Store anchor',
      };
    }

    const { release_signature, ...unsignedBody } = manifest;
    const valid = verifyPayloadEd25519(canonicalManifestBody(unsignedBody), release_signature, trustRow.public_key_pem);
    if (!valid) {
      return {
        signature_status: 'UNSIGNED',
        trust_store_matched: false,
        reason: 'Ed25519 release signature verification failed',
      };
    }

    return {
      signature_status: 'VERIFIED_TRUSTED_KEY',
      trust_store_matched: true,
      reason: 'Ed25519 signature verified against trusted key in BM-DDOS Trust Store (note: valid signature proves provenance, not guaranteed software safety)',
    };
  }

  hydrateProjectSummary(row: Record<string, unknown>): NexusProjectSummary {
    const projectId = String(row.id);
    const developerId = String(row.developer_id);
    const latestRel = this.ctx.db
      .prepare('SELECT * FROM releases WHERE project_id = ? AND revoked = 0 ORDER BY created_at DESC LIMIT 1')
      .get(projectId) as Record<string, unknown> | undefined;

    const installRow = this.ctx.db
      .prepare('SELECT COUNT(*) as cnt FROM installs WHERE project_id = ?')
      .get(projectId) as { cnt: number };

    const ratingRow = this.ctx.db
      .prepare('SELECT AVG(rating) as avg_rating, COUNT(*) as cnt FROM reviews WHERE project_id = ?')
      .get(projectId) as { avg_rating: number | null; cnt: number };

    const forkRow = this.ctx.db
      .prepare('SELECT COUNT(*) as cnt FROM projects WHERE original_project_id = ?')
      .get(projectId) as { cnt: number };

    const favRow = this.ctx.db
      .prepare('SELECT COUNT(*) as cnt FROM favorites WHERE project_id = ?')
      .get(projectId) as { cnt: number };

    let sigStatus: NexusProjectSummary['signature_status'] = 'UNSIGNED';
    let peers = 0;
    let downloadSize = 0;
    let permissions: ExtensionPermission[] = [];
    let dependencies: string[] = [];

    if (latestRel) {
      const manifest = JSON.parse(String(latestRel.manifest_json)) as NexusManifest;
      sigStatus = this.verifyReleaseSignatureAgainstTrustStore(manifest).signature_status;
      peers = this.p2p.getAvailableProviderCount(String(latestRel.artifact_cid));
      downloadSize = Number(latestRel.package_size || 0);
      permissions = JSON.parse(String(latestRel.permissions_json || '[]'));
      dependencies = JSON.parse(String(latestRel.dependencies_json || '[]'));
    }

    return {
      id: projectId,
      package_id: String(row.package_id),
      name: String(row.name),
      tagline: String(row.tagline),
      description: String(row.description),
      category: String(row.category) as NexusCategory,
      execution_model: String(row.execution_model) as NexusProjectSummary['execution_model'],
      artifact_kind: String(row.artifact_kind) as NexusProjectSummary['artifact_kind'],
      developer_id: developerId,
      developer_handle: String(row.developer_handle || ''),
      developer_display_name: String(row.developer_display_name || ''),
      license_spdx: String(row.license_spdx),
      source_repository: String(row.source_repository),
      supported_platforms: JSON.parse(String(row.supported_platforms_json || '[]')),
      required_bmddos_api: String(row.required_bmddos_api || '>=2.0.0'),
      latest_version: latestRel ? String(latestRel.version) : '0.0.0',
      release_date: latestRel ? String(latestRel.created_at) : String(row.created_at),
      updated_at: String(row.updated_at),
      install_count: Number(installRow.cnt || 0),
      rating_avg: ratingRow.avg_rating !== null ? Math.round(Number(ratingRow.avg_rating) * 10) / 10 : null,
      rating_count: Number(ratingRow.cnt || 0),
      available_peers: peers,
      seeder_status: peers > 0 ? 'ONLINE_LOCAL_LOOPBACK' : 'NO_SEEDERS',
      download_size_bytes: downloadSize,
      badges: this.getProjectBadges(projectId, developerId),
      signature_status: sigStatus,
      security_review_status: String(row.security_review_status) as NexusProjectSummary['security_review_status'],
      original_project_id: row.original_project_id ? String(row.original_project_id) : null,
      fork_parent_release: row.fork_parent_release ? String(row.fork_parent_release) : null,
      fork_count: Number(forkRow.cnt || 0),
      favorite_count: Number(favRow.cnt || 0),
      permissions,
      dependencies,
      screenshots: JSON.parse(String(row.screenshots_json || '[]')),
    };
  }

  listProjects(filters: {
    q?: string;
    category?: string;
    official?: boolean;
    sort?: 'recent' | 'trending' | 'name';
    developerId?: string;
  } = {}): NexusProjectSummary[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters.q && filters.q.trim()) {
      clauses.push('(LOWER(p.name) LIKE ? OR LOWER(p.tagline) LIKE ? OR LOWER(p.description) LIKE ? OR LOWER(p.package_id) LIKE ?)');
      const term = `%${filters.q.trim().toLowerCase()}%`;
      params.push(term, term, term, term);
    }
    if (filters.category && filters.category !== 'All') {
      clauses.push('p.category = ?');
      params.push(filters.category);
    }
    if (filters.developerId) {
      clauses.push('p.developer_id = ?');
      params.push(filters.developerId);
    }

    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.ctx.db
      .prepare(
        `SELECT p.*, u.handle as developer_handle, u.display_name as developer_display_name
         FROM projects p
         JOIN nexus_users u ON u.id = p.developer_id
         ${where}
         ORDER BY p.updated_at DESC`
      )
      .all(...params) as Array<Record<string, unknown>>;

    let results = rows.map((r) => this.hydrateProjectSummary(r));

    if (filters.official) {
      results = results.filter((p) => p.badges.includes('OFFICIAL_PROJECT'));
    }

    if (filters.sort === 'trending') {
      // Strictly computed from real DB events (installs + favorites + reviews) — never fabricated
      results.sort((a, b) => (b.install_count * 3 + b.favorite_count * 2 + b.rating_count) - (a.install_count * 3 + a.favorite_count * 2 + a.rating_count));
    } else if (filters.sort === 'name') {
      results.sort((a, b) => a.name.localeCompare(b.name));
    }

    return results;
  }

  getProjectDetail(projectId: string) {
    const row = this.ctx.db
      .prepare(
        `SELECT p.*, u.handle as developer_handle, u.display_name as developer_display_name, u.bio as developer_bio
         FROM projects p JOIN nexus_users u ON u.id = p.developer_id WHERE p.id = ?`
      )
      .get(projectId) as Record<string, unknown> | undefined;

    if (!row) return null;

    const summary = this.hydrateProjectSummary(row);
    const releases = this.ctx.db
      .prepare('SELECT * FROM releases WHERE project_id = ? ORDER BY created_at DESC')
      .all(projectId) as Array<Record<string, unknown>>;

    const reviews = this.ctx.db
      .prepare(
        `SELECT r.id, r.rating, r.comment, r.created_at, u.handle as reviewer_handle, u.display_name as reviewer_name
         FROM reviews r JOIN nexus_users u ON u.id = r.user_id
         WHERE r.project_id = ? ORDER BY r.created_at DESC`
      )
      .all(projectId) as Array<Record<string, unknown>>;

    const badgeRecords = this.ctx.db
      .prepare(
        `SELECT * FROM badges
         WHERE (target_type = 'PROJECT' AND target_id = ?) OR (target_type = 'DEVELOPER' AND target_id = ?)
         ORDER BY created_at DESC`
      )
      .all(projectId, summary.developer_id) as Array<Record<string, unknown>>;

    const forks = this.ctx.db
      .prepare(
        `SELECT p.id, p.name, p.package_id, p.fork_parent_release, p.fork_changelog, p.created_at, u.handle as developer_handle
         FROM projects p JOIN nexus_users u ON u.id = p.developer_id
         WHERE p.original_project_id = ? ORDER BY p.created_at DESC`
      )
      .all(projectId) as Array<Record<string, unknown>>;

    let parentProject: Record<string, unknown> | null = null;
    if (summary.original_project_id) {
      parentProject =
        (this.ctx.db
          .prepare('SELECT id, name, package_id, license_spdx, description FROM projects WHERE id = ?')
          .get(summary.original_project_id) as Record<string, unknown> | undefined) ?? null;
    }

    return {
      ...summary,
      developer_bio: String(row.developer_bio || ''),
      fork_changelog: row.fork_changelog ? String(row.fork_changelog) : null,
      parent_project: parentProject,
      releases: releases.map((r) => ({
        id: String(r.id),
        version: String(r.version),
        release_notes: String(r.release_notes),
        manifest: JSON.parse(String(r.manifest_json)) as NexusManifest,
        artifact_cid: String(r.artifact_cid),
        sha256: String(r.sha256),
        package_size: Number(r.package_size),
        revoked: Boolean(r.revoked),
        revoked_reason: r.revoked_reason ? String(r.revoked_reason) : null,
        created_at: String(r.created_at),
      })),
      reviews,
      badge_audit_records: badgeRecords,
      forks,
    };
  }

  ensureDeveloperKey(developerId: string): { key_id: string; public_key_pem: string; private_key_pem: string; fingerprint: string } {
    const existing = this.ctx.db
      .prepare("SELECT * FROM publisher_keys WHERE developer_id = ? AND status = 'ACTIVE' ORDER BY created_at DESC LIMIT 1")
      .get(developerId) as
      | { key_id: string; public_key_pem: string; private_key_pem: string; fingerprint: string }
      | undefined;

    if (existing) return existing;

    const dev = this.ctx.db.prepare('SELECT handle, display_name FROM nexus_users WHERE id = ?').get(developerId) as
      | { handle: string; display_name: string }
      | undefined;
    if (!dev) throw new Error('Developer account not found');

    const kp = generateEd25519KeyPair(`pub_${dev.handle.replace(/[^a-z0-9]/g, '').slice(0, 12)}`);
    const now = new Date().toISOString();

    this.ctx.db
      .prepare(
        `INSERT INTO publisher_keys (key_id, developer_id, public_key_pem, private_key_pem, fingerprint, status, created_at)
         VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)`
      )
      .run(kp.keyId, developerId, kp.publicKeyPem, kp.privateKeyPem, kp.fingerprint, now);

    // Pin public key in Core Trust Store (never storing private key in Trust Store)
    this.ctx.db
      .prepare(
        `INSERT INTO trust_store_keys (key_id, owner_type, owner_name, public_key_pem, private_key_pem, fingerprint, status, created_at, updated_at)
         VALUES (?, 'NEXUS_PUBLISHER', ?, ?, NULL, ?, 'TRUSTED', ?, ?)`
      )
      .run(kp.keyId, dev.display_name, kp.publicKeyPem, kp.fingerprint, now, now);

    return {
      key_id: kp.keyId,
      public_key_pem: kp.publicKeyPem,
      private_key_pem: kp.privateKeyPem,
      fingerprint: kp.fingerprint,
    };
  }

  publishProjectAndRelease(
    developerId: string,
    input: {
      package_id: string;
      name: string;
      tagline: string;
      description: string;
      category: NexusCategory;
      execution_model: 'BMDDOS_EXECUTABLE' | 'EXTERNAL_DISTRIBUTION_ONLY';
      artifact_kind: 'SOURCE_PACKAGE' | 'RUNTIME_PACKAGE';
      license_spdx: string;
      source_repository: string;
      supported_platforms: string[];
      version: string;
      release_notes: string;
      permissions: ExtensionPermission[];
      dependencies: string[];
      rights_confirmed: boolean;
      code_content?: string;
    }
  ) {
    if (!input.rights_confirmed) {
      throw new Error('Explicit rights and redistribution confirmation is required before publishing');
    }
    if (!input.license_spdx || input.license_spdx.trim().toLowerCase() === 'unknown') {
      throw new Error('Publishing software with unknown license is restricted');
    }
    if (!/^[a-z0-9]+(\.[a-z0-9-]+){1,5}$/.test(input.package_id.trim())) {
      throw new Error('package_id must use reverse-DNS notation (e.g. dev.team.my-tool)');
    }
    if (!/^\d+\.\d+\.\d+$/.test(input.version.trim())) {
      throw new Error('version must follow semver format (e.g. 1.0.0)');
    }

    const repoCheck = validateSafeExternalUrl(input.source_repository);
    if (!repoCheck.ok) {
      throw new Error(`Invalid source repository URL: ${repoCheck.reason}`);
    }

    const devKey = this.ensureDeveloperKey(developerId);
    const now = new Date().toISOString();
    const projectId = `proj_${crypto.randomBytes(6).toString('hex')}`;

    const payload = createDeterministicPackagePayload(projectId, input.version.trim(), {
      'README.md': `# ${input.name}\n${input.description}`,
      'entry.mjs': input.code_content || `export const pkg = ${JSON.stringify(input.package_id)};`,
    });
    const sha256 = sha256Hex(payload);
    const cid = computeArtifactCid(payload);

    const manifestBody: Omit<NexusManifest, 'release_signature'> = {
      manifest_version: '2.0.0',
      project_id: projectId,
      package_id: input.package_id.trim(),
      project_name: input.name.trim(),
      version: input.version.trim(),
      publisher_id: developerId,
      publisher_key_id: devKey.key_id,
      publisher_public_key_fingerprint: devKey.fingerprint,
      category: input.category,
      execution_model: input.execution_model,
      artifact_kind: input.artifact_kind,
      description: input.description.trim(),
      supported_platforms: input.supported_platforms.length ? input.supported_platforms : ['linux-x64'],
      required_bmddos_api: '>=2.0.0',
      artifact_cid: cid,
      sha256,
      package_size: payload.length,
      dependencies: input.dependencies,
      dependency_hashes: {},
      permissions: input.permissions,
      license_spdx: input.license_spdx.trim(),
      source_repository: input.source_repository.trim(),
      original_project_id: null,
      fork_parent_release: null,
      created_at: now,
    };

    const signature = signPayloadEd25519(canonicalManifestBody(manifestBody), devKey.private_key_pem);
    const fullManifest: NexusManifest = { ...manifestBody, release_signature: signature };

    this.ctx.db
      .prepare('INSERT OR IGNORE INTO artifacts (cid, sha256, size_bytes, content_base64, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(cid, sha256, payload.length, payload.toString('base64'), now);

    this.ctx.db
      .prepare(
        `INSERT INTO projects (
          id, package_id, name, tagline, description, category, execution_model, artifact_kind,
          developer_id, license_spdx, source_repository, supported_platforms_json, required_bmddos_api,
          screenshots_json, security_review_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '>=2.0.0', '[]', 'PENDING', ?, ?)`
      )
      .run(
        projectId,
        input.package_id.trim(),
        input.name.trim(),
        input.tagline.trim(),
        input.description.trim(),
        input.category,
        input.execution_model,
        input.artifact_kind,
        developerId,
        input.license_spdx.trim(),
        input.source_repository.trim(),
        JSON.stringify(manifestBody.supported_platforms),
        now,
        now
      );

    this.ctx.db
      .prepare(
        `INSERT INTO releases (
          id, project_id, version, release_notes, manifest_json, artifact_cid, sha256, package_size,
          publisher_key_id, release_signature, permissions_json, dependencies_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        `rel_${crypto.randomBytes(6).toString('hex')}`,
        projectId,
        input.version.trim(),
        input.release_notes.trim() || `Release ${input.version.trim()}`,
        JSON.stringify(fullManifest),
        cid,
        sha256,
        payload.length,
        devKey.key_id,
        signature,
        JSON.stringify(input.permissions),
        JSON.stringify(input.dependencies),
        now
      );

    this.ctx.db
      .prepare(
        `INSERT INTO badges (id, target_type, target_id, badge_type, reviewed_version, criteria_summary, granted_by, status, created_at)
         VALUES (?, 'PROJECT', ?, 'SIGNED_RELEASE', ?, 'Ed25519 signature verified at publish time', 'SYSTEM_VERIFIER', 'ACTIVE', ?)`
      )
      .run(`bdg_${crypto.randomBytes(6).toString('hex')}`, projectId, input.version.trim(), now);

    const p2pAnnouncement = this.p2p.announceContent(cid, payload);

    logAuditEvent(this.ctx, 'NEXUS', developerId, 'PROJECT_PUBLISHED', projectId, 'SUCCESS', {
      package_id: input.package_id,
      version: input.version,
      cid,
      sha256,
      providers: p2pAnnouncement.providers,
    });
    appendEvidence(this.ctx, 'NEXUS_RELEASE_PUBLISHED', developerId, {
      project_id: projectId,
      version: input.version,
      cid,
      sha256,
      signer_key_id: devKey.key_id,
    });

    return {
      project: this.getProjectDetail(projectId),
      manifest: fullManifest,
      p2p_announcement: p2pAnnouncement,
    };
  }

  /**
   * Publishes an immutable new version for an existing project (blocks overwriting an existing version).
   */
  publishNewRelease(
    developerId: string,
    projectId: string,
    input: {
      version: string;
      release_notes: string;
      permissions?: ExtensionPermission[];
      dependencies?: string[];
      code_content?: string;
    }
  ) {
    const proj = this.ctx.db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId) as
      | Record<string, unknown>
      | undefined;
    if (!proj) throw new Error('Project not found');
    if (String(proj.developer_id) !== developerId) {
      throw Object.assign(new Error('Only the project owner can publish releases'), { statusCode: 403 });
    }
    if (!/^\d+\.\d+\.\d+$/.test(input.version.trim())) {
      throw new Error('Version must follow semver format (e.g. 1.1.0)');
    }

    const existingVer = this.ctx.db
      .prepare('SELECT id FROM releases WHERE project_id = ? AND version = ?')
      .get(projectId, input.version.trim());
    if (existingVer) {
      throw Object.assign(
        new Error(`Release immutability violation: version ${input.version} already exists and cannot be overwritten`),
        { statusCode: 409 }
      );
    }

    const latest = this.ctx.db
      .prepare('SELECT * FROM releases WHERE project_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(projectId) as Record<string, unknown> | undefined;

    if (latest && compareSemver(input.version.trim(), String(latest.version)) <= 0) {
      throw Object.assign(
        new Error(`Version ${input.version} must be strictly greater than latest version ${latest.version}`),
        { statusCode: 400 }
      );
    }

    const devKey = this.ensureDeveloperKey(developerId);
    const now = new Date().toISOString();
    const permissions = input.permissions ?? (latest ? JSON.parse(String(latest.permissions_json)) : []);
    const dependencies = input.dependencies ?? (latest ? JSON.parse(String(latest.dependencies_json)) : []);

    const payload = createDeterministicPackagePayload(projectId, input.version.trim(), {
      'CHANGELOG.md': input.release_notes,
      'entry.mjs': input.code_content || `export const version = ${JSON.stringify(input.version.trim())};`,
    });
    const sha256 = sha256Hex(payload);
    const cid = computeArtifactCid(payload);

    const manifestBody: Omit<NexusManifest, 'release_signature'> = {
      manifest_version: '2.0.0',
      project_id: projectId,
      package_id: String(proj.package_id),
      project_name: String(proj.name),
      version: input.version.trim(),
      publisher_id: developerId,
      publisher_key_id: devKey.key_id,
      publisher_public_key_fingerprint: devKey.fingerprint,
      category: String(proj.category) as NexusCategory,
      execution_model: String(proj.execution_model) as NexusManifest['execution_model'],
      artifact_kind: String(proj.artifact_kind) as NexusManifest['artifact_kind'],
      description: String(proj.description),
      supported_platforms: JSON.parse(String(proj.supported_platforms_json || '["linux-x64"]')),
      required_bmddos_api: String(proj.required_bmddos_api || '>=2.0.0'),
      artifact_cid: cid,
      sha256,
      package_size: payload.length,
      dependencies,
      dependency_hashes: {},
      permissions,
      license_spdx: String(proj.license_spdx),
      source_repository: String(proj.source_repository),
      original_project_id: proj.original_project_id ? String(proj.original_project_id) : null,
      fork_parent_release: proj.fork_parent_release ? String(proj.fork_parent_release) : null,
      created_at: now,
    };

    const signature = signPayloadEd25519(canonicalManifestBody(manifestBody), devKey.private_key_pem);
    const fullManifest: NexusManifest = { ...manifestBody, release_signature: signature };

    this.ctx.db
      .prepare('INSERT OR IGNORE INTO artifacts (cid, sha256, size_bytes, content_base64, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(cid, sha256, payload.length, payload.toString('base64'), now);

    this.ctx.db
      .prepare(
        `INSERT INTO releases (
          id, project_id, version, release_notes, manifest_json, artifact_cid, sha256, package_size,
          publisher_key_id, release_signature, permissions_json, dependencies_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        `rel_${crypto.randomBytes(6).toString('hex')}`,
        projectId,
        input.version.trim(),
        input.release_notes.trim(),
        JSON.stringify(fullManifest),
        cid,
        sha256,
        payload.length,
        devKey.key_id,
        signature,
        JSON.stringify(permissions),
        JSON.stringify(dependencies),
        now
      );

    this.ctx.db.prepare('UPDATE projects SET updated_at = ? WHERE id = ?').run(now, projectId);
    const p2pAnnouncement = this.p2p.announceContent(cid, payload);

    return { manifest: fullManifest, p2p_announcement: p2pAnnouncement };
  }

  /**
   * GitHub-style Forking with license verification, attribution preservation,
   * and zero automatic inheritance of Official / Security Reviewed badges!
   */
  forkProject(
    developerId: string,
    originalProjectId: string,
    input: {
      new_name: string;
      new_package_id: string;
      changelog: string;
      source_repository: string;
      new_version?: string;
    }
  ) {
    const orig = this.getProjectDetail(originalProjectId);
    if (!orig) throw new Error('Original project not found');

    if (!isLicenseForkAllowed(orig.license_spdx)) {
      throw Object.assign(
        new Error(`Fork blocked: source license "${orig.license_spdx}" does not explicitly permit derivative redistribution`),
        { statusCode: 403 }
      );
    }

    const repoCheck = validateSafeExternalUrl(input.source_repository);
    if (!repoCheck.ok) {
      throw new Error(`Invalid fork source repository URL: ${repoCheck.reason}`);
    }

    const devKey = this.ensureDeveloperKey(developerId);
    const now = new Date().toISOString();
    const forkId = `proj_${crypto.randomBytes(6).toString('hex')}`;
    const forkVersion = input.new_version?.trim() || '1.0.0';

    const payload = createDeterministicPackagePayload(forkId, forkVersion, {
      'ATTRIBUTION.md': `Forked from ${orig.name} (${orig.package_id}) v${orig.latest_version} by ${orig.developer_display_name} under ${orig.license_spdx}`,
      'CHANGELOG.md': input.changelog,
    });
    const sha256 = sha256Hex(payload);
    const cid = computeArtifactCid(payload);

    const manifestBody: Omit<NexusManifest, 'release_signature'> = {
      manifest_version: '2.0.0',
      project_id: forkId,
      package_id: input.new_package_id.trim(),
      project_name: input.new_name.trim(),
      version: forkVersion,
      publisher_id: developerId,
      publisher_key_id: devKey.key_id,
      publisher_public_key_fingerprint: devKey.fingerprint,
      category: 'Modified Software',
      execution_model: orig.execution_model,
      artifact_kind: orig.artifact_kind,
      description: `${orig.description}\n\n[Fork Changes]: ${input.changelog.trim()}`,
      supported_platforms: orig.supported_platforms,
      required_bmddos_api: orig.required_bmddos_api,
      artifact_cid: cid,
      sha256,
      package_size: payload.length,
      dependencies: orig.dependencies,
      dependency_hashes: {},
      permissions: orig.permissions,
      license_spdx: orig.license_spdx,
      source_repository: input.source_repository.trim(),
      original_project_id: orig.id,
      fork_parent_release: orig.latest_version,
      created_at: now,
    };

    const signature = signPayloadEd25519(canonicalManifestBody(manifestBody), devKey.private_key_pem);
    const fullManifest: NexusManifest = { ...manifestBody, release_signature: signature };

    this.ctx.db
      .prepare('INSERT OR IGNORE INTO artifacts (cid, sha256, size_bytes, content_base64, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(cid, sha256, payload.length, payload.toString('base64'), now);

    // Note: security_review_status resets to NOT_REVIEWED and NO OFFICIAL_PROJECT badge is copied!
    this.ctx.db
      .prepare(
        `INSERT INTO projects (
          id, package_id, name, tagline, description, category, execution_model, artifact_kind,
          developer_id, license_spdx, source_repository, supported_platforms_json, required_bmddos_api,
          screenshots_json, original_project_id, fork_parent_release, fork_changelog, security_review_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'Modified Software', ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, 'NOT_REVIEWED', ?, ?)`
      )
      .run(
        forkId,
        input.new_package_id.trim(),
        input.new_name.trim(),
        `Modified fork of ${orig.name} (v${orig.latest_version})`,
        manifestBody.description,
        orig.execution_model,
        orig.artifact_kind,
        developerId,
        orig.license_spdx,
        input.source_repository.trim(),
        JSON.stringify(orig.supported_platforms),
        orig.required_bmddos_api,
        orig.id,
        orig.latest_version,
        input.changelog.trim(),
        now,
        now
      );

    this.ctx.db
      .prepare(
        `INSERT INTO releases (
          id, project_id, version, release_notes, manifest_json, artifact_cid, sha256, package_size,
          publisher_key_id, release_signature, permissions_json, dependencies_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        `rel_${crypto.randomBytes(6).toString('hex')}`,
        forkId,
        forkVersion,
        input.changelog.trim(),
        JSON.stringify(fullManifest),
        cid,
        sha256,
        payload.length,
        devKey.key_id,
        signature,
        JSON.stringify(orig.permissions),
        JSON.stringify(orig.dependencies),
        now
      );

    this.ctx.db
      .prepare(
        `INSERT INTO badges (id, target_type, target_id, badge_type, reviewed_version, criteria_summary, granted_by, status, created_at)
         VALUES (?, 'PROJECT', ?, 'SIGNED_RELEASE', ?, 'Fork release signed by fork developer key (official/security badges NOT inherited)', 'SYSTEM_VERIFIER', 'ACTIVE', ?)`
      )
      .run(`bdg_${crypto.randomBytes(6).toString('hex')}`, forkId, forkVersion, now);

    this.p2p.announceContent(cid, payload);
    logAuditEvent(this.ctx, 'NEXUS', developerId, 'PROJECT_FORKED', forkId, 'SUCCESS', {
      original_project_id: orig.id,
      parent_release: orig.latest_version,
      license_spdx: orig.license_spdx,
    });

    return this.getProjectDetail(forkId);
  }
}
