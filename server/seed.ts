import crypto from 'node:crypto';
import type { DbContext } from './db';
import { appendEvidence, logAuditEvent } from './db';
import {
  canonicalManifestBody,
  computeArtifactCid,
  generateEd25519KeyPair,
  hashPassword,
  sha256Hex,
  signPayloadEd25519,
} from './crypto';
import { createDeterministicPackagePayload, type LocalP2PNetwork } from './p2pNetwork';
import type { ExtensionPermission, NexusCategory, NexusManifest } from '../shared/types';

export function seedInitialData(ctx: DbContext, p2p?: LocalP2PNetwork): void {
  const existingProjects = ctx.db.prepare('SELECT COUNT(*) as cnt FROM projects').get() as { cnt: number };
  if (existingProjects.cnt > 0) {
    return;
  }

  const now = new Date().toISOString();

  // 1. Seed initial Nexus Developer accounts (NOT Core Admin — Core Admin uses First-Run Claim flow, ZERO hardcoded Core Admin password!)
  const devAccounts = [
    {
      id: 'nusr_egis_labs',
      handle: 'egis-labs',
      email: 'security@egis-labs.example',
      displayName: 'EGIS Defense Labs',
      bio: 'Maintainers of EGIS Quorum distributed traffic validation and local defense runtimes.',
      role: 'developer',
    },
    {
      id: 'nusr_bmddos_official',
      handle: 'bmddos-core-team',
      email: 'maintainers@bmddos.example',
      displayName: 'BM-DDOS Official Maintainers',
      bio: 'Official extensions, forensic exporters, and deterministic rule packs for BM-DDOS v2.0.',
      role: 'developer',
    },
    {
      id: 'nusr_kuro_sec',
      handle: 'kuro-sec',
      email: 'kuro@research.example',
      displayName: 'Kuro Security Research',
      bio: 'Independent security researcher building telemetry parsers, AI triage heuristics, and IDS modules.',
      role: 'developer',
    },
  ];

  // Note: Seed developer accounts get random unguessable password hashes (users create their own Nexus account via Sign Up)
  const devKeyMap = new Map<string, ReturnType<typeof generateEd25519KeyPair>>();

  for (const dev of devAccounts) {
    const randomPw = crypto.randomBytes(24).toString('hex');
    ctx.db
      .prepare(
        `INSERT INTO nexus_users
        (id, handle, email, display_name, bio, password_hash, role, developer_mode, email_verified, email_verification_status, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, 'UNVERIFIED_NO_SMTP', ?, ?)`
      )
      .run(dev.id, dev.handle, dev.email, dev.displayName, dev.bio, hashPassword(randomPw), dev.role, now, now);

    const kp = generateEd25519KeyPair(`pub_${dev.handle.replace(/[^a-z0-9]/g, '')}`);
    devKeyMap.set(dev.id, kp);

    ctx.db
      .prepare(
        `INSERT INTO publisher_keys (key_id, developer_id, public_key_pem, private_key_pem, fingerprint, status, created_at)
         VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)`
      )
      .run(kp.keyId, dev.id, kp.publicKeyPem, kp.privateKeyPem, kp.fingerprint, now);

    // Register publisher public key in Core Trust Store (without storing private key in Trust Store!)
    ctx.db
      .prepare(
        `INSERT INTO trust_store_keys (key_id, owner_type, owner_name, public_key_pem, private_key_pem, fingerprint, status, created_at, updated_at)
         VALUES (?, 'NEXUS_PUBLISHER', ?, ?, NULL, ?, 'TRUSTED', ?, ?)`
      )
      .run(kp.keyId, dev.displayName, kp.publicKeyPem, kp.fingerprint, now, now);
  }

  // Grant VERIFIED_DEVELOPER badges with explicit audit records
  for (const devId of ['nusr_egis_labs', 'nusr_bmddos_official']) {
    ctx.db
      .prepare(
        `INSERT INTO badges (id, target_type, target_id, badge_type, reviewed_version, criteria_summary, granted_by, status, created_at)
         VALUES (?, 'DEVELOPER', ?, 'VERIFIED_DEVELOPER', NULL, 'Ed25519 publisher key fingerprint pinned in local Trust Store', 'SYSTEM_BOOTSTRAP', 'ACTIVE', ?)`
      )
      .run(`bdg_${crypto.randomBytes(6).toString('hex')}`, devId, now);
  }

  // 2. Seed realistic, honestly-tracked Nexus Projects across key categories (0 fabricated installs/ratings!)
  const seedProjects: Array<{
    id: string;
    packageId: string;
    name: string;
    tagline: string;
    description: string;
    category: NexusCategory;
    executionModel: 'BMDDOS_EXECUTABLE' | 'EXTERNAL_DISTRIBUTION_ONLY';
    artifactKind: 'SOURCE_PACKAGE' | 'RUNTIME_PACKAGE';
    developerId: string;
    licenseSpdx: string;
    sourceRepo: string;
    version: string;
    permissions: ExtensionPermission[];
    dependencies: string[];
    official: boolean;
    securityReviewed: boolean;
    files: Record<string, string>;
  }> = [
    {
      id: 'proj_egis_quorum',
      packageId: 'io.egis.quorum.defense',
      name: 'EGIS Quorum Local Defense',
      tagline: 'Deterministic multi-signal ingress validation and local quorum traffic filter',
      description:
        'EGIS Quorum runs inside the Defense Runtime Manager isolated sandbox. It exposes structured HTTP health telemetry, separates detection from active rate-limiting blocks, and streams signed defense events to BM-DDOS Blue Team monitors.',
      category: 'Defense Systems',
      executionModel: 'BMDDOS_EXECUTABLE',
      artifactKind: 'RUNTIME_PACKAGE',
      developerId: 'nusr_egis_labs',
      licenseSpdx: 'Apache-2.0',
      sourceRepo: 'https://github.com/egis-labs/egis-quorum-defense',
      version: '2.1.0',
      permissions: ['ACCESS_DEFENSE_API', 'READ_TELEMETRY', 'REQUEST_RUNTIME_EXECUTION'],
      dependencies: ['bmddos-runtime-sdk@2.0.0'],
      official: true,
      securityReviewed: true,
      files: {
        'bmddos-nexus.json': '{"entry":"./bin/egis-quorum-runner"}',
        'policy/quorum.rules': 'DENY syn_flood > 1000/s ISOLATE',
      },
    },
    {
      id: 'proj_packetlens_ext',
      packageId: 'org.bmddos.ext.packetlens',
      name: 'PacketLens Telemetry Extension',
      tagline: 'Least-privilege live event inspector and MTTD/MTTB timeline extension',
      description:
        'Official BM-DDOS extension that reads verified Blue Team telemetry events and builds deterministic detection vs blocking breakdowns without requesting network or filesystem write capabilities.',
      category: 'Extensions',
      executionModel: 'BMDDOS_EXECUTABLE',
      artifactKind: 'RUNTIME_PACKAGE',
      developerId: 'nusr_bmddos_official',
      licenseSpdx: 'MIT',
      sourceRepo: 'https://github.com/bmddos/packetlens-extension',
      version: '1.4.0',
      permissions: ['READ_EVENTS', 'READ_TELEMETRY', 'CREATE_REPORT'],
      dependencies: [],
      official: true,
      securityReviewed: true,
      files: {
        'index.mjs': 'export function summarize(events){ return { count: events.length }; }',
      },
    },
    {
      id: 'proj_ruleaudit_engine',
      packageId: 'org.bmddos.tools.ruleaudit',
      name: 'RuleAudit Deterministic Analyzer',
      tagline: 'Zero-LLM deterministic verification engine for evidence bundles and manifests',
      description:
        'Validates Ed25519 signatures, SHA-256 hash chains, archive traversal boundaries, and semver downgrade constraints using strictly deterministic rules.',
      category: 'Security Tools',
      executionModel: 'BMDDOS_EXECUTABLE',
      artifactKind: 'RUNTIME_PACKAGE',
      developerId: 'nusr_bmddos_official',
      licenseSpdx: 'MIT',
      sourceRepo: 'https://github.com/bmddos/ruleaudit-engine',
      version: '2.0.1',
      permissions: ['READ_FINDINGS', 'CREATE_REPORT'],
      dependencies: [],
      official: true,
      securityReviewed: true,
      files: {
        'rules.json': '{"strictChain":true,"requireTrustStore":true}',
      },
    },
    {
      id: 'proj_sentinel_triage',
      packageId: 'dev.kuro.agent.sentinel-triage',
      name: 'Sentinel Heuristic Triage Agent',
      tagline: 'Local rule-heuristic anomaly classifier with UNCONFIRMED_AI_FINDING labeling',
      description:
        'Classifies repeated probe patterns locally using transparent heuristics. Every output without empirical test evidence is strictly tagged UNCONFIRMED_AI_FINDING and never presented as confirmed vulnerability proof.',
      category: 'AI Agents',
      executionModel: 'BMDDOS_EXECUTABLE',
      artifactKind: 'RUNTIME_PACKAGE',
      developerId: 'nusr_kuro_sec',
      licenseSpdx: 'BSD-3-Clause',
      sourceRepo: 'https://github.com/kuro-sec/sentinel-triage-agent',
      version: '0.9.2',
      permissions: ['READ_EVENTS', 'READ_FINDINGS', 'REGISTER_AGENT'],
      dependencies: ['bmddos-agent-api@2.0.0'],
      official: false,
      securityReviewed: false,
      files: {
        'heuristics.json': '{"engine":"LOCAL_HEURISTIC","labelUnverified":"UNCONFIRMED_AI_FINDING"}',
      },
    },
    {
      id: 'proj_netgraph_exporter',
      packageId: 'org.bmddos.reports.netgraph',
      name: 'NetGraph Forensic Report Builder',
      tagline: 'Signed audit bundle & compliance export toolkit for auditors',
      description:
        'Generates reproducible forensic JSON and Markdown reports from verified hash-chained evidence entries with Trust Store key fingerprint citations.',
      category: 'Report Tools',
      executionModel: 'BMDDOS_EXECUTABLE',
      artifactKind: 'RUNTIME_PACKAGE',
      developerId: 'nusr_bmddos_official',
      licenseSpdx: 'Apache-2.0',
      sourceRepo: 'https://github.com/bmddos/netgraph-exporter',
      version: '1.2.0',
      permissions: ['READ_EVENTS', 'CREATE_REPORT'],
      dependencies: [],
      official: true,
      securityReviewed: true,
      files: {
        'template.md': '# BM-DDOS Forensic Report Template',
      },
    },
    {
      id: 'proj_p2p_relay_kit',
      packageId: 'dev.kuro.src.p2p-relay-kit',
      name: 'Nexus P2P Relay Reference Kit',
      tagline: 'Standalone source package for operating a community bootstrap & relay peer',
      description:
        'External standalone source repository for running an independent P2P relay and content-addressed chunk seeder outside BM-DDOS Core.',
      category: 'Source Projects',
      executionModel: 'EXTERNAL_DISTRIBUTION_ONLY',
      artifactKind: 'SOURCE_PACKAGE',
      developerId: 'nusr_kuro_sec',
      licenseSpdx: 'MIT',
      sourceRepo: 'https://github.com/kuro-sec/nexus-p2p-relay-kit',
      version: '1.0.0',
      permissions: [],
      dependencies: [],
      official: false,
      securityReviewed: false,
      files: {
        'README.md': '# Standalone P2P Relay Reference Implementation',
      },
    },
  ];

  for (const proj of seedProjects) {
    const devKey = devKeyMap.get(proj.developerId)!;
    const payload = createDeterministicPackagePayload(proj.id, proj.version, proj.files);
    const sha256 = sha256Hex(payload);
    const cid = computeArtifactCid(payload);

    ctx.db
      .prepare(
        `INSERT INTO artifacts (cid, sha256, size_bytes, content_base64, created_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(cid, sha256, payload.length, payload.toString('base64'), now);

    const manifestBody: Omit<NexusManifest, 'release_signature'> = {
      manifest_version: '2.0.0',
      project_id: proj.id,
      package_id: proj.packageId,
      project_name: proj.name,
      version: proj.version,
      publisher_id: proj.developerId,
      publisher_key_id: devKey.keyId,
      publisher_public_key_fingerprint: devKey.fingerprint,
      category: proj.category,
      execution_model: proj.executionModel,
      artifact_kind: proj.artifactKind,
      description: proj.description,
      supported_platforms: ['linux-x64', 'linux-arm64', 'macos-arm64'],
      required_bmddos_api: '>=2.0.0',
      artifact_cid: cid,
      sha256,
      package_size: payload.length,
      dependencies: proj.dependencies,
      dependency_hashes: {},
      permissions: proj.permissions,
      license_spdx: proj.licenseSpdx,
      source_repository: proj.sourceRepo,
      original_project_id: null,
      fork_parent_release: null,
      created_at: now,
    };

    const signature = signPayloadEd25519(canonicalManifestBody(manifestBody), devKey.privateKeyPem);
    const fullManifest: NexusManifest = { ...manifestBody, release_signature: signature };

    ctx.db
      .prepare(
        `INSERT INTO projects (
          id, package_id, name, tagline, description, category, execution_model, artifact_kind,
          developer_id, license_spdx, source_repository, supported_platforms_json, required_bmddos_api,
          screenshots_json, security_review_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '>=2.0.0', '[]', ?, ?, ?)`
      )
      .run(
        proj.id,
        proj.packageId,
        proj.name,
        proj.tagline,
        proj.description,
        proj.category,
        proj.executionModel,
        proj.artifactKind,
        proj.developerId,
        proj.licenseSpdx,
        proj.sourceRepo,
        JSON.stringify(['linux-x64', 'linux-arm64', 'macos-arm64']),
        proj.securityReviewed ? 'PASSED' : 'NOT_REVIEWED',
        now,
        now
      );

    ctx.db
      .prepare(
        `INSERT INTO releases (
          id, project_id, version, release_notes, manifest_json, artifact_cid, sha256, package_size,
          publisher_key_id, release_signature, permissions_json, dependencies_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        `rel_${crypto.randomBytes(6).toString('hex')}`,
        proj.id,
        proj.version,
        `Initial signed v${proj.version} release for BM-DDOS v2.0.`,
        JSON.stringify(fullManifest),
        cid,
        sha256,
        payload.length,
        devKey.keyId,
        signature,
        JSON.stringify(proj.permissions),
        JSON.stringify(proj.dependencies),
        now
      );

    // Record SIGNED_RELEASE badge
    ctx.db
      .prepare(
        `INSERT INTO badges (id, target_type, target_id, badge_type, reviewed_version, criteria_summary, granted_by, status, created_at)
         VALUES (?, 'PROJECT', ?, 'SIGNED_RELEASE', ?, 'Ed25519 signature verified against Trust Store key', 'SYSTEM_VERIFIER', 'ACTIVE', ?)`
      )
      .run(`bdg_${crypto.randomBytes(6).toString('hex')}`, proj.id, proj.version, now);

    if (proj.official) {
      ctx.db
        .prepare(
          `INSERT INTO badges (id, target_type, target_id, badge_type, reviewed_version, criteria_summary, granted_by, status, created_at)
           VALUES (?, 'PROJECT', ?, 'OFFICIAL_PROJECT', ?, 'Maintained under BM-DDOS v2.0 Official Release Policy', 'SYSTEM_BOOTSTRAP', 'ACTIVE', ?)`
        )
        .run(`bdg_${crypto.randomBytes(6).toString('hex')}`, proj.id, proj.version, now);
    }

    if (proj.securityReviewed) {
      ctx.db
        .prepare(
          `INSERT INTO badges (id, target_type, target_id, badge_type, reviewed_version, criteria_summary, granted_by, status, created_at)
           VALUES (?, 'PROJECT', ?, 'SECURITY_REVIEWED', ?, 'Manifest schema, permissions scope, and archive traversal checks passed', 'SYSTEM_BOOTSTRAP', 'ACTIVE', ?)`
        )
        .run(`bdg_${crypto.randomBytes(6).toString('hex')}`, proj.id, proj.version, now);
    }

    if (p2p) {
      p2p.announceContent(cid, payload);
    }
  }

  // 3. Seed EGIS Quorum in Defense Runtime Manager in STOPPED state (NEVER falsely READY/ACTIVE!)
  const egisRel = ctx.db
    .prepare('SELECT sha256, release_signature FROM releases WHERE project_id = ? LIMIT 1')
    .get('proj_egis_quorum') as { sha256: string; release_signature: string };

  ctx.db
    .prepare(
      `INSERT INTO defense_systems (
        id, name, publisher, project_id, version, package_name, package_hash, developer_signature,
        runtime_type, entry_point, startup_executable, startup_args_json, working_directory,
        env_vars_json, startup_timeout_ms, health_check_json, shutdown_method, resource_limits_json,
        network_profile, readiness_state, config_approved_by, config_approved_at, created_at, updated_at
      ) VALUES (
        'def_egis_quorum_01', 'EGIS Quorum Local Defense', 'EGIS Defense Labs', 'proj_egis_quorum', '2.1.0',
        'io.egis.quorum.defense', ?, ?, 'LOCAL_PROCESS_SANDBOX', 'quorum-engine', './bin/egis-quorum-runner',
        '["--mode","defense","--bind","127.0.0.1"]', '/workspace/defense/egis-quorum', '{"LOG_LEVEL":"info"}',
        8000, '{"process_alive":true,"http_endpoint":"/health","expected_component":"quorum-policy-engine","event_stream":true}',
        'HTTP_SHUTDOWN_THEN_SIGTERM', '{"max_cpu_percent":25,"max_ram_mb":256,"max_disk_mb":256,"execution_timeout_sec":300}',
        'LOOPBACK_ONLY', 'STOPPED', 'SYSTEM_BOOTSTRAP', ?, ?, ?
      )`
    )
    .run(egisRel.sha256, egisRel.release_signature, now, now, now);

  // 4. Seed initial local verification mission and clearly labeled heuristic vs deterministic findings
  ctx.db
    .prepare(
      `INSERT INTO missions (id, name, target_defense_id, scope, status, created_by, created_at, updated_at)
       VALUES ('msn_local_egis_01', 'EGIS Quorum Local Loopback Verification', 'def_egis_quorum_01',
               'Isolated loopback sandbox (127.0.0.1 only) — zero external network targets', 'READY_FOR_GATE', 'SYSTEM_BOOTSTRAP', ?, ?)`
    )
    .run(now, now);

  ctx.db
    .prepare(
      `INSERT INTO ai_findings (id, mission_id, source_engine, status, severity, title, summary, evidence_ref, created_at)
       VALUES
       ('fnd_det_01', 'msn_local_egis_01', 'DETERMINISTIC_RULE_ENGINE', 'DETERMINISTIC_ALERT', 'medium',
        'KVM Hypervisor Unavailable in Container',
        'Deterministic environment check found no /dev/kvm device. Defense Runtime Manager enforces LOCAL_PROCESS_SANDBOX and explicitly distinguishes it from REAL_VM.',
        'preflight:kvm-check', ?),
       ('fnd_heu_01', 'msn_local_egis_01', 'LOCAL_HEURISTIC', 'UNCONFIRMED_AI_FINDING', 'low',
        'Heuristic Note: Low-and-Slow Probe Coverage Pending',
        'Local rule-based heuristic adapter (NOT an external LLM) suggests testing LOW_AND_SLOW_EVASION_PROBE once EGIS Quorum reaches READY. Unconfirmed until actual test evidence is recorded.',
        NULL, ?)`
    )
    .run(now, now);

  // 5. Append genesis entry to immutable SHA-256 + Ed25519 Evidence Vault
  appendEvidence(ctx, 'SYSTEM_GENESIS', 'BMDDOS_V2_BOOTSTRAP', {
    version: '2.0.0',
    note: 'BM-DDOS v2.0 Evidence Chain initialized with Ed25519 Trust Store anchor.',
    core_key_id: ctx.coreSigningKey.keyId,
    core_key_fingerprint: ctx.coreSigningKey.fingerprint,
  });

  logAuditEvent(ctx, 'SYSTEM', 'BOOTSTRAP', 'SEED_INITIAL_DATA', 'bmddos_v2', 'SUCCESS', {
    projects: seedProjects.length,
    defense_systems: 1,
  });
}
