import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import {
  compareSemver,
  generateEd25519KeyPair,
  hashPassword,
  isLicenseForkAllowed,
  signPayloadEd25519,
  validateArchiveEntries,
  verifyPassword,
  verifyPayloadEd25519,
} from '../server/crypto';
import { confinePath, validateSafeExternalUrl, validateStartupCommand } from '../server/security';
import { verifyEvidenceChain } from '../server/db';
import { createBmddosApp } from '../server/createApp';

test('1. Cryptographic & Input Security Primitives', () => {
  // Password hashing & timing-safe verification
  const h = hashPassword('Str0ngPass!2026');
  assert.equal(verifyPassword('Str0ngPass!2026', h), true);
  assert.equal(verifyPassword('WrongPass!2026', h), false);

  // Ed25519 sign/verify & tamper rejection
  const kp = generateEd25519KeyPair('test');
  const sig = signPayloadEd25519('canonical-manifest', kp.privateKeyPem);
  assert.equal(verifyPayloadEd25519('canonical-manifest', sig, kp.publicKeyPem), true);
  assert.equal(verifyPayloadEd25519('tampered-manifest', sig, kp.publicKeyPem), false);

  // Archive path traversal, duplicate entry, and ZIP bomb rejection
  const trav = validateArchiveEntries(
    [{ path: '../../etc/passwd', uncompressedBytes: 100, compressedBytes: 50 }],
    '/tmp/bmddos_unpack'
  );
  assert.equal(trav.ok, false);

  const dup = validateArchiveEntries(
    [
      { path: 'index.js', uncompressedBytes: 100, compressedBytes: 80 },
      { path: 'index.js', uncompressedBytes: 100, compressedBytes: 80 },
    ],
    '/tmp/bmddos_unpack'
  );
  assert.equal(dup.ok, false);

  const bomb = validateArchiveEntries(
    [{ path: 'bomb.bin', uncompressedBytes: 10_000_000, compressedBytes: 1000 }],
    '/tmp/bmddos_unpack'
  );
  assert.equal(bomb.ok, false);

  // Path confinement
  assert.equal(confinePath('/tmp/safe', '../escape').ok, false);
  assert.equal(confinePath('/tmp/safe', 'pkg/file.json').ok, true);

  // SSRF protection (blocks metadata, loopback, RFC1918, non-http schemes)
  assert.equal(validateSafeExternalUrl('http://169.254.169.254/latest/meta-data/').ok, false);
  assert.equal(validateSafeExternalUrl('http://127.0.0.1:3000/api').ok, false);
  assert.equal(validateSafeExternalUrl('http://10.0.0.1/internal').ok, false);
  assert.equal(validateSafeExternalUrl('javascript:alert(1)').ok, false);
  assert.equal(validateSafeExternalUrl('https://github.com/egis-labs/egis-quorum-defense').ok, true);

  // Startup command shell injection protection
  assert.equal(validateStartupCommand('./bin/defense-engine; rm -rf /', [], '/workspace/defense/a').ok, false);
  assert.equal(validateStartupCommand('./bin/defense-engine', ['--mode', 'defense;whoami'], '/workspace/defense/a').ok, false);
  assert.equal(validateStartupCommand('/bin/sh', ['-c', 'id'], '/workspace/defense/a').ok, false);
  assert.equal(validateStartupCommand('./bin/defense-engine', ['--mode', 'defense'], '/etc').ok, false);
  assert.equal(validateStartupCommand('./bin/defense-engine', ['--mode', 'defense'], '/workspace/defense/a').ok, true);

  // Semver downgrade & SPDX fork license checks
  assert.equal(compareSemver('1.2.0', '1.1.9'), 1);
  assert.equal(compareSemver('1.0.0', '1.0.1'), -1);
  assert.equal(isLicenseForkAllowed('MIT'), true);
  assert.equal(isLicenseForkAllowed('PROPRIETARY'), false);
  assert.equal(isLicenseForkAllowed('UNKNOWN'), false);
});

test('2. Full Integrated End-to-End Platform, Security, Defense Runtime, P2P, Nexus, Connector & Fault Injection', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bmddos-v2-test-'));
  const dbPath = path.join(tmpDir, 'test.sqlite');
  const storageRoot = path.join(tmpDir, 'managed_ext');

  const runtime = await createBmddosApp({ dbPath, storageRoot });
  const server = runtime.app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  async function req(
    pathname: string,
    opts: { method?: string; body?: unknown; coreToken?: string; nexusToken?: string; csrf?: boolean; host?: string } = {}
  ) {
    const headers: Record<string, string> = {};
    if (opts.csrf !== false) headers['X-BMDDOS-CSRF'] = '1';
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.coreToken) headers['Authorization'] = `Bearer ${opts.coreToken}`;
    if (opts.nexusToken) headers['X-Nexus-Token'] = opts.nexusToken;
    const res = await fetch(`${baseUrl}${pathname}`, {
      method: opts.method || 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    return { status: res.status, data: data as any };
  }

  try {
    // 2A. CSRF protection blocks mutations without X-BMDDOS-CSRF
    const noCsrf = await req('/api/v1/auth/core/bootstrap', {
      method: 'POST',
      csrf: false,
      body: { username: 'admin', password: 'AdminPassword123' },
    });
    assert.equal(noCsrf.status, 403);

    // 2B. First-run Core Admin Claim succeeds once and permanently locks bootstrap
    const boot1 = await req('/api/v1/auth/core/bootstrap', {
      method: 'POST',
      body: { username: 'admin', password: 'CoreAdmin2026!Secure' },
    });
    assert.equal(boot1.status, 201);
    const adminToken: string = boot1.data.token;
    assert.ok(adminToken.length >= 32);

    const boot2 = await req('/api/v1/auth/core/bootstrap', {
      method: 'POST',
      body: { username: 'hacker', password: 'CoreAdmin2026!Secure' },
    });
    assert.equal(boot2.status, 409);

    // 2C. Provision Auditor & verify server-side RBAC enforcement
    const createAud = await req('/api/v1/core/users', {
      method: 'POST',
      coreToken: adminToken,
      body: { username: 'sec-auditor', role: 'auditor', password: 'AuditorPass2026!' },
    });
    assert.equal(createAud.status, 201);

    const audLogin = await req('/api/v1/auth/core/login', {
      method: 'POST',
      body: { username: 'sec-auditor', password: 'AuditorPass2026!' },
    });
    assert.equal(audLogin.status, 200);
    const auditorToken: string = audLogin.data.token;

    // Auditor MUST be denied from running Red Team or creating Core users
    const audDenied = await req('/api/v1/core/red-team/run', {
      method: 'POST',
      coreToken: auditorToken,
      body: { defense_id: 'def_egis_quorum_01', test_case: 'SYN_FLOOD_LOCAL_PROBE' },
    });
    assert.equal(audDenied.status, 403);

    // 2D. Defense Readiness Gate MUST block Red Team while EGIS Quorum is STOPPED
    const gateBlocked = await req('/api/v1/core/red-team/run', {
      method: 'POST',
      coreToken: adminToken,
      body: { defense_id: 'def_egis_quorum_01', test_case: 'SYN_FLOOD_LOCAL_PROBE' },
    });
    assert.equal(gateBlocked.status, 409);

    // 2E. Start EGIS Quorum in isolated local process sandbox -> verify live 4-signal Health Check -> READY
    const startRes = await req('/api/v1/runtime/def_egis_quorum_01/start', {
      method: 'POST',
      coreToken: adminToken,
    });
    assert.equal(startRes.status, 200);
    assert.equal(startRes.data.defense.readiness_state, 'READY');
    assert.equal(startRes.data.health.overall_ready, true);
    assert.equal(startRes.data.health.signals.length, 4);

    // 2F. Execute Red Team SYN_FLOOD (detected + blocked + isolated) AND LOW_AND_SLOW (detected=true, blocked=false)
    const rtBlock = await req('/api/v1/core/red-team/run', {
      method: 'POST',
      coreToken: adminToken,
      body: { defense_id: 'def_egis_quorum_01', test_case: 'SYN_FLOOD_LOCAL_PROBE' },
    });
    assert.equal(rtBlock.status, 200);
    assert.equal(rtBlock.data.result.target_defense_metrics.detected, true);
    assert.equal(rtBlock.data.result.target_defense_metrics.blocked, true);
    assert.equal(rtBlock.data.result.target_defense_metrics.isolated, true);

    const rtDetectOnly = await req('/api/v1/core/red-team/run', {
      method: 'POST',
      coreToken: adminToken,
      body: { defense_id: 'def_egis_quorum_01', test_case: 'LOW_AND_SLOW_EVASION_PROBE' },
    });
    assert.equal(rtDetectOnly.status, 200);
    assert.equal(rtDetectOnly.data.result.target_defense_metrics.detected, true);
    assert.equal(rtDetectOnly.data.result.target_defense_metrics.blocked, false);

    // 2G. Fault Injection: crash defense process -> Readiness Gate immediately locks Red Team again
    const crashRes = await req('/api/v1/runtime/def_egis_quorum_01/fault', {
      method: 'POST',
      coreToken: adminToken,
      body: { fault: 'crash' },
    });
    assert.equal(crashRes.status, 200);
    assert.equal(crashRes.data.state, 'CRASHED');

    const postCrashGate = await req('/api/v1/core/red-team/run', {
      method: 'POST',
      coreToken: adminToken,
      body: { defense_id: 'def_egis_quorum_01', test_case: 'SYN_FLOOD_LOCAL_PROBE' },
    });
    assert.equal(postCrashGate.status, 409);

    // 2H. Real Local Multi-Peer P2P Transfer + Malicious Peer Corrupt Chunk Rejection + Failover
    const p2pTest = await req('/api/v1/p2p/transfer-test', {
      method: 'POST',
      coreToken: adminToken,
      body: { project_id: 'proj_packetlens_ext', include_malicious_peer: true, disconnect_primary: true },
    });
    assert.equal(p2pTest.status, 200);
    assert.equal(p2pTest.data.report.ok, true);
    assert.ok(p2pTest.data.report.corrupt_chunks_rejected >= 1, 'Must reject corrupted chunk from malicious peer');
    assert.ok(p2pTest.data.report.chunks_verified >= 2, 'Must verify multiple real chunks');
    assert.ok(p2pTest.data.report.throughput_kbps > 0, 'Must measure real loopback transfer throughput');

    // 2I. Nexus Account Isolation, Developer Mode, Publishing, Immutability & License-Checked Forking
    const nxSign = await req('/api/v1/auth/nexus/signup', {
      method: 'POST',
      body: { handle: 'dev-alice', email: 'alice@example.com', display_name: 'Alice Dev', password: 'AlicePassword2026!' },
    });
    assert.equal(nxSign.status, 201);
    assert.equal(nxSign.data.user.role, 'user');
    assert.equal(nxSign.data.user.email_verified, false);
    assert.equal(nxSign.data.user.email_verification_status, 'UNVERIFIED_NO_SMTP');
    const nexusToken: string = nxSign.data.token;

    // Nexus token MUST NOT grant access to Core Admin endpoints
    const privEsc = await req('/api/v1/badges/grant', {
      method: 'POST',
      coreToken: nexusToken,
      body: { target_type: 'PROJECT', target_id: 'proj_packetlens_ext', badge_type: 'OFFICIAL_PROJECT', criteria_summary: 'Fake' },
    });
    assert.equal(privEsc.status, 401);

    // Enable Developer Mode & Publish signed proprietary project
    const devEnable = await req('/api/v1/users/enable-developer', { method: 'POST', nexusToken });
    assert.equal(devEnable.status, 200);

    const pubRes = await req('/api/v1/projects', {
      method: 'POST',
      nexusToken,
      body: {
        package_id: 'dev.alice.guard',
        name: 'Alice Local Guard',
        tagline: 'Signed extension for test verification',
        description: 'End-to-end signed release package.',
        category: 'Extensions',
        execution_model: 'BMDDOS_EXECUTABLE',
        artifact_kind: 'RUNTIME_PACKAGE',
        license_spdx: 'PROPRIETARY',
        source_repository: 'https://github.com/alice/local-guard',
        supported_platforms: ['linux-x64'],
        version: '1.0.0',
        release_notes: 'First release',
        permissions: ['READ_EVENTS'],
        dependencies: [],
        rights_confirmed: true,
      },
    });
    assert.equal(pubRes.status, 201);
    const aliceProjId = pubRes.data.project.id;

    // Release Immutability: republishing v1.0.0 MUST fail with 409
    const immutCheck = await req(`/api/v1/releases/${aliceProjId}`, {
      method: 'POST',
      nexusToken,
      body: { version: '1.0.0', release_notes: 'Attempt overwrite' },
    });
    assert.equal(immutCheck.status, 409);

    // Forking PROPRIETARY license MUST fail with 403
    const propFork = await req(`/api/v1/forks/${aliceProjId}`, {
      method: 'POST',
      nexusToken,
      body: {
        new_name: 'Illegal Fork',
        new_package_id: 'dev.alice.illegal',
        changelog: 'Tried to fork proprietary code',
        source_repository: 'https://github.com/alice/illegal-fork',
      },
    });
    assert.equal(propFork.status, 403);

    // Forking MIT Official Project succeeds and strips OFFICIAL_PROJECT badge!
    const mitFork = await req('/api/v1/forks/proj_packetlens_ext', {
      method: 'POST',
      nexusToken,
      body: {
        new_name: 'PacketLens Custom Fork',
        new_package_id: 'dev.alice.packetlens-fork',
        changelog: 'Added custom JSON export columns',
        source_repository: 'https://github.com/alice/packetlens-fork',
      },
    });
    assert.equal(mitFork.status, 201);
    assert.equal(mitFork.data.project.original_project_id, 'proj_packetlens_ext');
    assert.equal(mitFork.data.project.badges.includes('OFFICIAL_PROJECT'), false);
    assert.equal(mitFork.data.project.badges.includes('SECURITY_REVIEWED'), false);

    // 2J. Desktop Connector Install Flow, Replay Protection & Extension Capability Sandbox
    const nonce = 'unique-nonce-test-001';
    const intentRes = await req('/api/v1/desktop/install-intent', {
      method: 'POST',
      coreToken: adminToken,
      body: { project_id: 'proj_packetlens_ext', nonce },
    });
    assert.equal(intentRes.status, 201);
    assert.equal(intentRes.data.intent.status, 'AWAITING_USER_APPROVAL');
    assert.equal(intentRes.data.intent.hash_verified, true);
    assert.equal(intentRes.data.intent.signature_verified, true);
    assert.equal(intentRes.data.intent.trust_store_matched, true);

    // Replay same nonce MUST be rejected with 409
    const replayRes = await req('/api/v1/desktop/install-intent', {
      method: 'POST',
      coreToken: adminToken,
      body: { project_id: 'proj_packetlens_ext', nonce },
    });
    assert.equal(replayRes.status, 409);

    // User approves intent -> installed into confined storage -> real install count becomes 1
    const approveRes = await req(`/api/v1/desktop/install-intent/${intentRes.data.intent.id}/approve`, {
      method: 'POST',
      coreToken: adminToken,
      nexusToken,
    });
    assert.equal(approveRes.status, 200);
    const extId = approveRes.data.installation.id;

    const projAfterInstall = await req('/api/v1/projects/proj_packetlens_ext');
    assert.equal(projAfterInstall.data.project.install_count, 1);

    // Capability Gate: READ_EVENTS allowed, REQUEST_NETWORK_ACCESS denied (403)
    const capAllow = await req(`/api/v1/extensions/${extId}/capability`, {
      method: 'POST',
      coreToken: adminToken,
      body: { capability: 'READ_EVENTS' },
    });
    assert.equal(capAllow.status, 200);
    assert.equal(capAllow.data.allowed, true);

    const capDeny = await req(`/api/v1/extensions/${extId}/capability`, {
      method: 'POST',
      coreToken: adminToken,
      body: { capability: 'REQUEST_NETWORK_ACCESS' },
    });
    assert.equal(capDeny.status, 403);
    assert.equal(capDeny.data.allowed, false);

    // 2K. Trust Store Key Revocation blocks subsequent install of Alice's package
    const keyId = devEnable.data.signing_key.key_id;
    const revRes = await req(`/api/v1/core/trust-store/${keyId}/revoke`, {
      method: 'POST',
      coreToken: adminToken,
      body: { reason: 'Key compromise drill' },
    });
    assert.equal(revRes.status, 200);

    const revokedInstall = await req('/api/v1/desktop/install-intent', {
      method: 'POST',
      coreToken: adminToken,
      body: { project_id: aliceProjId },
    });
    assert.equal(revokedInstall.status, 201);
    assert.equal(revokedInstall.data.intent.status, 'FAILED');
    assert.equal(revokedInstall.data.intent.trust_store_matched, false);

    // 2L. Verify entire SHA-256 + Ed25519 Evidence Chain integrity
    const chainCheck = verifyEvidenceChain(runtime.ctx);
    assert.equal(chainCheck.valid, true, `Chain verification failed: ${chainCheck.failures.join(', ')}`);
    assert.ok(chainCheck.checkedEntries >= 5);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await runtime.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
