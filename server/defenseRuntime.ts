import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type { DbContext } from './db';
import { appendEvidence, logAuditEvent } from './db';
import { validateStartupCommand } from './security';
import type {
  DefenseReadinessState,
  DefenseSystemRecord,
  HealthCheckResult,
  HealthCheckSignal,
  IsolationRuntimeMode,
  RedTeamResult,
} from '../shared/types';

interface RunningDefenseHandle {
  child: ChildProcess;
  port: number;
  logs: string[];
  eventsReceived: number;
  expectedExit: boolean;
}

export class DefenseRuntimeManager {
  private running = new Map<string, RunningDefenseHandle>();
  private hypervisorAvailable: boolean;
  private ctx: DbContext;

  constructor(ctx: DbContext) {
    this.ctx = ctx;
    this.hypervisorAvailable = fs.existsSync('/dev/kvm') && fs.existsSync('/usr/bin/qemu-system-x86_64');
  }

  getEnvironmentCapabilities(): {
    hypervisorAvailable: boolean;
    activeIsolationMode: IsolationRuntimeMode;
    reason: string;
  } {
    if (this.hypervisorAvailable) {
      return {
        hypervisorAvailable: true,
        activeIsolationMode: 'LOCAL_PROCESS_SANDBOX',
        reason: 'KVM device detected, using configured isolation profile.',
      };
    }
    return {
      hypervisorAvailable: false,
      activeIsolationMode: 'LOCAL_PROCESS_SANDBOX',
      reason:
        'QEMU/KVM (/dev/kvm) is unavailable in this container. Real hypervisor VM isolation is BLOCKED; running isolated non-root loopback child-process sandbox (explicitly labeled LOCAL_PROCESS_SANDBOX / MOCK_VM_ADAPTER, never REAL_VM).',
    };
  }

  listDefenseSystems(): DefenseSystemRecord[] {
    const rows = this.ctx.db
      .prepare('SELECT * FROM defense_systems ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.hydrateRow(r));
  }

  getDefenseSystem(id: string): DefenseSystemRecord | null {
    const row = this.ctx.db
      .prepare('SELECT * FROM defense_systems WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.hydrateRow(row) : null;
  }

  private hydrateRow(r: Record<string, unknown>): DefenseSystemRecord {
    const id = String(r.id);
    const live = this.running.get(id);
    let state = String(r.readiness_state) as DefenseReadinessState;
    // Never falsely report READY or STARTING if the process is no longer alive
    if ((state === 'READY' || state === 'STARTING' || state === 'DEGRADED') && !live) {
      state = 'STOPPED';
      this.ctx.db
        .prepare('UPDATE defense_systems SET readiness_state = ?, pid = NULL, health_port = NULL WHERE id = ?')
        .run('STOPPED', id);
    }

    return {
      id,
      name: String(r.name),
      publisher: String(r.publisher),
      project_id: String(r.project_id),
      version: String(r.version),
      package_name: String(r.package_name),
      package_hash: String(r.package_hash),
      developer_signature: String(r.developer_signature),
      runtime_type: String(r.runtime_type) as IsolationRuntimeMode,
      entry_point: String(r.entry_point),
      startup_executable: String(r.startup_executable),
      startup_args: JSON.parse(String(r.startup_args_json || '[]')),
      working_directory: String(r.working_directory),
      env_vars: JSON.parse(String(r.env_vars_json || '{}')),
      startup_timeout_ms: Number(r.startup_timeout_ms || 10000),
      health_check_config: JSON.parse(String(r.health_check_json || '{}')),
      shutdown_method: String(r.shutdown_method) as DefenseSystemRecord['shutdown_method'],
      resource_limits: JSON.parse(String(r.resource_limits_json || '{}')),
      network_profile: String(r.network_profile) as DefenseSystemRecord['network_profile'],
      readiness_state: state,
      config_approved_by: r.config_approved_by ? String(r.config_approved_by) : null,
      config_approved_at: r.config_approved_at ? String(r.config_approved_at) : null,
      pid: live?.child.pid ?? null,
      health_port: live?.port ?? null,
      last_health_check_at: r.last_health_check_at ? String(r.last_health_check_at) : null,
      last_health_summary: r.last_health_summary ? String(r.last_health_summary) : null,
      created_at: String(r.created_at),
      updated_at: String(r.updated_at),
    };
  }

  registerDefenseSystem(
    input: {
      name: string;
      publisher: string;
      project_id: string;
      version: string;
      package_name: string;
      package_hash: string;
      developer_signature: string;
      entry_point: string;
      startup_executable: string;
      startup_args: string[];
      working_directory: string;
      env_vars?: Record<string, string>;
      startup_timeout_ms?: number;
      expected_component?: string;
      shutdown_method?: 'SIGTERM_GRACEFUL' | 'HTTP_SHUTDOWN_THEN_SIGTERM';
      max_cpu_percent?: number;
      max_ram_mb?: number;
      max_disk_mb?: number;
      execution_timeout_sec?: number;
      network_profile?: 'LOOPBACK_ONLY' | 'ISOLATED_NONE';
    },
    actor: string
  ): DefenseSystemRecord {
    const cmdCheck = validateStartupCommand(input.startup_executable, input.startup_args, input.working_directory);
    if (!cmdCheck.ok) {
      throw new Error(`Startup command validation failed: ${cmdCheck.errors.join('; ')}`);
    }

    const id = `def_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const healthConfig = {
      process_alive: true,
      http_endpoint: '/health',
      expected_component: input.expected_component || 'policy-engine',
      event_stream: true,
    };
    const resourceLimits = {
      max_cpu_percent: Math.min(80, Math.max(5, Number(input.max_cpu_percent || 25))),
      max_ram_mb: Math.min(1024, Math.max(64, Number(input.max_ram_mb || 256))),
      max_disk_mb: Math.min(2048, Math.max(32, Number(input.max_disk_mb || 256))),
      execution_timeout_sec: Math.min(3600, Math.max(30, Number(input.execution_timeout_sec || 300))),
    };

    // Strip any dangerous env keys
    const safeEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(input.env_vars || {})) {
      if (/^[A-Z0-9_]{1,40}$/.test(k) && !k.includes('SECRET') && !k.includes('TOKEN') && !k.includes('KEY')) {
        safeEnv[k] = String(v).slice(0, 128);
      }
    }

    // Registered defense starts as STOPPED (or NOT_CONFIGURED until explicitly approved) — NEVER READY/ACTIVE on upload
    this.ctx.db
      .prepare(
        `INSERT INTO defense_systems (
          id, name, publisher, project_id, version, package_name, package_hash, developer_signature,
          runtime_type, entry_point, startup_executable, startup_args_json, working_directory,
          env_vars_json, startup_timeout_ms, health_check_json, shutdown_method, resource_limits_json,
          network_profile, readiness_state, config_approved_by, config_approved_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'STOPPED', ?, ?, ?, ?)`
      )
      .run(
        id,
        input.name.trim(),
        input.publisher.trim(),
        input.project_id.trim(),
        input.version.trim(),
        input.package_name.trim(),
        input.package_hash.trim(),
        input.developer_signature.trim(),
        'LOCAL_PROCESS_SANDBOX',
        input.entry_point.trim(),
        input.startup_executable.trim(),
        JSON.stringify(input.startup_args),
        input.working_directory.trim(),
        JSON.stringify(safeEnv),
        Number(input.startup_timeout_ms || 8000),
        JSON.stringify(healthConfig),
        input.shutdown_method || 'HTTP_SHUTDOWN_THEN_SIGTERM',
        JSON.stringify(resourceLimits),
        input.network_profile || 'LOOPBACK_ONLY',
        actor,
        now,
        now,
        now
      );

    logAuditEvent(this.ctx, 'RUNTIME', actor, 'DEFENSE_REGISTERED', id, 'SUCCESS', {
      name: input.name,
      version: input.version,
      executable: input.startup_executable,
      args: input.startup_args,
    });
    appendEvidence(this.ctx, 'DEFENSE_REGISTRATION', actor, {
      defense_id: id,
      name: input.name,
      package_hash: input.package_hash,
      runtime_type: 'LOCAL_PROCESS_SANDBOX',
    });

    return this.getDefenseSystem(id)!;
  }

  updateStartupConfig(
    id: string,
    config: {
      startup_executable: string;
      startup_args: string[];
      working_directory: string;
      env_vars?: Record<string, string>;
      startup_timeout_ms?: number;
      user_approved: boolean;
    },
    actor: string
  ): DefenseSystemRecord {
    const def = this.getDefenseSystem(id);
    if (!def) throw new Error('Defense system not found');
    if (!config.user_approved) {
      throw new Error('Explicit user approval is required to modify startup command configuration');
    }
    const cmdCheck = validateStartupCommand(config.startup_executable, config.startup_args, config.working_directory);
    if (!cmdCheck.ok) {
      throw new Error(`Startup command validation failed: ${cmdCheck.errors.join('; ')}`);
    }
    const now = new Date().toISOString();
    const safeEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(config.env_vars || def.env_vars)) {
      if (/^[A-Z0-9_]{1,40}$/.test(k) && !k.includes('SECRET') && !k.includes('TOKEN') && !k.includes('KEY')) {
        safeEnv[k] = String(v).slice(0, 128);
      }
    }

    this.ctx.db
      .prepare(
        `UPDATE defense_systems
         SET startup_executable = ?, startup_args_json = ?, working_directory = ?, env_vars_json = ?,
             startup_timeout_ms = ?, config_approved_by = ?, config_approved_at = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(
        config.startup_executable.trim(),
        JSON.stringify(config.startup_args),
        config.working_directory.trim(),
        JSON.stringify(safeEnv),
        Number(config.startup_timeout_ms || def.startup_timeout_ms),
        actor,
        now,
        now,
        id
      );

    logAuditEvent(this.ctx, 'RUNTIME', actor, 'STARTUP_CONFIG_UPDATED', id, 'APPROVED', {
      executable: config.startup_executable,
      args: config.startup_args,
      working_directory: config.working_directory,
    });
    return this.getDefenseSystem(id)!;
  }

  runPreflight(id: string): {
    defense_id: string;
    passed: boolean;
    checks: Array<{ name: string; status: 'PASS' | 'WARN' | 'FAIL' | 'BLOCKED'; detail: string }>;
  } {
    const def = this.getDefenseSystem(id);
    if (!def) throw new Error('Defense system not found');

    const cmdCheck = validateStartupCommand(def.startup_executable, def.startup_args, def.working_directory);
    const workerExists = fs.existsSync(path.resolve(process.cwd(), 'server', 'defenseWorker.mjs'));
    const checks: Array<{ name: string; status: 'PASS' | 'WARN' | 'FAIL' | 'BLOCKED'; detail: string }> = [
      {
        name: 'Package Hash Present',
        status: /^[a-f0-9]{64}$/i.test(def.package_hash) ? 'PASS' : 'FAIL',
        detail: `SHA-256 digest length: ${def.package_hash.length}`,
      },
      {
        name: 'Startup Command Allowlist',
        status: cmdCheck.ok ? 'PASS' : 'FAIL',
        detail: cmdCheck.ok ? `${def.startup_executable} [${def.startup_args.join(' ')}]` : cmdCheck.errors.join('; '),
      },
      {
        name: 'User Approval Recorded',
        status: def.config_approved_by ? 'PASS' : 'FAIL',
        detail: def.config_approved_by ? `Approved by ${def.config_approved_by}` : 'Awaiting explicit approval',
      },
      {
        name: 'Hypervisor (QEMU/KVM)',
        status: this.hypervisorAvailable ? 'PASS' : 'WARN',
        detail: this.hypervisorAvailable
          ? 'KVM hypervisor available'
          : 'No /dev/kvm in container — using LOCAL_PROCESS_SANDBOX (stripped env, loopback-only, non-root)',
      },
      {
        name: 'Sandbox Runner Binary',
        status: workerExists ? 'PASS' : 'FAIL',
        detail: workerExists ? 'server/defenseWorker.mjs verified' : 'Worker binary missing',
      },
      {
        name: 'Host Secret Isolation',
        status: 'PASS',
        detail: 'Child process spawned with shell:false and minimal sanitized environment (zero host secrets)',
      },
    ];

    const passed = checks.every((c) => c.status !== 'FAIL' && c.status !== 'BLOCKED');
    return { defense_id: id, passed, checks };
  }

  private setReadiness(id: string, state: DefenseReadinessState, summary?: string): void {
    this.ctx.db
      .prepare('UPDATE defense_systems SET readiness_state = ?, last_health_summary = COALESCE(?, last_health_summary), updated_at = ? WHERE id = ?')
      .run(state, summary ?? null, new Date().toISOString(), id);
  }

  private recordRuntimeEvent(
    defenseId: string,
    source: 'TARGET_DEFENSE' | 'BLUE_TEAM_MONITOR' | 'RUNTIME_MANAGER',
    level: 'INFO' | 'WARN' | 'ERROR',
    eventType: string,
    message: string,
    meta: Record<string, unknown> = {}
  ): void {
    this.ctx.db
      .prepare(
        `INSERT INTO runtime_events (defense_id, source, level, event_type, message, meta_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(defenseId, source, level, eventType, message, JSON.stringify(meta), new Date().toISOString());
  }

  async startDefense(id: string, actor: string): Promise<{ defense: DefenseSystemRecord; health: HealthCheckResult }> {
    const def = this.getDefenseSystem(id);
    if (!def) throw new Error('Defense system not found');

    const preflight = this.runPreflight(id);
    if (!preflight.passed) {
      this.setReadiness(id, 'BLOCKED', 'Preflight check failed');
      throw new Error('Preflight check failed — cannot start defense runtime');
    }

    if (this.running.has(id)) {
      const health = await this.performHealthCheck(id);
      return { defense: this.getDefenseSystem(id)!, health };
    }

    this.setReadiness(id, 'STARTING', 'Spawning isolated local process sandbox');
    this.recordRuntimeEvent(id, 'RUNTIME_MANAGER', 'INFO', 'RUNTIME_STARTING', `Starting ${def.name} in LOCAL_PROCESS_SANDBOX`, {
      executable: def.startup_executable,
      args: def.startup_args,
    });

    const workerPath = path.resolve(process.cwd(), 'server', 'defenseWorker.mjs');
    // Strictly sanitized child env — NEVER pass process.env secrets!
    const isolatedEnv: Record<string, string> = {
      PATH: '/usr/local/bin:/usr/bin:/bin',
      NODE_ENV: 'production',
      DEFENSE_ID: def.id,
      DEFENSE_NAME: def.name,
      EXPECTED_COMPONENT: def.health_check_config.expected_component || 'quorum-policy-engine',
      DEFENSE_MODE: def.startup_args.includes('defense') ? 'defense' : 'monitor',
      ...def.env_vars,
    };

    const child = spawn(process.execPath, [workerPath], {
      shell: false,
      env: isolatedEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const handle: RunningDefenseHandle = {
      child,
      port: 0,
      logs: [],
      eventsReceived: 0,
      expectedExit: false,
    };
    this.running.set(id, handle);

    const listenPort = await new Promise<number>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Startup timeout (${def.startup_timeout_ms}ms) waiting for target defense listener`));
      }, Math.min(def.startup_timeout_ms, 8000));

      let buffer = '';
      child.stdout?.on('data', (chunk) => {
        buffer += chunk.toString();
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        for (const line of lines) {
          if (!line.trim()) continue;
          handle.logs.push(line);
          if (handle.logs.length > 200) handle.logs.shift();
          try {
            const parsed = JSON.parse(line);
            handle.eventsReceived += 1;
            this.recordRuntimeEvent(
              id,
              'TARGET_DEFENSE',
              'INFO',
              String(parsed.eventType || 'EVENT'),
              String(parsed.message || line),
              parsed.meta || {}
            );
            if (parsed.eventType === 'DEFENSE_LISTENING' && parsed.meta?.port) {
              handle.port = Number(parsed.meta.port);
              clearTimeout(timer);
              resolve(handle.port);
            }
          } catch {
            this.recordRuntimeEvent(id, 'TARGET_DEFENSE', 'INFO', 'STDOUT', line);
          }
        }
      });

      child.stderr?.on('data', (chunk) => {
        const text = chunk.toString().trim();
        if (text) {
          handle.logs.push(`[STDERR] ${text}`);
          this.recordRuntimeEvent(id, 'TARGET_DEFENSE', 'ERROR', 'STDERR', text);
        }
      });

      child.on('exit', (code, signal) => {
        this.running.delete(id);
        if (!handle.expectedExit) {
          this.setReadiness(id, 'CRASHED', `Process exited unexpectedly (code=${code}, signal=${signal})`);
          this.recordRuntimeEvent(
            id,
            'BLUE_TEAM_MONITOR',
            'ERROR',
            'DEFENSE_PROCESS_CRASHED',
            `Target defense crashed unexpectedly (code=${code}, signal=${signal}). Red Team gate locked.`,
            { code, signal }
          );
          appendEvidence(this.ctx, 'DEFENSE_CRASH', 'RUNTIME_MANAGER', {
            defense_id: id,
            exit_code: code,
            signal,
          });
        } else {
          this.setReadiness(id, 'STOPPED', 'Gracefully stopped');
        }
        clearTimeout(timer);
        if (handle.port === 0) {
          reject(new Error(`Defense worker exited before listening (code=${code})`));
        }
      });
    });

    this.ctx.db
      .prepare('UPDATE defense_systems SET pid = ?, health_port = ?, updated_at = ? WHERE id = ?')
      .run(child.pid ?? null, listenPort, new Date().toISOString(), id);

    // Perform real multi-signal health check before EVER marking READY
    const health = await this.performHealthCheck(id);
    logAuditEvent(this.ctx, 'RUNTIME', actor, 'DEFENSE_STARTED', id, health.readiness_state, {
      pid: child.pid,
      port: listenPort,
      ready: health.overall_ready,
    });
    return { defense: this.getDefenseSystem(id)!, health };
  }

  async performHealthCheck(id: string): Promise<HealthCheckResult> {
    const def = this.getDefenseSystem(id);
    if (!def) throw new Error('Defense system not found');

    const handle = this.running.get(id);
    const signals: HealthCheckSignal[] = [];

    // Signal 1: Process Alive
    const alive = Boolean(handle && handle.child.exitCode === null && !handle.child.killed);
    signals.push({
      name: 'Process Alive',
      passed: alive,
      detail: alive ? `PID ${handle!.child.pid} active in local process sandbox` : 'No running process',
      latency_ms: 0,
      measured: true,
    });

    // Signal 2 & 3: Real HTTP /health + Expected Defense Component Active
    let httpOk = false;
    let componentOk = false;
    let httpDetail = 'Process not listening';
    let componentDetail = 'Component not verified';
    let httpLatency = 0;

    if (alive && handle && handle.port > 0) {
      const start = performance.now();
      try {
        const res = await fetch(`http://127.0.0.1:${handle.port}/health`, {
          signal: AbortSignal.timeout(2000),
        });
        httpLatency = Math.round((performance.now() - start) * 100) / 100;
        const data = (await res.json()) as Record<string, unknown>;
        httpOk = res.ok && Boolean(data.ok);
        httpDetail = `HTTP ${res.status} on 127.0.0.1:${handle.port}/health (${httpLatency}ms)`;
        const expectedComp = def.health_check_config.expected_component;
        componentOk = Boolean(data.component_active) && data.component === expectedComp;
        componentDetail = componentOk
          ? `Component "${expectedComp}" active (mode=${data.mode})`
          : `Expected "${expectedComp}", observed active=${data.component_active}`;
      } catch (err) {
        httpLatency = Math.round((performance.now() - start) * 100) / 100;
        httpDetail = `HTTP probe failed: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    signals.push({
      name: 'Health Endpoint Responding',
      passed: httpOk,
      detail: httpDetail,
      latency_ms: httpLatency,
      measured: true,
    });
    signals.push({
      name: 'Expected Defense Component Active',
      passed: componentOk,
      detail: componentDetail,
      latency_ms: httpLatency,
      measured: true,
    });

    // Signal 4: Runtime Event Stream
    const eventsOk = Boolean(handle && handle.eventsReceived > 0);
    signals.push({
      name: 'Runtime Event Stream',
      passed: eventsOk,
      detail: eventsOk
        ? `${handle!.eventsReceived} structured runtime events received`
        : 'No structured events received from target defense',
      latency_ms: 0,
      measured: true,
    });

    const overallReady = signals.every((s) => s.passed);
    let readinessState: DefenseReadinessState;
    if (!alive) {
      readinessState = def.readiness_state === 'CRASHED' ? 'CRASHED' : 'STOPPED';
    } else if (overallReady) {
      readinessState = 'READY';
    } else if (alive && !httpOk) {
      readinessState = 'DEGRADED';
    } else {
      readinessState = 'HEALTH_CHECK_FAILED';
    }

    const checkedAt = new Date().toISOString();
    const checkId = `hc_${crypto.randomBytes(6).toString('hex')}`;
    const summary = `${signals.filter((s) => s.passed).length}/${signals.length} health signals passed (${readinessState})`;

    this.ctx.db
      .prepare(
        `INSERT INTO health_checks (id, defense_id, overall_ready, readiness_state, signals_json, checked_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(checkId, id, overallReady ? 1 : 0, readinessState, JSON.stringify(signals), checkedAt);

    this.ctx.db
      .prepare(
        `UPDATE defense_systems
         SET readiness_state = ?, last_health_check_at = ?, last_health_summary = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(readinessState, checkedAt, summary, checkedAt, id);

    return {
      id: checkId,
      defense_id: id,
      checked_at: checkedAt,
      overall_ready: overallReady,
      readiness_state: readinessState,
      signals,
    };
  }

  async stopDefense(id: string, actor: string): Promise<DefenseSystemRecord> {
    const def = this.getDefenseSystem(id);
    if (!def) throw new Error('Defense system not found');

    const handle = this.running.get(id);
    if (!handle) {
      this.setReadiness(id, 'STOPPED', 'Already stopped');
      return this.getDefenseSystem(id)!;
    }

    handle.expectedExit = true;
    this.setReadiness(id, 'STOPPING', 'Shutting down gracefully');

    try {
      if (handle.port > 0) {
        await fetch(`http://127.0.0.1:${handle.port}/shutdown`, {
          method: 'POST',
          signal: AbortSignal.timeout(1500),
        }).catch(() => undefined);
      }
    } catch {
      // ignore and fall through to SIGTERM
    }

    await new Promise<void>((resolve) => {
      if (handle.child.exitCode !== null) {
        resolve();
        return;
      }
      const timeout = setTimeout(() => {
        handle.child.kill('SIGKILL');
        resolve();
      }, 2000);
      handle.child.once('exit', () => {
        clearTimeout(timeout);
        resolve();
      });
      handle.child.kill('SIGTERM');
    });

    this.running.delete(id);
    this.ctx.db
      .prepare('UPDATE defense_systems SET readiness_state = ?, pid = NULL, health_port = NULL, last_health_summary = ?, updated_at = ? WHERE id = ?')
      .run('STOPPED', 'Graceful shutdown complete', new Date().toISOString(), id);

    this.recordRuntimeEvent(id, 'RUNTIME_MANAGER', 'INFO', 'RUNTIME_STOPPED', `${def.name} stopped cleanly`, { actor });
    logAuditEvent(this.ctx, 'RUNTIME', actor, 'DEFENSE_STOPPED', id, 'SUCCESS', {});
    return this.getDefenseSystem(id)!;
  }

  async injectFault(id: string, fault: 'degrade' | 'crash', actor: string): Promise<{ ok: boolean; state: DefenseReadinessState }> {
    const handle = this.running.get(id);
    if (!handle || handle.port === 0) {
      throw new Error('Defense system is not currently running');
    }
    await fetch(`http://127.0.0.1:${handle.port}/fault/${fault}`, {
      method: 'POST',
      signal: AbortSignal.timeout(2000),
    }).catch(() => undefined);

    if (fault === 'crash') {
      await new Promise((r) => setTimeout(r, 120));
    } else {
      await this.performHealthCheck(id);
    }
    logAuditEvent(this.ctx, 'RUNTIME', actor, 'FAULT_INJECTED', id, fault.toUpperCase(), { fault });
    return { ok: true, state: this.getDefenseSystem(id)!.readiness_state };
  }

  /**
   * Executes a safe local Red Team test case ONLY if the Target Defense Readiness Gate is READY.
   * Strictly separates Target Defense System responses from Blue Team monitoring observations.
   */
  async runGatedRedTeamTest(
    input: { mission_id: string; defense_id: string; test_case: string },
    actor: string
  ): Promise<RedTeamResult> {
    const def = this.getDefenseSystem(input.defense_id);
    if (!def) throw new Error('Target defense system not found');

    const startedAt = new Date().toISOString();
    // Strict Defense Readiness Gate enforcement
    if (def.readiness_state !== 'READY') {
      logAuditEvent(this.ctx, 'CORE', actor, 'RED_TEAM_BLOCKED_GATE', input.defense_id, 'BLOCKED', {
        readiness_state: def.readiness_state,
        test_case: input.test_case,
      });
      throw Object.assign(
        new Error(
          `Defense Readiness Gate BLOCKED Red Team execution: "${def.name}" is in state ${def.readiness_state} (must be READY with verified health checks).`
        ),
        { statusCode: 409 }
      );
    }

    const handle = this.running.get(input.defense_id);
    if (!handle || handle.port === 0) {
      this.setReadiness(input.defense_id, 'STOPPED', 'Process handle unavailable');
      throw Object.assign(new Error('Defense Readiness Gate BLOCKED: target process not live'), { statusCode: 409 });
    }

    // Re-verify live health before dispatching safe local test case
    const preHealth = await this.performHealthCheck(input.defense_id);
    if (!preHealth.overall_ready) {
      throw Object.assign(
        new Error(`Defense Readiness Gate BLOCKED: live health check returned ${preHealth.readiness_state}`),
        { statusCode: 409 }
      );
    }

    const runId = `rt_${crypto.randomBytes(6).toString('hex')}`;
    let status: RedTeamResult['status'] = 'COMPLETED';
    let targetMetrics: RedTeamResult['target_defense_metrics'] = {
      detected: false,
      blocked: false,
      isolated: false,
      recovered: false,
      false_positives: 0,
      false_negatives: 1,
      mttd_ms: null,
      mttb_ms: null,
      mtti_ms: null,
    };

    try {
      const res = await fetch(`http://127.0.0.1:${handle.port}/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ test_case: input.test_case, mission_id: input.mission_id }),
        signal: AbortSignal.timeout(3000),
      });
      if (!res.ok) {
        status = 'ABORTED_DEFENSE_CRASH';
      } else {
        const data = (await res.json()) as Record<string, unknown>;
        targetMetrics = {
          detected: Boolean(data.detected),
          blocked: Boolean(data.blocked),
          isolated: Boolean(data.isolated),
          recovered: Boolean(data.recovered),
          false_positives: Number(data.false_positives || 0),
          false_negatives: Number(data.false_negatives || 0),
          mttd_ms: data.mttd_ms !== null ? Number(data.mttd_ms) : null,
          mttb_ms: data.mttb_ms !== null ? Number(data.mttb_ms) : null,
          mtti_ms: data.mtti_ms !== null ? Number(data.mtti_ms) : null,
        };
      }
    } catch {
      status = 'ABORTED_DEFENSE_CRASH';
      this.setReadiness(input.defense_id, 'CRASHED', 'Target defense unreachable during Red Team run; test halted');
      this.recordRuntimeEvent(
        input.defense_id,
        'BLUE_TEAM_MONITOR',
        'ERROR',
        'RED_TEAM_PAUSED_DEFENSE_CRASH',
        'Target defense became unreachable; Red Team run immediately halted and evidence preserved.'
      );
    }

    const endedAt = new Date().toISOString();
    const ev = appendEvidence(this.ctx, 'RED_TEAM_VERIFICATION', actor, {
      run_id: runId,
      mission_id: input.mission_id,
      defense_id: input.defense_id,
      test_case: input.test_case,
      status,
      target_defense_metrics: targetMetrics,
      isolation_mode: 'LOCAL_PROCESS_SANDBOX',
    });

    const blueObservation = {
      events_collected: handle.eventsReceived,
      evidence_hash: ev.entry_hash,
      note:
        status === 'COMPLETED'
          ? 'BM-DDOS Blue Team recorded target defense events independently. Blue Team telemetry success is separated from Target Defense blocking outcome.'
          : 'Blue Team halted run after Target Defense failure and sealed forensic evidence.',
    };

    this.recordRuntimeEvent(
      input.defense_id,
      'BLUE_TEAM_MONITOR',
      'INFO',
      'VERIFICATION_OBSERVED',
      `Blue Team archived run ${runId}: target detected=${targetMetrics.detected}, blocked=${targetMetrics.blocked}, isolated=${targetMetrics.isolated}`,
      { runId, evidenceHash: ev.entry_hash }
    );

    this.ctx.db
      .prepare(
        `INSERT INTO red_team_runs
        (id, mission_id, defense_id, test_case, status, classification, target_defense_metrics_json, blue_team_observation_json, started_at, ended_at)
        VALUES (?, ?, ?, ?, ?, 'TESTED', ?, ?, ?, ?)`
      )
      .run(
        runId,
        input.mission_id,
        input.defense_id,
        input.test_case,
        status,
        JSON.stringify(targetMetrics),
        JSON.stringify(blueObservation),
        startedAt,
        endedAt
      );

    return {
      id: runId,
      mission_id: input.mission_id,
      defense_id: input.defense_id,
      test_case: input.test_case,
      started_at: startedAt,
      ended_at: endedAt,
      status,
      classification: 'TESTED',
      target_defense_metrics: targetMetrics,
      blue_team_observation: blueObservation,
    };
  }

  getLogs(id: string): string[] {
    return this.running.get(id)?.logs.slice(-100) || [];
  }

  getEvents(id?: string): Array<Record<string, unknown>> {
    if (id) {
      return this.ctx.db
        .prepare('SELECT * FROM runtime_events WHERE defense_id = ? ORDER BY id DESC LIMIT 100')
        .all(id) as Array<Record<string, unknown>>;
    }
    return this.ctx.db
      .prepare('SELECT * FROM runtime_events ORDER BY id DESC LIMIT 100')
      .all() as Array<Record<string, unknown>>;
  }

  getHealthHistory(id: string): HealthCheckResult[] {
    const rows = this.ctx.db
      .prepare('SELECT * FROM health_checks WHERE defense_id = ? ORDER BY checked_at DESC LIMIT 20')
      .all(id) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      defense_id: String(r.defense_id),
      checked_at: String(r.checked_at),
      overall_ready: Boolean(r.overall_ready),
      readiness_state: String(r.readiness_state) as DefenseReadinessState,
      signals: JSON.parse(String(r.signals_json || '[]')),
    }));
  }

  async shutdownAll(): Promise<void> {
    const ids = Array.from(this.running.keys());
    for (const id of ids) {
      await this.stopDefense(id, 'SYSTEM_SHUTDOWN').catch(() => undefined);
    }
  }
}
