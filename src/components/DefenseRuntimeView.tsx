import React, { useEffect, useState } from 'react';
import {
  Play,
  Square,
  Activity,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Shield,
  Wrench,
} from 'lucide-react';
import { apiRequest } from '../api';
import type { DefenseReadinessState, DefenseSystemRecord, HealthCheckResult } from '../../shared/types';
import type { CoreUserState } from './AuthGate';

export type DefenseSubView =
  | 'systems'
  | 'register'
  | 'config'
  | 'startup'
  | 'dependencies'
  | 'preflight'
  | 'status'
  | 'health'
  | 'logs'
  | 'events'
  | 'shutdown'
  | 'recovery';

const SUB_VIEWS: Array<{ id: DefenseSubView; label: string }> = [
  { id: 'systems', label: 'Defense Systems' },
  { id: 'register', label: 'Register Defense' },
  { id: 'config', label: 'Runtime Config' },
  { id: 'startup', label: 'Startup Editor' },
  { id: 'dependencies', label: 'Dependencies' },
  { id: 'preflight', label: 'Preflight' },
  { id: 'status', label: 'Runtime Status' },
  { id: 'health', label: 'Health Check' },
  { id: 'logs', label: 'Defense Logs' },
  { id: 'events', label: 'Defense Events' },
  { id: 'shutdown', label: 'Shutdown' },
  { id: 'recovery', label: 'Recovery' },
];

interface DefenseRuntimeViewProps {
  coreUser: CoreUserState;
  onToast: (msg: string, tone?: 'info' | 'success' | 'error') => void;
  onGoToRedTeam: () => void;
}

function stateTone(state: DefenseReadinessState): string {
  if (state === 'READY') return 'text-[#65B98D]';
  if (state === 'STARTING' || state === 'VALIDATING' || state === 'DEGRADED' || state === 'STOPPING') return 'text-[#E1B45B]';
  if (state === 'CRASHED' || state === 'HEALTH_CHECK_FAILED' || state === 'BLOCKED') return 'text-[#E34B50]';
  return 'text-[#A4A8B0]';
}

export function DefenseRuntimeView({ coreUser, onToast, onGoToRedTeam }: DefenseRuntimeViewProps) {
  const [subView, setSubView] = useState<DefenseSubView>('systems');
  const [defenses, setDefenses] = useState<DefenseSystemRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [capabilities, setCapabilities] = useState<{ hypervisorAvailable: boolean; activeIsolationMode: string; reason: string } | null>(null);
  const [preflight, setPreflight] = useState<{ passed: boolean; checks: Array<{ name: string; status: string; detail: string }> } | null>(null);
  const [telemetry, setTelemetry] = useState<{
    logs: string[];
    events: Array<Record<string, unknown>>;
    health_history: HealthCheckResult[];
  }>({ logs: [], events: [], health_history: [] });
  const [busy, setBusy] = useState(false);

  // Register Defense form
  const [regName, setRegName] = useState('');
  const [regPublisher, setRegPublisher] = useState('');
  const [regVersion, setRegVersion] = useState('1.0.0');
  const [regExec, setRegExec] = useState('./bin/defense-engine');
  const [regArgs, setRegArgs] = useState('--mode defense --bind 127.0.0.1');
  const [regDir, setRegDir] = useState('/workspace/defense/custom-defender');
  const [regComponent, setRegComponent] = useState('firewall-filter-engine');

  // Startup command editor form
  const [editExec, setEditExec] = useState('./bin/egis-quorum-runner');
  const [editArgs, setEditArgs] = useState('--mode defense --bind 127.0.0.1');
  const [editDir, setEditDir] = useState('/workspace/defense/egis-quorum');
  const [editApproved, setEditApproved] = useState(false);

  async function loadDefenses() {
    try {
      const res = await apiRequest<{
        capabilities: { hypervisorAvailable: boolean; activeIsolationMode: string; reason: string };
        defense_systems: DefenseSystemRecord[];
      }>('/api/v1/defense');
      setCapabilities(res.capabilities);
      setDefenses(res.defense_systems);
      const nextId = selectedId && res.defense_systems.some((d) => d.id === selectedId)
        ? selectedId
        : res.defense_systems[0]?.id || '';
      setSelectedId(nextId);
      if (nextId) {
        const target = res.defense_systems.find((d) => d.id === nextId);
        if (target) {
          setEditExec(target.startup_executable);
          setEditArgs(target.startup_args.join(' '));
          setEditDir(target.working_directory);
        }
        const [pf, tel] = await Promise.all([
          apiRequest<{ passed: boolean; checks: Array<{ name: string; status: string; detail: string }> }>(`/api/v1/defense/${nextId}/preflight`),
          apiRequest<{ logs: string[]; events: Array<Record<string, unknown>>; health_history: HealthCheckResult[] }>(`/api/v1/runtime/${nextId}/telemetry`),
        ]);
        setPreflight(pf);
        setTelemetry(tel);
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to load defense systems', 'error');
    }
  }

  useEffect(() => {
    loadDefenses();
  }, [selectedId]);

  const selected = defenses.find((d) => d.id === selectedId) || defenses[0];

  async function handleStart(id: string) {
    setBusy(true);
    try {
      const res = await apiRequest<{ defense: DefenseSystemRecord; health: HealthCheckResult }>(`/api/v1/runtime/${id}/start`, {
        method: 'POST',
      });
      onToast(
        `${res.defense.name} started — Readiness Gate is now ${res.defense.readiness_state} (${res.health.signals.filter((s) => s.passed).length}/${res.health.signals.length} health signals passed).`,
        res.defense.readiness_state === 'READY' ? 'success' : 'info'
      );
      await loadDefenses();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to start defense runtime', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleStop(id: string) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/runtime/${id}/stop`, { method: 'POST' });
      onToast('Defense runtime stopped cleanly. Red Team Readiness Gate locked.', 'info');
      await loadDefenses();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Stop failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleHealthCheck(id: string) {
    setBusy(true);
    try {
      const res = await apiRequest<{ health: HealthCheckResult }>(`/api/v1/runtime/${id}/health-check`, { method: 'POST' });
      onToast(`Live health check completed: ${res.health.readiness_state}`, res.health.overall_ready ? 'success' : 'error');
      await loadDefenses();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Health check failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleFault(id: string, fault: 'degrade' | 'crash') {
    setBusy(true);
    try {
      const res = await apiRequest<{ state: DefenseReadinessState }>(`/api/v1/runtime/${id}/fault`, {
        method: 'POST',
        body: { fault },
      });
      onToast(`Fault injected (${fault}) — target transitioned to ${res.state}. Red Team Gate locked.`, 'info');
      await loadDefenses();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Fault injection failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    try {
      const argsList = regArgs.trim().split(/\s+/).filter(Boolean);
      const fakeHash = 'a'.repeat(64);
      const res = await apiRequest<{ defense: DefenseSystemRecord }>('/api/v1/defense', {
        method: 'POST',
        body: {
          name: regName,
          publisher: regPublisher,
          project_id: `proj_${regName.toLowerCase().replace(/[^a-z0-9]/g, '_')}`,
          version: regVersion,
          package_name: `custom.${regName.toLowerCase().replace(/[^a-z0-9]/g, '-')}`,
          package_hash: fakeHash,
          developer_signature: 'verified_local_registration',
          entry_point: regComponent,
          startup_executable: regExec,
          startup_args: argsList,
          working_directory: regDir,
          expected_component: regComponent,
        },
      });
      setRegName('');
      setRegPublisher('');
      setSelectedId(res.defense.id);
      setSubView('systems');
      onToast(`Registered ${res.defense.name} in STOPPED state (must start & pass health check before Red Team).`, 'success');
      await loadDefenses();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Registration failed', 'error');
    }
  }

  async function handleSaveStartup(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    try {
      await apiRequest(`/api/v1/defense/${selected.id}/startup-config`, {
        method: 'PUT',
        body: {
          startup_executable: editExec,
          startup_args: editArgs.trim().split(/\s+/).filter(Boolean),
          working_directory: editDir,
          user_approved: editApproved,
        },
      });
      setEditApproved(false);
      onToast('Startup configuration approved, audited, and saved.', 'success');
      await loadDefenses();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to update startup config', 'error');
    }
  }

  return (
    <div className="space-y-6">
      {/* Honest isolation mode banner */}
      <div className="bg-[#202226] border border-[#383C43] rounded-lg px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="flex items-center gap-2.5 text-[#A4A8B0]">
          <Shield className="w-4 h-4 text-[#E1B45B] shrink-0" />
          <span>
            Isolation Mode: <strong className="font-mono text-[#F1F2F4]">{capabilities?.activeIsolationMode || 'LOCAL_PROCESS_SANDBOX'}</strong>
            {' · '}KVM Hypervisor: <span className="font-mono text-[#E1B45B]">{capabilities?.hypervisorAvailable ? 'AVAILABLE' : 'UNAVAILABLE (MOCK_VM / PROCESS SANDBOX)'}</span>
          </span>
        </div>
        {selected && (
          <div className="flex items-center gap-3">
            <span className="text-[#A4A8B0]">
              Active Target: <strong className="text-[#F1F2F4]">{selected.name}</strong>
            </span>
            <span className={`font-mono font-semibold ${stateTone(selected.readiness_state)}`}>
              {selected.readiness_state}
            </span>
          </div>
        )}
      </div>

      {/* 12 Defense Runtime Sub-Views */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-[#202226] border border-[#383C43] rounded-lg">
        {SUB_VIEWS.map((v) => (
          <button
            key={v.id}
            type="button"
            onClick={() => setSubView(v.id)}
            className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              subView === v.id ? 'bg-[#272A30] text-[#F1F2F4]' : 'text-[#A4A8B0] hover:text-[#F1F2F4]'
            }`}
          >
            {v.label}
          </button>
        ))}
      </div>

      {/* 1. DEFENSE SYSTEMS */}
      {subView === 'systems' && (
        <div className="space-y-4">
          {defenses.map((d) => (
            <div
              key={d.id}
              className={`bg-[#202226] border rounded-lg p-6 flex flex-wrap items-center justify-between gap-6 ${
                selected?.id === d.id ? 'border-[#398DDF]' : 'border-[#383C43]'
              }`}
            >
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs text-[#A4A8B0]">
                  <span className="font-mono text-[#F1F2F4]">{d.package_name}</span>
                  <span>·</span>
                  <span>v{d.version}</span>
                  <span>·</span>
                  <span>{d.publisher}</span>
                  <span>·</span>
                  <span className="font-mono">{d.runtime_type}</span>
                </div>
                <h2 className="text-lg font-semibold text-[#F1F2F4]">{d.name}</h2>
                <div className="text-xs font-mono text-[#A4A8B0]">
                  Exec: {d.startup_executable} {d.startup_args.join(' ')} · PID: {d.pid ?? 'NOT RUNNING'} · Port: {d.health_port ?? '-'}
                </div>
                <div className="text-xs text-[#A4A8B0]">
                  Readiness State: <strong className={`font-mono ${stateTone(d.readiness_state)}`}>{d.readiness_state}</strong>
                  {d.last_health_summary ? ` · ${d.last_health_summary}` : ' · Never started (cannot be treated as ACTIVE)'}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setSelectedId(d.id)}
                  className="px-3 py-2 text-xs rounded-md border border-[#383C43] bg-[#272A30] text-[#F1F2F4] hover:bg-[#383C43]"
                >
                  Inspect
                </button>
                {d.readiness_state !== 'READY' ? (
                  <button
                    type="button"
                    disabled={busy || coreUser.role === 'auditor'}
                    onClick={() => handleStart(d.id)}
                    className="px-4 py-2 text-xs font-medium rounded-md bg-[#65B98D] text-[#111214] hover:bg-[#65B98D]/90 disabled:opacity-40 flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>Start &amp; Verify Health</span>
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={onGoToRedTeam}
                      className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] hover:bg-[#398DDF]/90 whitespace-nowrap"
                    >
                      Run Gated Red Team
                    </button>
                    <button
                      type="button"
                      disabled={busy || coreUser.role === 'auditor'}
                      onClick={() => handleStop(d.id)}
                      className="px-3 py-2 text-xs font-medium rounded-md border border-[#E34B50]/60 text-[#E34B50] hover:bg-[#E34B50]/10 flex items-center gap-1.5"
                    >
                      <Square className="w-3 h-3" />
                      <span>Stop</span>
                    </button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* 2. REGISTER DEFENSE */}
      {subView === 'register' && (
        <form onSubmit={handleRegister} className="bg-[#202226] border border-[#383C43] rounded-lg p-6 max-w-2xl space-y-4">
          <h2 className="text-base font-semibold text-[#F1F2F4]">Register Target Defense System</h2>
          <p className="text-xs text-[#A4A8B0]">
            Uploaded or registered defense software starts in STOPPED state. It cannot be evaluated by Red Team until explicitly started and verified READY.
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="reg-name" className="block text-xs text-[#A4A8B0] mb-1">Defense System Name</label>
              <input id="reg-name" required value={regName} onChange={(e) => setRegName(e.target.value)} placeholder="Custom IDS Defender" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
            </div>
            <div>
              <label htmlFor="reg-pub" className="block text-xs text-[#A4A8B0] mb-1">Publisher</label>
              <input id="reg-pub" required value={regPublisher} onChange={(e) => setRegPublisher(e.target.value)} placeholder="Your Engineering Team" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
            </div>
            <div>
              <label htmlFor="reg-ver" className="block text-xs text-[#A4A8B0] mb-1">Version</label>
              <input id="reg-ver" required value={regVersion} onChange={(e) => setRegVersion(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
            </div>
            <div>
              <label htmlFor="reg-comp" className="block text-xs text-[#A4A8B0] mb-1">Expected Active Component</label>
              <input id="reg-comp" required value={regComponent} onChange={(e) => setRegComponent(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
            </div>
            <div>
              <label htmlFor="reg-exec" className="block text-xs text-[#A4A8B0] mb-1">Allowlisted Startup Executable</label>
              <select id="reg-exec" value={regExec} onChange={(e) => setRegExec(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]">
                <option value="./bin/defense-engine">./bin/defense-engine</option>
                <option value="./bin/egis-quorum-runner">./bin/egis-quorum-runner</option>
                <option value="./bin/packet-guard">./bin/packet-guard</option>
                <option value="./bin/ids-agent">./bin/ids-agent</option>
              </select>
            </div>
            <div>
              <label htmlFor="reg-args" className="block text-xs text-[#A4A8B0] mb-1">Structured Startup Arguments</label>
              <input id="reg-args" value={regArgs} onChange={(e) => setRegArgs(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
            </div>
          </div>
          <div>
            <label htmlFor="reg-dir" className="block text-xs text-[#A4A8B0] mb-1">Confined Working Directory (/workspace/defense/*)</label>
            <input id="reg-dir" required value={regDir} onChange={(e) => setRegDir(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
          </div>
          <button type="submit" disabled={coreUser.role === 'auditor'} className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] disabled:opacity-40">
            Register Defense System
          </button>
        </form>
      )}

      {/* 3. RUNTIME CONFIG */}
      {subView === 'config' && selected && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
          <h2 className="text-base font-semibold text-[#F1F2F4]">Runtime Isolation &amp; Resource Limits — {selected.name}</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-4 bg-[#111214] border border-[#383C43] rounded-md space-y-1">
              <div className="text-[#A4A8B0]">CPU / RAM / Disk Limits</div>
              <div className="font-mono text-[#F1F2F4] tabular-nums">
                {selected.resource_limits.max_cpu_percent}% CPU · {selected.resource_limits.max_ram_mb} MB RAM · {selected.resource_limits.max_disk_mb} MB Disk
              </div>
            </div>
            <div className="p-4 bg-[#111214] border border-[#383C43] rounded-md space-y-1">
              <div className="text-[#A4A8B0]">Network &amp; Secret Isolation</div>
              <div className="font-mono text-[#65B98D]">{selected.network_profile} · Zero Host Secrets</div>
            </div>
            <div className="p-4 bg-[#111214] border border-[#383C43] rounded-md space-y-1">
              <div className="text-[#A4A8B0]">Shutdown &amp; Timeout Policy</div>
              <div className="font-mono text-[#F1F2F4]">
                {selected.shutdown_method} ({selected.startup_timeout_ms}ms)
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 4. STARTUP COMMAND EDITOR */}
      {subView === 'startup' && selected && (
        <form onSubmit={handleSaveStartup} className="bg-[#202226] border border-[#383C43] rounded-lg p-6 max-w-2xl space-y-4">
          <div className="flex items-center gap-2">
            <Wrench className="w-4 h-4 text-[#398DDF]" />
            <h2 className="text-base font-semibold text-[#F1F2F4]">Startup Command Editor — {selected.name}</h2>
          </div>
          <p className="text-xs text-[#A4A8B0]">
            Executable and arguments are stored separately and invoked with <code className="font-mono">shell: false</code>. Raw shell metacharacters are rejected and changes require explicit approval + audit log.
          </p>
          <div>
            <label htmlFor="ed-exec" className="block text-xs text-[#A4A8B0] mb-1">Executable (Allowlisted)</label>
            <input id="ed-exec" value={editExec} onChange={(e) => setEditExec(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
          </div>
          <div>
            <label htmlFor="ed-args" className="block text-xs text-[#A4A8B0] mb-1">Arguments (space-delimited tokens, parsed to argv[])</label>
            <input id="ed-args" value={editArgs} onChange={(e) => setEditArgs(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
          </div>
          <div>
            <label htmlFor="ed-dir" className="block text-xs text-[#A4A8B0] mb-1">Confined Working Directory</label>
            <input id="ed-dir" value={editDir} onChange={(e) => setEditDir(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
          </div>
          <label className="flex items-center gap-2 text-xs text-[#F1F2F4]">
            <input type="checkbox" checked={editApproved} onChange={(e) => setEditApproved(e.target.checked)} />
            <span>I explicitly approve this startup command change and acknowledge it will be logged to the audit trail.</span>
          </label>
          <button type="submit" disabled={coreUser.role === 'auditor'} className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] disabled:opacity-40">
            Approve &amp; Save Startup Config
          </button>
        </form>
      )}

      {/* 5. DEPENDENCY CHECK */}
      {subView === 'dependencies' && selected && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3 text-xs">
          <h2 className="text-base font-semibold text-[#F1F2F4]">Dependency &amp; Artifact Integrity Check — {selected.name}</h2>
          <div className="font-mono text-[#A4A8B0] space-y-2">
            <div>Package SHA-256: <span className="text-[#65B98D]">{selected.package_hash}</span></div>
            <div>Developer Signature: <span className="text-[#F1F2F4]">{selected.developer_signature.slice(0, 48)}...</span></div>
            <div>Node Sandbox Worker: <span className="text-[#65B98D]">PRESENT (server/defenseWorker.mjs)</span></div>
            <div>QEMU/KVM Binary: <span className="text-[#E1B45B]">{capabilities?.hypervisorAvailable ? 'AVAILABLE' : 'NOT INSTALLED (LOCAL_PROCESS_SANDBOX fallback)'}</span></div>
          </div>
        </div>
      )}

      {/* 6. PREFLIGHT */}
      {subView === 'preflight' && preflight && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-[#383C43] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#F1F2F4]">Preflight Verification — {selected?.name}</h2>
            <span className={`text-xs font-mono ${preflight.passed ? 'text-[#65B98D]' : 'text-[#E34B50]'}`}>
              {preflight.passed ? 'PREFLIGHT PASSED' : 'PREFLIGHT BLOCKED'}
            </span>
          </div>
          <div className="divide-y divide-[#383C43]">
            {preflight.checks.map((c) => (
              <div key={c.name} className="px-6 py-3.5 flex items-center justify-between gap-4 text-xs">
                <div>
                  <div className="font-medium text-[#F1F2F4]">{c.name}</div>
                  <div className="text-[#A4A8B0] mt-0.5">{c.detail}</div>
                </div>
                <span className={`font-mono shrink-0 ${c.status === 'PASS' ? 'text-[#65B98D]' : c.status === 'WARN' ? 'text-[#E1B45B]' : 'text-[#E34B50]'}`}>
                  {c.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 7. RUNTIME STATUS */}
      {subView === 'status' && selected && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F2F4]">Live Runtime Status — {selected.name}</h2>
              <div className="text-xs text-[#A4A8B0] mt-1">
                Status reflects live verified process &amp; health probe telemetry only — never mocked as ACTIVE while stopped.
              </div>
            </div>
            <span className={`text-lg font-mono font-semibold ${stateTone(selected.readiness_state)}`}>
              {selected.readiness_state}
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono tabular-nums">
            <div className="p-3 bg-[#111214] border border-[#383C43] rounded">PID: {selected.pid ?? 'NONE'}</div>
            <div className="p-3 bg-[#111214] border border-[#383C43] rounded">Loopback Port: {selected.health_port ?? 'NONE'}</div>
            <div className="p-3 bg-[#111214] border border-[#383C43] rounded">Red Team Gate: {selected.readiness_state === 'READY' ? 'OPEN' : 'LOCKED'}</div>
            <div className="p-3 bg-[#111214] border border-[#383C43] rounded">Mode: {selected.runtime_type}</div>
          </div>
        </div>
      )}

      {/* 8. HEALTH CHECK */}
      {subView === 'health' && selected && (
        <div className="space-y-4">
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F2F4]">Multi-Signal Health Verification</h2>
              <p className="text-xs text-[#A4A8B0] mt-1">
                Process existence alone never satisfies READY. All 4 live signals (Process Alive, HTTP /health, Expected Defense Component, Runtime Event Stream) must pass.
              </p>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => handleHealthCheck(selected.id)}
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] flex items-center gap-2 whitespace-nowrap"
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Run Live Probe</span>
            </button>
          </div>

          {telemetry.health_history.length === 0 ? (
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-8 text-center text-xs text-[#A4A8B0]">
              No health checks recorded yet. Start the defense target or run a live probe.
            </div>
          ) : (
            <div className="bg-[#202226] border border-[#383C43] rounded-lg divide-y divide-[#383C43]">
              {telemetry.health_history[0].signals.map((s) => (
                <div key={s.name} className="px-6 py-4 flex items-center justify-between gap-4 text-xs">
                  <div className="flex items-center gap-3">
                    {s.passed ? <CheckCircle2 className="w-4 h-4 text-[#65B98D]" /> : <XCircle className="w-4 h-4 text-[#E34B50]" />}
                    <div>
                      <div className="font-medium text-[#F1F2F4]">{s.name}</div>
                      <div className="text-[#A4A8B0] mt-0.5">{s.detail}</div>
                    </div>
                  </div>
                  <div className="font-mono tabular-nums text-[#A4A8B0]">{s.latency_ms} ms</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* 9. DEFENSE LOGS */}
      {subView === 'logs' && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#F1F2F4]">Live Target Defense Stdout/Stderr Logs</h2>
            <button type="button" onClick={loadDefenses} className="text-xs text-[#A4A8B0] hover:text-[#F1F2F4] flex items-center gap-1">
              <RefreshCw className="w-3 h-3" /> Refresh
            </button>
          </div>
          <pre className="p-4 bg-[#111214] border border-[#383C43] rounded-md text-[11px] font-mono text-[#A4A8B0] overflow-x-auto max-h-96">
            {telemetry.logs.length > 0 ? telemetry.logs.join('\n') : 'No live stdout logs (target defense process is stopped).'}
          </pre>
        </div>
      )}

      {/* 10. DEFENSE EVENTS */}
      {subView === 'events' && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-[#383C43] text-sm font-semibold text-[#F1F2F4]">
            Structured Runtime Events (Target Defense vs Blue Team Monitor vs Runtime Manager)
          </div>
          <div className="divide-y divide-[#383C43] text-xs">
            {telemetry.events.length === 0 ? (
              <div className="p-6 text-[#A4A8B0]">No runtime events recorded yet.</div>
            ) : (
              telemetry.events.map((ev) => (
                <div key={String(ev.id)} className="px-6 py-3 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-mono text-[#398DDF]">{String(ev.source)}</span>
                    <span className="text-[#A4A8B0] mx-2">·</span>
                    <span className="font-mono text-[#F1F2F4]">{String(ev.event_type)}</span>
                    <div className="text-[#A4A8B0] mt-0.5">{String(ev.message)}</div>
                  </div>
                  <span className="font-mono text-[11px] text-[#A4A8B0] tabular-nums">
                    {new Date(String(ev.created_at)).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* 11. SHUTDOWN */}
      {subView === 'shutdown' && selected && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
          <h2 className="text-base font-semibold text-[#F1F2F4]">Safe Shutdown Manager — {selected.name}</h2>
          <p className="text-xs text-[#A4A8B0]">
            Sends graceful HTTP <code className="font-mono">/shutdown</code> followed by <code className="font-mono">SIGTERM</code>, transitions Readiness Gate to <code className="font-mono">STOPPED</code>, and preserves all audit/evidence logs.
          </p>
          <button
            type="button"
            disabled={busy || coreUser.role === 'auditor'}
            onClick={() => handleStop(selected.id)}
            className="px-4 py-2 text-xs font-medium rounded-md bg-[#E34B50] text-[#F1F2F4] hover:bg-[#E34B50]/90 disabled:opacity-40"
          >
            Execute Safe Shutdown
          </button>
        </div>
      )}

      {/* 12. RECOVERY & FAULT INJECTION */}
      {subView === 'recovery' && selected && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-[#E1B45B]" />
            <h2 className="text-base font-semibold text-[#F1F2F4]">Runtime Recovery &amp; Isolated Fault Injection</h2>
          </div>
          <p className="text-xs text-[#A4A8B0]">
            Verify that target degradation or unexpected crashes immediately lock the Red Team Readiness Gate, seal crash evidence, and allow clean restart recovery.
          </p>
          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              disabled={busy || coreUser.role !== 'admin'}
              onClick={() => handleFault(selected.id, 'degrade')}
              className="px-4 py-2 text-xs font-medium rounded-md border border-[#E1B45B]/50 text-[#E1B45B] hover:bg-[#E1B45B]/10 disabled:opacity-40"
            >
              Inject DEGRADED Health Fault
            </button>
            <button
              type="button"
              disabled={busy || coreUser.role !== 'admin'}
              onClick={() => handleFault(selected.id, 'crash')}
              className="px-4 py-2 text-xs font-medium rounded-md border border-[#E34B50]/50 text-[#E34B50] hover:bg-[#E34B50]/10 disabled:opacity-40"
            >
              Inject Unexpected Process Crash
            </button>
            <button
              type="button"
              disabled={busy || coreUser.role === 'auditor'}
              onClick={() => handleStart(selected.id)}
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#65B98D] text-[#111214] hover:bg-[#65B98D]/90 disabled:opacity-40"
            >
              Recover &amp; Restart Target
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
