import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  Play,
  Download,
  RefreshCw,
  AlertTriangle,
  Database,
  Key,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import { apiRequest } from '../api';
import type {
  AiFindingRecord,
  DefenseSystemRecord,
  EvidenceEntry,
  RedTeamResult,
  TrustStoreKey,
} from '../../shared/types';
import type { CoreUserState } from './AuthGate';

export type CoreTab =
  | 'overview'
  | 'missions'
  | 'red-team'
  | 'blue-team'
  | 'ai-engine'
  | 'evidence'
  | 'security'
  | 'audit'
  | 'settings';

interface CoreCommandCenterProps {
  activeTab: CoreTab;
  onSelectTab: (tab: CoreTab) => void;
  coreUser: CoreUserState;
  onGoToDefenseRuntime: () => void;
  onToast: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}

const CORE_TABS: Array<{ id: CoreTab; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'missions', label: 'Missions' },
  { id: 'red-team', label: 'Red Team' },
  { id: 'blue-team', label: 'Blue Team' },
  { id: 'ai-engine', label: 'AI & Rules' },
  { id: 'evidence', label: 'Evidence Vault' },
  { id: 'security', label: 'RBAC & Trust' },
  { id: 'audit', label: 'Audit Log' },
  { id: 'settings', label: 'Backup & Config' },
];

export function CoreCommandCenter({
  activeTab,
  onSelectTab,
  coreUser,
  onGoToDefenseRuntime,
  onToast,
}: CoreCommandCenterProps) {
  const [loading, setLoading] = useState(true);
  const [missions, setMissions] = useState<Array<Record<string, unknown>>>([]);
  const [redRuns, setRedRuns] = useState<RedTeamResult[]>([]);
  const [aiFindings, setAiFindings] = useState<AiFindingRecord[]>([]);
  const [evidenceEntries, setEvidenceEntries] = useState<EvidenceEntry[]>([]);
  const [evidenceIntegrity, setEvidenceIntegrity] = useState<{ valid: boolean; checkedEntries: number; failures: string[] } | null>(null);
  const [trustKeys, setTrustKeys] = useState<TrustStoreKey[]>([]);
  const [defenses, setDefenses] = useState<DefenseSystemRecord[]>([]);
  const [auditEvents, setAuditEvents] = useState<Array<Record<string, unknown>>>([]);
  const [coreUsers, setCoreUsers] = useState<Array<Record<string, unknown>>>([]);
  const [runtimeCap, setRuntimeCap] = useState<{ hypervisorAvailable: boolean; activeIsolationMode: string; reason: string } | null>(null);

  // Forms
  const [missionName, setMissionName] = useState('');
  const [missionScope, setMissionScope] = useState('Isolated loopback sandbox (127.0.0.1 only)');
  const [selectedDefenseId, setSelectedDefenseId] = useState('');
  const [selectedTestCase, setSelectedTestCase] = useState('SYN_FLOOD_LOCAL_PROBE');
  const [runningRedTeam, setRunningRedTeam] = useState(false);
  const [gateError, setGateError] = useState<string | null>(null);

  const [newUserUsername, setNewUserUsername] = useState('');
  const [newUserRole, setNewUserRole] = useState<'operator' | 'auditor' | 'admin'>('operator');
  const [newUserPassword, setNewUserPassword] = useState('');

  const [ssrfUrl, setSsrfUrl] = useState('http://169.254.169.254/latest/meta-data/');
  const [ssrfResult, setSsrfResult] = useState<{ ok: boolean; reason?: string } | null>(null);
  const [backupResult, setBackupResult] = useState<{ backupPath: string; sha256: string; sizeBytes: number } | null>(null);

  async function loadAll() {
    setLoading(true);
    try {
      const ov = await apiRequest<{
        missions: Array<Record<string, unknown>>;
        red_team_runs: RedTeamResult[];
        ai_findings: AiFindingRecord[];
        evidence_integrity: { valid: boolean; checkedEntries: number; failures: string[] };
        trust_store_keys: TrustStoreKey[];
        defense_systems: DefenseSystemRecord[];
        runtime_capabilities: { hypervisorAvailable: boolean; activeIsolationMode: string; reason: string };
      }>('/api/v1/core/overview');

      setMissions(ov.missions);
      setRedRuns(ov.red_team_runs);
      setAiFindings(ov.ai_findings);
      setEvidenceIntegrity(ov.evidence_integrity);
      setTrustKeys(ov.trust_store_keys);
      setDefenses(ov.defense_systems);
      setRuntimeCap(ov.runtime_capabilities);
      if (!selectedDefenseId && ov.defense_systems.length > 0) {
        setSelectedDefenseId(ov.defense_systems[0].id);
      }

      const ev = await apiRequest<{ entries: EvidenceEntry[]; verification: { valid: boolean; checkedEntries: number; failures: string[] } }>(
        '/api/v1/core/evidence'
      );
      setEvidenceEntries(ev.entries);
      setEvidenceIntegrity(ev.verification);

      if (coreUser.role === 'admin' || coreUser.role === 'auditor') {
        const [aud, usr] = await Promise.all([
          apiRequest<{ events: Array<Record<string, unknown>> }>('/api/v1/core/audit'),
          apiRequest<{ users: Array<Record<string, unknown>> }>('/api/v1/core/users'),
        ]);
        setAuditEvents(aud.events);
        setCoreUsers(usr.users);
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to load Core data', 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadAll();
  }, [activeTab]);

  async function handleCreateMission(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiRequest('/api/v1/core/missions', {
        method: 'POST',
        body: { name: missionName, target_defense_id: selectedDefenseId, scope: missionScope },
      });
      setMissionName('');
      onToast('Local verification mission created.', 'success');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Mission creation failed', 'error');
    }
  }

  async function handleRunRedTeam() {
    setGateError(null);
    setRunningRedTeam(true);
    try {
      const res = await apiRequest<{ result: RedTeamResult }>('/api/v1/core/red-team/run', {
        method: 'POST',
        body: {
          mission_id: String(missions[0]?.id || 'msn_local_egis_01'),
          defense_id: selectedDefenseId,
          test_case: selectedTestCase,
        },
      });
      onToast(
        `Red Team test ${res.result.id} completed: detected=${res.result.target_defense_metrics.detected}, blocked=${res.result.target_defense_metrics.blocked}`,
        'success'
      );
      await loadAll();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Red Team execution blocked';
      setGateError(msg);
      onToast(msg, 'error');
    } finally {
      setRunningRedTeam(false);
    }
  }

  async function handleHeuristicScan() {
    try {
      await apiRequest('/api/v1/core/ai/heuristic-scan', {
        method: 'POST',
        body: { mission_id: String(missions[0]?.id || 'msn_local_egis_01') },
      });
      onToast('Local heuristic analysis recorded as UNCONFIRMED_AI_FINDING.', 'info');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Heuristic scan failed', 'error');
    }
  }

  async function handleExportEvidence() {
    try {
      const bundle = await apiRequest<Record<string, unknown>>('/api/v1/core/evidence/export', { method: 'POST' });
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `bmddos-evidence-bundle-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      onToast('Signed evidence bundle exported.', 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Export failed', 'error');
    }
  }

  async function handleCreateCoreUser(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiRequest('/api/v1/core/users', {
        method: 'POST',
        body: { username: newUserUsername, role: newUserRole, password: newUserPassword },
      });
      setNewUserUsername('');
      setNewUserPassword('');
      onToast('Core RBAC user provisioned (password change required on first sign-in).', 'success');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to create user', 'error');
    }
  }

  async function handleRevokeKey(keyId: string) {
    try {
      await apiRequest(`/api/v1/core/trust-store/${keyId}/revoke`, {
        method: 'POST',
        body: { reason: 'Revoked via Core Security Console' },
      });
      onToast(`Key ${keyId} revoked in Trust Store.`, 'info');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Revocation failed', 'error');
    }
  }

  async function handleTestSsrf() {
    try {
      const res = await apiRequest<{ ok: boolean; reason?: string }>('/api/v1/core/security/validate-url', {
        method: 'POST',
        body: { url: ssrfUrl },
      });
      setSsrfResult(res);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'SSRF check failed', 'error');
    }
  }

  async function handleBackup() {
    try {
      const res = await apiRequest<{ backupPath: string; sha256: string; sizeBytes: number }>('/api/v1/core/backup', {
        method: 'POST',
      });
      setBackupResult(res);
      onToast('SQLite WAL checkpoint and backup created.', 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Backup failed', 'error');
    }
  }

  const selectedDefense = defenses.find((d) => d.id === selectedDefenseId) || defenses[0];

  return (
    <div className="space-y-6">
      {/* Sub-navigation across all 9 Core Command Center screens */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-[#202226] border border-[#383C43] rounded-lg">
        {CORE_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => onSelectTab(t.id)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === t.id
                ? 'bg-[#272A30] text-[#F1F2F4]'
                : 'text-[#A4A8B0] hover:text-[#F1F2F4]'
            }`}
          >
            {t.label}
          </button>
        ))}
        <button
          type="button"
          onClick={loadAll}
          aria-label="Refresh Core state"
          className="ml-auto px-2.5 py-1.5 text-xs text-[#A4A8B0] hover:text-[#F1F2F4] flex items-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* 1. OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5">
              <div className="text-xs text-[#A4A8B0]">Evidence Chain Status</div>
              <div className="mt-2 text-xl font-semibold font-mono tabular-nums text-[#65B98D]">
                {evidenceIntegrity?.valid ? 'VERIFIED' : 'TAMPERED'}
              </div>
              <div className="mt-1 text-xs text-[#A4A8B0] tabular-nums">
                {evidenceIntegrity?.checkedEntries ?? 0} Ed25519-signed entries
              </div>
            </div>
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5">
              <div className="text-xs text-[#A4A8B0]">Defense Readiness Gate</div>
              <div
                className={`mt-2 text-xl font-semibold font-mono tabular-nums ${
                  defenses.some((d) => d.readiness_state === 'READY') ? 'text-[#65B98D]' : 'text-[#E1B45B]'
                }`}
              >
                {defenses.some((d) => d.readiness_state === 'READY') ? 'READY' : 'LOCKED'}
              </div>
              <div className="mt-1 text-xs text-[#A4A8B0] tabular-nums">
                {defenses.filter((d) => d.readiness_state === 'READY').length} of {defenses.length} defense targets ready
              </div>
            </div>
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5">
              <div className="text-xs text-[#A4A8B0]">Verified Local Red Runs</div>
              <div className="mt-2 text-xl font-semibold font-mono tabular-nums text-[#F1F2F4]">
                {redRuns.length}
              </div>
              <div className="mt-1 text-xs text-[#A4A8B0]">
                Loopback-only isolated verification
              </div>
            </div>
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5">
              <div className="text-xs text-[#A4A8B0]">Trust Store Anchors</div>
              <div className="mt-2 text-xl font-semibold font-mono tabular-nums text-[#F1F2F4]">
                {trustKeys.filter((k) => k.status === 'TRUSTED').length}
              </div>
              <div className="mt-1 text-xs text-[#A4A8B0] tabular-nums">
                {trustKeys.filter((k) => k.status === 'REVOKED').length} revoked keys
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold text-[#F1F2F4]">Active Isolation &amp; Verification Boundary</h2>
                <button
                  type="button"
                  onClick={onGoToDefenseRuntime}
                  className="text-xs font-medium text-[#398DDF] hover:underline whitespace-nowrap shrink-0"
                >
                  Open Defense Runtime Manager
                </button>
              </div>
              <p className="text-sm text-[#A4A8B0] leading-relaxed">
                {runtimeCap?.reason || 'Inspecting local virtualization capabilities...'}
              </p>
              <div className="border-t border-[#383C43] pt-4 grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                <div>
                  <div className="text-[#A4A8B0]">Isolation Mode</div>
                  <div className="mt-1 font-mono text-[#F1F2F4]">{runtimeCap?.activeIsolationMode || 'LOCAL_PROCESS_SANDBOX'}</div>
                </div>
                <div>
                  <div className="text-[#A4A8B0]">Real Hypervisor (KVM)</div>
                  <div className="mt-1 font-mono text-[#E1B45B]">
                    {runtimeCap?.hypervisorAvailable ? 'AVAILABLE' : 'BLOCKED (No /dev/kvm)'}
                  </div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-5 bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3">
              <h2 className="text-base font-semibold text-[#F1F2F4]">Signed-In Core Principal</h2>
              <div className="text-xs space-y-2 text-[#A4A8B0]">
                <div className="flex justify-between">
                  <span>Username</span>
                  <span className="font-mono text-[#F1F2F4]">{coreUser.username}</span>
                </div>
                <div className="flex justify-between">
                  <span>Core RBAC Role</span>
                  <span className="font-mono text-[#398DDF]">{coreUser.role}</span>
                </div>
                <div className="flex justify-between">
                  <span>Nexus Isolation</span>
                  <span className="font-mono text-[#65B98D]">Separated Session &amp; Schema</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 2. MISSIONS */}
      {activeTab === 'missions' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <form onSubmit={handleCreateMission} className="lg:col-span-4 bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
            <h2 className="text-base font-semibold text-[#F1F2F4]">Create Local Mission</h2>
            <div>
              <label htmlFor="mission-name" className="block text-xs text-[#A4A8B0] mb-1">Mission Name</label>
              <input
                id="mission-name"
                required
                value={missionName}
                onChange={(e) => setMissionName(e.target.value)}
                placeholder="EGIS Quorum Burst Evaluation"
                className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
              />
            </div>
            <div>
              <label htmlFor="mission-target" className="block text-xs text-[#A4A8B0] mb-1">Target Defense System</label>
              <select
                id="mission-target"
                value={selectedDefenseId}
                onChange={(e) => setSelectedDefenseId(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
              >
                {defenses.map((d) => (
                  <option key={d.id} value={d.id}>{d.name} ({d.readiness_state})</option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="mission-scope" className="block text-xs text-[#A4A8B0] mb-1">Authorized Scope (Loopback Only)</label>
              <input
                id="mission-scope"
                required
                value={missionScope}
                onChange={(e) => setMissionScope(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
              />
            </div>
            <button
              type="submit"
              disabled={coreUser.role === 'auditor'}
              className="w-full py-2 px-4 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] hover:bg-[#398DDF]/90 disabled:opacity-40"
            >
              Create Mission
            </button>
          </form>

          <div className="lg:col-span-8 bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-[#383C43]">
              <h2 className="text-base font-semibold text-[#F1F2F4]">Registered Missions</h2>
            </div>
            <div className="divide-y divide-[#383C43]">
              {missions.map((m) => (
                <div key={String(m.id)} className="px-6 py-4 flex items-center justify-between gap-4">
                  <div>
                    <div className="text-sm font-medium text-[#F1F2F4]">{String(m.name)}</div>
                    <div className="text-xs text-[#A4A8B0] mt-1">
                      {String(m.scope)} · Target: <span className="font-mono">{String(m.target_defense_id || 'Unassigned')}</span>
                    </div>
                  </div>
                  <div className="text-xs font-mono text-[#A4A8B0] shrink-0">{String(m.status)}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 3. RED TEAM (STRICT READINESS GATE) */}
      {activeTab === 'red-team' && (
        <div className="space-y-6">
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-[#F1F2F4]">Gated Local Red Team Execution</h2>
                <p className="text-xs text-[#A4A8B0] mt-1">
                  Execution is strictly locked until the Target Defense System passes live multi-signal Health Checks and enters READY.
                </p>
              </div>
              <div className="text-xs font-mono">
                Gate Status:{' '}
                <span className={selectedDefense?.readiness_state === 'READY' ? 'text-[#65B98D]' : 'text-[#E34B50]'}>
                  {selectedDefense?.readiness_state || 'NO_TARGET'}
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label htmlFor="rt-defense" className="block text-xs text-[#A4A8B0] mb-1">Target Defense System</label>
                <select
                  id="rt-defense"
                  value={selectedDefenseId}
                  onChange={(e) => setSelectedDefenseId(e.target.value)}
                  className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
                >
                  {defenses.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} — {d.readiness_state}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="rt-case" className="block text-xs text-[#A4A8B0] mb-1">Safe Loopback Test Case</label>
                <select
                  id="rt-case"
                  value={selectedTestCase}
                  onChange={(e) => setSelectedTestCase(e.target.value)}
                  className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
                >
                  <option value="SYN_FLOOD_LOCAL_PROBE">SYN_FLOOD_LOCAL_PROBE</option>
                  <option value="HTTP_BURST_LOCAL_PROBE">HTTP_BURST_LOCAL_PROBE</option>
                  <option value="LOW_AND_SLOW_EVASION_PROBE">LOW_AND_SLOW_EVASION_PROBE (Tests Detection vs Blocking)</option>
                  <option value="MALFORMED_HEADER_PROBE">MALFORMED_HEADER_PROBE</option>
                </select>
              </div>
              <div className="flex items-end gap-2">
                <button
                  type="button"
                  onClick={handleRunRedTeam}
                  disabled={runningRedTeam || coreUser.role === 'auditor'}
                  className="flex-1 py-2 px-4 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] hover:bg-[#398DDF]/90 disabled:opacity-40 flex items-center justify-center gap-2 whitespace-nowrap"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{runningRedTeam ? 'Executing...' : 'Run Safe Local Test'}</span>
                </button>
                {selectedDefense?.readiness_state !== 'READY' && (
                  <button
                    type="button"
                    onClick={onGoToDefenseRuntime}
                    className="py-2 px-3 text-xs font-medium rounded-md border border-[#383C43] bg-[#272A30] text-[#F1F2F4] hover:bg-[#383C43] whitespace-nowrap"
                  >
                    Start Defense
                  </button>
                )}
              </div>
            </div>

            {gateError && (
              <div role="alert" className="p-3 rounded-md bg-[#E34B50]/10 border border-[#E34B50]/40 text-xs text-[#E34B50] flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{gateError}</span>
              </div>
            )}
          </div>

          <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-x-auto">
            <div className="px-6 py-4 border-b border-[#383C43]">
              <h3 className="text-sm font-semibold text-[#F1F2F4]">Target Defense Verification Results (Separated from Blue Team)</h3>
            </div>
            {redRuns.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#A4A8B0]">
                No local Red Team tests executed yet. Start EGIS Quorum in Defense Runtime Manager to unlock the Readiness Gate.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#383C43] text-[#A4A8B0]">
                  <tr>
                    <th className="px-4 py-3 font-medium">Run ID</th>
                    <th className="px-4 py-3 font-medium">Test Case</th>
                    <th className="px-4 py-3 font-medium">Target Detected</th>
                    <th className="px-4 py-3 font-medium">Target Blocked</th>
                    <th className="px-4 py-3 font-medium">Target Isolated</th>
                    <th className="px-4 py-3 font-medium text-right">MTTD / MTTB / MTTI</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#383C43] font-mono tabular-nums">
                  {redRuns.map((r) => (
                    <tr key={r.id} className="hover:bg-[#272A30]/50">
                      <td className="px-4 py-3 text-[#F1F2F4]">{r.id}</td>
                      <td className="px-4 py-3 text-[#A4A8B0]">{r.test_case}</td>
                      <td className={`px-4 py-3 ${r.target_defense_metrics.detected ? 'text-[#65B98D]' : 'text-[#E34B50]'}`}>
                        {r.target_defense_metrics.detected ? 'YES' : 'NO'}
                      </td>
                      <td className={`px-4 py-3 ${r.target_defense_metrics.blocked ? 'text-[#65B98D]' : 'text-[#E1B45B]'}`}>
                        {r.target_defense_metrics.blocked ? 'BLOCKED' : 'NOT_BLOCKED'}
                      </td>
                      <td className="px-4 py-3 text-[#A4A8B0]">
                        {r.target_defense_metrics.isolated ? 'ISOLATED' : 'NO'}
                      </td>
                      <td className="px-4 py-3 text-right text-[#A4A8B0]">
                        {r.target_defense_metrics.mttd_ms ?? '-'}ms / {r.target_defense_metrics.mttb_ms ?? '-'}ms / {r.target_defense_metrics.mtti_ms ?? '-'}ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* 4. BLUE TEAM TELEMETRY */}
      {activeTab === 'blue-team' && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
          <h2 className="text-base font-semibold text-[#F1F2F4]">Blue Team Independent Monitoring &amp; Evidence Separation</h2>
          <p className="text-xs text-[#A4A8B0] leading-relaxed">
            BM-DDOS Blue Team handles safety supervision, telemetry ingestion, and hash-chained forensic archiving. Blue Team monitoring success is NEVER counted as Target Defense blocking success.
          </p>
          <div className="divide-y divide-[#383C43]">
            {redRuns.length === 0 ? (
              <div className="py-6 text-xs text-[#A4A8B0]">No Blue Team observation records yet.</div>
            ) : (
              redRuns.map((r) => (
                <div key={r.id} className="py-4 space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-[#F1F2F4]">{r.id} · {r.test_case}</span>
                    <span className="font-mono text-[#65B98D]">Evidence: {r.blue_team_observation.evidence_hash.slice(0, 16)}...</span>
                  </div>
                  <p className="text-xs text-[#A4A8B0]">{r.blue_team_observation.note}</p>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* 5. AI & DETERMINISTIC ENGINE */}
      {activeTab === 'ai-engine' && (
        <div className="space-y-4">
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F2F4]">AI Heuristics vs Deterministic Rules vs Empirical Evidence</h2>
              <p className="text-xs text-[#A4A8B0] mt-1">
                The built-in adapter is a transparent local heuristic engine (LOCAL_HEURISTIC), never presented as an external LLM. Unverified outputs remain strictly tagged UNCONFIRMED_AI_FINDING.
              </p>
            </div>
            <button
              type="button"
              onClick={handleHeuristicScan}
              disabled={coreUser.role === 'auditor'}
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#272A30] border border-[#383C43] text-[#F1F2F4] hover:bg-[#383C43] disabled:opacity-40 whitespace-nowrap"
            >
              Run Local Heuristic Pass
            </button>
          </div>

          <div className="bg-[#202226] border border-[#383C43] rounded-lg divide-y divide-[#383C43]">
            {aiFindings.map((f) => (
              <div key={f.id} className="p-5 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono text-[#398DDF]">{f.source_engine}</span>
                  <span className="text-[#A4A8B0]">·</span>
                  <span
                    className={`font-mono ${
                      f.status === 'CONFIRMED_EVIDENCE'
                        ? 'text-[#65B98D]'
                        : f.status === 'UNCONFIRMED_AI_FINDING'
                        ? 'text-[#E1B45B]'
                        : 'text-[#F1F2F4]'
                    }`}
                  >
                    {f.status}
                  </span>
                  <span className="text-[#A4A8B0]">·</span>
                  <span className="text-[#A4A8B0]">Severity: {f.severity}</span>
                </div>
                <div className="text-sm font-medium text-[#F1F2F4]">{f.title}</div>
                <p className="text-xs text-[#A4A8B0] leading-relaxed">{f.summary}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 6. EVIDENCE VAULT */}
      {activeTab === 'evidence' && (
        <div className="space-y-4">
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              {evidenceIntegrity?.valid ? (
                <CheckCircle2 className="w-5 h-5 text-[#65B98D]" />
              ) : (
                <XCircle className="w-5 h-5 text-[#E34B50]" />
              )}
              <div>
                <h2 className="text-base font-semibold text-[#F1F2F4]">
                  SHA-256 Hash Chain &amp; Ed25519 Signature Verification:{' '}
                  <span className={evidenceIntegrity?.valid ? 'text-[#65B98D]' : 'text-[#E34B50]'}>
                    {evidenceIntegrity?.valid ? 'VALID' : 'FAILED'}
                  </span>
                </h2>
                <p className="text-xs text-[#A4A8B0] mt-0.5 tabular-nums">
                  Independently verified {evidenceIntegrity?.checkedEntries ?? 0} entries against pinned Trust Store public key fingerprints.
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={handleExportEvidence}
              disabled={coreUser.role === 'operator'}
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] hover:bg-[#398DDF]/90 disabled:opacity-40 flex items-center gap-2 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Signed Bundle</span>
            </button>
          </div>

          <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#383C43] text-[#A4A8B0]">
                <tr>
                  <th className="px-4 py-3 font-medium">#</th>
                  <th className="px-4 py-3 font-medium">Category</th>
                  <th className="px-4 py-3 font-medium">Actor</th>
                  <th className="px-4 py-3 font-medium">Entry Hash (SHA-256)</th>
                  <th className="px-4 py-3 font-medium">Signer Key</th>
                  <th className="px-4 py-3 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#383C43] font-mono tabular-nums">
                {evidenceEntries.map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#272A30]/50">
                    <td className="px-4 py-3 text-[#A4A8B0]">{ev.id}</td>
                    <td className="px-4 py-3 text-[#F1F2F4]">{ev.category}</td>
                    <td className="px-4 py-3 text-[#A4A8B0]">{ev.actor}</td>
                    <td className="px-4 py-3 text-[#65B98D]">{ev.entry_hash.slice(0, 20)}...</td>
                    <td className="px-4 py-3 text-[#A4A8B0]">{ev.signer_key_id}</td>
                    <td className="px-4 py-3 text-[#A4A8B0]">{new Date(ev.created_at).toLocaleTimeString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 7. SECURITY, RBAC & TRUST STORE */}
      {activeTab === 'security' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
              <div className="px-6 py-4 border-b border-[#383C43] flex items-center gap-2">
                <Key className="w-4 h-4 text-[#398DDF]" />
                <h2 className="text-sm font-semibold text-[#F1F2F4]">Ed25519 Trust Store (Independent Public Key Anchors)</h2>
              </div>
              <div className="divide-y divide-[#383C43]">
                {trustKeys.map((k) => (
                  <div key={k.key_id} className="px-6 py-4 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-[#F1F2F4]">
                        {k.owner_name} · <span className="font-mono text-[#A4A8B0]">{k.key_id}</span>
                      </div>
                      <div className="text-[11px] font-mono text-[#A4A8B0] truncate mt-1">
                        SHA-256 FP: {k.fingerprint}
                      </div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <span className={`text-xs font-mono ${k.status === 'TRUSTED' ? 'text-[#65B98D]' : 'text-[#E34B50]'}`}>
                        {k.status}
                      </span>
                      {coreUser.role === 'admin' && k.owner_type === 'NEXUS_PUBLISHER' && k.status === 'TRUSTED' && (
                        <button
                          type="button"
                          onClick={() => handleRevokeKey(k.key_id)}
                          className="px-2.5 py-1 text-xs rounded border border-[#E34B50]/50 text-[#E34B50] hover:bg-[#E34B50]/10"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-5 space-y-6">
              {coreUser.role === 'admin' && (
                <form onSubmit={handleCreateCoreUser} className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3">
                  <h3 className="text-sm font-semibold text-[#F1F2F4]">Provision Core RBAC User</h3>
                  <input
                    required
                    value={newUserUsername}
                    onChange={(e) => setNewUserUsername(e.target.value)}
                    placeholder="Username (e.g. sec-auditor)"
                    className="w-full px-3 py-2 text-xs bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
                  />
                  <select
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value as 'operator' | 'auditor' | 'admin')}
                    className="w-full px-3 py-2 text-xs bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
                  >
                    <option value="operator">operator (Defense Runtime + Red Team)</option>
                    <option value="auditor">auditor (Read-Only + Evidence Export)</option>
                    <option value="admin">admin (Full Core Authority)</option>
                  </select>
                  <input
                    required
                    type="password"
                    value={newUserPassword}
                    onChange={(e) => setNewUserPassword(e.target.value)}
                    placeholder="Initial strong password"
                    className="w-full px-3 py-2 text-xs bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
                  />
                  <button type="submit" className="w-full py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4]">
                    Create Core Account
                  </button>
                </form>
              )}

              <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3">
                <h3 className="text-sm font-semibold text-[#F1F2F4]">SSRF URL Boundary Tester</h3>
                <div className="flex gap-2">
                  <input
                    value={ssrfUrl}
                    onChange={(e) => setSsrfUrl(e.target.value)}
                    aria-label="URL to test against SSRF filter"
                    className="flex-1 px-3 py-2 text-xs font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]"
                  />
                  <button
                    type="button"
                    onClick={handleTestSsrf}
                    className="px-3 py-2 text-xs font-medium rounded-md bg-[#272A30] border border-[#383C43] text-[#F1F2F4]"
                  >
                    Test
                  </button>
                </div>
                {ssrfResult && (
                  <div className={`text-xs font-mono ${ssrfResult.ok ? 'text-[#65B98D]' : 'text-[#E34B50]'}`}>
                    {ssrfResult.ok ? 'ALLOWED (Safe external HTTPS/HTTP)' : `BLOCKED: ${ssrfResult.reason}`}
                  </div>
                )}
              </div>
            </div>
          </div>

          {coreUsers.length > 0 && (
            <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
              <div className="px-6 py-3 border-b border-[#383C43] text-xs font-semibold text-[#F1F2F4]">Core Local Accounts</div>
              <div className="divide-y divide-[#383C43] text-xs">
                {coreUsers.map((u) => (
                  <div key={String(u.id)} className="px-6 py-3 flex items-center justify-between font-mono">
                    <span className="text-[#F1F2F4]">{String(u.username)}</span>
                    <span className="text-[#398DDF]">{String(u.role)}</span>
                    <span className="text-[#A4A8B0]">
                      Must rotate PW: {Boolean(u.must_change_password) ? 'YES' : 'NO'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 8. AUDIT LOG */}
      {activeTab === 'audit' && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-x-auto">
          <div className="px-6 py-4 border-b border-[#383C43] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#F1F2F4]">Immutable Security &amp; Operations Audit Trail</h2>
            <span className="text-xs text-[#A4A8B0] tabular-nums">{auditEvents.length} events</span>
          </div>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#383C43] text-[#A4A8B0]">
              <tr>
                <th className="px-4 py-3 font-medium">Domain</th>
                <th className="px-4 py-3 font-medium">Actor</th>
                <th className="px-4 py-3 font-medium">Action</th>
                <th className="px-4 py-3 font-medium">Target</th>
                <th className="px-4 py-3 font-medium">Outcome</th>
                <th className="px-4 py-3 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#383C43] font-mono tabular-nums">
              {auditEvents.map((e) => (
                <tr key={String(e.id)} className="hover:bg-[#272A30]/50">
                  <td className="px-4 py-2.5 text-[#398DDF]">{String(e.actor_domain)}</td>
                  <td className="px-4 py-2.5 text-[#F1F2F4]">{String(e.actor_id)}</td>
                  <td className="px-4 py-2.5 text-[#F1F2F4]">{String(e.action)}</td>
                  <td className="px-4 py-2.5 text-[#A4A8B0]">{String(e.target)}</td>
                  <td className="px-4 py-2.5 text-[#65B98D]">{String(e.outcome)}</td>
                  <td className="px-4 py-2.5 text-[#A4A8B0]">{new Date(String(e.created_at)).toLocaleTimeString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* 9. BACKUP & MIGRATION SETTINGS */}
      {activeTab === 'settings' && (
        <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-[#398DDF]" />
            <h2 className="text-base font-semibold text-[#F1F2F4]">SQLite Backup &amp; Safe Migration Controls</h2>
          </div>
          <p className="text-xs text-[#A4A8B0] leading-relaxed">
            Flushes SQLite WAL journal and creates a SHA-256 verified point-in-time snapshot under <code className="font-mono text-[#F1F2F4]">data/backups/</code> without modifying or resetting existing records.
          </p>
          <button
            type="button"
            onClick={handleBackup}
            disabled={coreUser.role !== 'admin'}
            className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] hover:bg-[#398DDF]/90 disabled:opacity-40"
          >
            Create Verified SQLite Backup
          </button>
          {backupResult && (
            <div className="p-4 rounded-md bg-[#111214] border border-[#383C43] font-mono text-xs space-y-1">
              <div className="text-[#65B98D]">Backup Saved: {backupResult.backupPath}</div>
              <div className="text-[#A4A8B0]">SHA-256: {backupResult.sha256}</div>
              <div className="text-[#A4A8B0]">Size: {backupResult.sizeBytes} bytes</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
