import React, { useEffect, useState } from 'react';
import {
  Network,
  Link2,
  Blocks,
  Cloud,
  CheckCircle2,
  XCircle,
  ShieldAlert,
  RefreshCw,
} from 'lucide-react';
import { apiRequest } from '../api';
import type {
  ExtensionInstallationRecord,
  ExtensionPermission,
  InstallIntentRecord,
  P2PPeerInfo,
  P2PSeederSettings,
} from '../../shared/types';
import { ALL_EXTENSION_PERMISSIONS } from '../../shared/types';
import type { CoreUserState } from './AuthGate';

export type DistTab = 'p2p' | 'connector' | 'extensions' | 'cloudflare';

interface DistributionAndRuntimeViewProps {
  activeTab: DistTab;
  onSelectTab: (tab: DistTab) => void;
  coreUser: CoreUserState;
  onToast: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}

export function DistributionAndRuntimeView({
  activeTab,
  onSelectTab,
  coreUser,
  onToast,
}: DistributionAndRuntimeViewProps) {
  const [peers, setPeers] = useState<P2PPeerInfo[]>([]);
  const [seederSettings, setSeederSettings] = useState<P2PSeederSettings | null>(null);
  const [p2pWarning, setP2pWarning] = useState('');
  const [transferReport, setTransferReport] = useState<any | null>(null);
  const [testingP2p, setTestingP2p] = useState(false);

  const [pairings, setPairings] = useState<Array<Record<string, unknown>>>([]);
  const [intents, setIntents] = useState<InstallIntentRecord[]>([]);

  const [extensions, setExtensions] = useState<ExtensionInstallationRecord[]>([]);
  const [updates, setUpdates] = useState<Array<Record<string, unknown>>>([]);
  const [capResult, setCapResult] = useState<Record<string, { allowed: boolean; reason?: string }>>({});

  const [cfPlan, setCfPlan] = useState<any | null>(null);

  async function loadAll() {
    try {
      const [p2pRes, deskRes, extRes, cfRes] = await Promise.all([
        apiRequest<{ peers: P2PPeerInfo[]; seeder_settings: P2PSeederSettings; scope_warning: string }>('/api/v1/p2p/status'),
        apiRequest<{ pairings: Array<Record<string, unknown>>; install_intents: InstallIntentRecord[] }>('/api/v1/desktop/state'),
        apiRequest<{ extensions: ExtensionInstallationRecord[]; available_updates: Array<Record<string, unknown>> }>('/api/v1/extensions'),
        apiRequest<any>('/api/v1/cloudflare/plan'),
      ]);
      setPeers(p2pRes.peers);
      setSeederSettings(p2pRes.seeder_settings);
      setP2pWarning(p2pRes.scope_warning);
      setPairings(deskRes.pairings);
      setIntents(deskRes.install_intents);
      setExtensions(extRes.extensions);
      setUpdates(extRes.available_updates);
      setCfPlan(cfRes);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to load distribution state', 'error');
    }
  }

  useEffect(() => {
    loadAll();
  }, [activeTab]);

  async function runP2PTest(includeMalicious: boolean) {
    setTestingP2p(true);
    try {
      const res = await apiRequest<{ report: any }>('/api/v1/p2p/transfer-test', {
        method: 'POST',
        body: { project_id: 'proj_packetlens_ext', include_malicious_peer: includeMalicious },
      });
      setTransferReport(res.report);
      onToast(
        includeMalicious
          ? `Malicious chunk rejected (${res.report.corrupt_chunks_rejected}) & recovered via healthy local peers.`
          : `Verified real local multi-peer transfer (${res.report.chunks_verified}/${res.report.chunks_total} chunks, ${res.report.throughput_kbps} KiB/s).`,
        'success'
      );
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'P2P transfer test failed', 'error');
    } finally {
      setTestingP2p(false);
    }
  }

  async function saveSeederSettings(patch: Partial<P2PSeederSettings>) {
    try {
      const res = await apiRequest<{ seeder_settings: P2PSeederSettings }>('/api/v1/p2p/seeder-settings', {
        method: 'PUT',
        body: patch,
      });
      setSeederSettings(res.seeder_settings);
      onToast('Community Seeder settings updated.', 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Update failed', 'error');
    }
  }

  async function createPairing() {
    try {
      const res = await apiRequest<{ pairing_code: string; uri_scheme: string }>('/api/v1/desktop/pair', {
        method: 'POST',
        body: { origin: window.location.origin },
      });
      onToast(`Pairing request created (code ${res.pairing_code}). Explicit approval required below.`, 'info');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Pairing failed', 'error');
    }
  }

  async function approvePairing(id: string) {
    try {
      await apiRequest(`/api/v1/desktop/pair/${id}/approve`, { method: 'POST' });
      onToast('Desktop Connector pairing approved with short-lived token.', 'success');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Approval failed', 'error');
    }
  }

  async function approveIntent(id: string) {
    try {
      await apiRequest(`/api/v1/desktop/install-intent/${id}/approve`, { method: 'POST' });
      onToast('Package placed into confined managed storage and installed cleanly.', 'success');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Installation failed', 'error');
    }
  }

  async function rejectIntent(id: string) {
    try {
      await apiRequest(`/api/v1/desktop/install-intent/${id}/reject`, { method: 'POST' });
      onToast('Install intent rejected.', 'info');
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Rejection failed', 'error');
    }
  }

  async function toggleExt(id: string, enabled: boolean) {
    try {
      await apiRequest(`/api/v1/extensions/${id}/toggle`, { method: 'POST', body: { enabled } });
      await loadAll();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Toggle failed', 'error');
    }
  }

  async function testCapability(extId: string, cap: ExtensionPermission) {
    try {
      const res = await apiRequest<{ allowed: boolean; reason?: string }>(`/api/v1/extensions/${extId}/capability`, {
        method: 'POST',
        body: { capability: cap },
      });
      setCapResult((prev) => ({ ...prev, [extId]: res }));
    } catch (err) {
      setCapResult((prev) => ({
        ...prev,
        [extId]: { allowed: false, reason: err instanceof Error ? err.message : 'Denied' },
      }));
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-1 p-1 bg-[#202226] border border-[#383C43] rounded-lg">
        {[
          { id: 'p2p', label: 'P2P Distribution', icon: Network },
          { id: 'connector', label: 'Desktop Connector', icon: Link2 },
          { id: 'extensions', label: 'Extension Runtime', icon: Blocks },
          { id: 'cloudflare', label: 'Cloudflare Control Plane', icon: Cloud },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => onSelectTab(t.id as DistTab)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap ${
              activeTab === t.id ? 'bg-[#272A30] text-[#F1F2F4]' : 'text-[#A4A8B0] hover:text-[#F1F2F4]'
            }`}
          >
            <t.icon className="w-3.5 h-3.5" />
            <span>{t.label}</span>
          </button>
        ))}
        <button type="button" onClick={loadAll} className="ml-auto px-2.5 py-1.5 text-xs text-[#A4A8B0] hover:text-[#F1F2F4] flex items-center gap-1">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      {/* 1. P2P DISTRIBUTION */}
      {activeTab === 'p2p' && (
        <div className="space-y-6">
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5 text-xs text-[#A4A8B0] space-y-2">
            <div className="font-mono text-[#E1B45B]">CLASSIFICATION: LOCAL_LOOPBACK_MULTI_PEER</div>
            <p>{p2pWarning}</p>
            <div className="flex flex-wrap gap-3 pt-2">
              <button
                type="button"
                disabled={testingP2p || coreUser.role === 'auditor'}
                onClick={() => runP2PTest(false)}
                className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] disabled:opacity-40"
              >
                Run Real Multi-Peer Chunk Transfer Test
              </button>
              <button
                type="button"
                disabled={testingP2p || coreUser.role === 'auditor'}
                onClick={() => runP2PTest(true)}
                className="px-4 py-2 text-xs font-medium rounded-md border border-[#E1B45B]/60 text-[#E1B45B] hover:bg-[#E1B45B]/10 disabled:opacity-40"
              >
                Test Malicious Peer Corrupt Chunk Rejection
              </button>
            </div>
          </div>

          {transferReport && (
            <div className="bg-[#202226] border border-[#65B98D]/50 rounded-lg p-5 font-mono text-xs space-y-1.5 tabular-nums">
              <div className="text-[#65B98D] font-semibold">
                Measured Loopback Multi-Peer Transfer: {transferReport.ok ? 'VERIFIED' : 'FAILED'}
              </div>
              <div className="text-[#A4A8B0]">
                Peers Used: {transferReport.peers_used.join(', ')} · Chunks Verified: {transferReport.chunks_verified}/{transferReport.chunks_total}
              </div>
              <div className="text-[#A4A8B0]">
                Corrupt Chunks Rejected: {transferReport.corrupt_chunks_rejected} · Failovers: {transferReport.peer_failovers} · Bytes: {transferReport.bytes_transferred} · Duration: {transferReport.duration_ms}ms · Measured Throughput: {transferReport.throughput_kbps} KiB/s
              </div>
              <div className="text-[#65B98D] truncate">Full Package SHA-256: {transferReport.verified_sha256}</div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#383C43] text-sm font-semibold text-[#F1F2F4]">Live Local Loopback Peer Nodes</div>
              <div className="divide-y divide-[#383C43] text-xs font-mono tabular-nums">
                {peers.map((p) => (
                  <div key={p.peer_id} className="px-5 py-3.5 flex items-center justify-between gap-4">
                    <div>
                      <div className="text-[#F1F2F4]">{p.peer_id} · {p.role}</div>
                      <div className="text-[11px] text-[#A4A8B0] mt-0.5">
                        {p.host}:{p.port} · CIDs: {p.stored_cids.length} · Rep: {p.reputation} · Sent: {p.bytes_sent}B
                      </div>
                    </div>
                    <span className={p.status === 'ONLINE' ? 'text-[#65B98D]' : 'text-[#A4A8B0]'}>{p.status}</span>
                  </div>
                ))}
              </div>
            </div>

            {seederSettings && (
              <div className="lg:col-span-5 bg-[#202226] border border-[#383C43] rounded-lg p-5 space-y-4 text-xs">
                <div className="font-semibold text-sm text-[#F1F2F4]">Community Seeder Controls (Opt-In, Default OFF)</div>
                <label className="flex items-center justify-between">
                  <span className="text-[#A4A8B0]">Enable Community Seeding</span>
                  <input
                    type="checkbox"
                    checked={seederSettings.enabled}
                    onChange={(e) => saveSeederSettings({ enabled: e.target.checked })}
                  />
                </label>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="sd-bw" className="block text-[#A4A8B0] mb-1">Max Upload (KiB/s)</label>
                    <input
                      id="sd-bw"
                      type="number"
                      value={seederSettings.max_upload_kbps}
                      onChange={(e) => saveSeederSettings({ max_upload_kbps: Number(e.target.value) })}
                      className="w-full px-2.5 py-1.5 font-mono bg-[#111214] border border-[#383C43] rounded text-[#F1F2F4]"
                    />
                  </div>
                  <div>
                    <label htmlFor="sd-st" className="block text-[#A4A8B0] mb-1">Max Storage (MB)</label>
                    <input
                      id="sd-st"
                      type="number"
                      value={seederSettings.max_storage_mb}
                      onChange={(e) => saveSeederSettings({ max_storage_mb: Number(e.target.value) })}
                      className="w-full px-2.5 py-1.5 font-mono bg-[#111214] border border-[#383C43] rounded text-[#F1F2F4]"
                    />
                  </div>
                </div>
                <label className="flex items-center justify-between">
                  <span className="text-[#A4A8B0]">Pause on Metered Connection</span>
                  <input
                    type="checkbox"
                    checked={seederSettings.pause_on_metered}
                    onChange={(e) => saveSeederSettings({ pause_on_metered: e.target.checked })}
                  />
                </label>
                <label className="flex items-center justify-between">
                  <span className="text-[#A4A8B0]">Pause on Battery Saver</span>
                  <input
                    type="checkbox"
                    checked={seederSettings.pause_on_battery_saver}
                    onChange={(e) => saveSeederSettings({ pause_on_battery_saver: e.target.checked })}
                  />
                </label>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 2. DESKTOP CONNECTOR & 19-STEP INSTALL QUEUE */}
      {activeTab === 'connector' && (
        <div className="space-y-6">
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F2F4]">Desktop Connector — Explicit Pairing &amp; Verified Install Intents</h2>
              <p className="text-xs text-[#A4A8B0] mt-1">
                Every Web-to-Core install request uses a short-lived single-use nonce, real P2P chunk verification, Ed25519 Trust Store matching, and final user permission approval.
              </p>
            </div>
            <button
              type="button"
              onClick={createPairing}
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#272A30] border border-[#383C43] text-[#F1F2F4] hover:bg-[#383C43] whitespace-nowrap"
            >
              Generate One-Time Web Pairing
            </button>
          </div>

          {/* Pending & Completed Install Intents */}
          <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-[#383C43] text-sm font-semibold text-[#F1F2F4]">
              Install Intent Verification Queue ({intents.length})
            </div>
            {intents.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#A4A8B0]">
                No install intents yet. Click &quot;Install to BM-DDOS&quot; on any project in BM-DDOS Nexus to initiate the 19-step flow.
              </div>
            ) : (
              <div className="divide-y divide-[#383C43]">
                {intents.map((it) => (
                  <div key={it.id} className="p-5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-4">
                      <div>
                        <div className="text-sm font-semibold text-[#F1F2F4]">
                          {it.project_name} <span className="font-mono text-xs text-[#A4A8B0]">v{it.release_version}</span>
                        </div>
                        <div className="text-xs font-mono text-[#A4A8B0] mt-0.5">
                          Intent {it.id} · Status: <span className={it.status === 'INSTALLED' ? 'text-[#65B98D]' : it.status === 'AWAITING_USER_APPROVAL' ? 'text-[#E1B45B]' : 'text-[#E34B50]'}>{it.status}</span>
                        </div>
                      </div>
                      {it.status === 'AWAITING_USER_APPROVAL' && coreUser.role !== 'auditor' && (
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => approveIntent(it.id)}
                            className="px-4 py-2 text-xs font-medium rounded-md bg-[#65B98D] text-[#111214] hover:bg-[#65B98D]/90 whitespace-nowrap"
                          >
                            Approve Permissions &amp; Install
                          </button>
                          <button
                            type="button"
                            onClick={() => rejectIntent(it.id)}
                            className="px-3 py-2 text-xs font-medium rounded-md border border-[#E34B50]/60 text-[#E34B50]"
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
                      <div className="p-2.5 bg-[#111214] border border-[#383C43] rounded flex items-center gap-2">
                        {it.hash_verified ? <CheckCircle2 className="w-3.5 h-3.5 text-[#65B98D]" /> : <XCircle className="w-3.5 h-3.5 text-[#E34B50]" />}
                        <span>P2P Chunks &amp; SHA-256</span>
                      </div>
                      <div className="p-2.5 bg-[#111214] border border-[#383C43] rounded flex items-center gap-2">
                        {it.signature_verified ? <CheckCircle2 className="w-3.5 h-3.5 text-[#65B98D]" /> : <XCircle className="w-3.5 h-3.5 text-[#E34B50]" />}
                        <span>Ed25519 Signature</span>
                      </div>
                      <div className="p-2.5 bg-[#111214] border border-[#383C43] rounded flex items-center gap-2">
                        {it.trust_store_matched ? <CheckCircle2 className="w-3.5 h-3.5 text-[#65B98D]" /> : <XCircle className="w-3.5 h-3.5 text-[#E34B50]" />}
                        <span>Trust Store Key Match</span>
                      </div>
                    </div>

                    <div className="text-xs text-[#A4A8B0]">
                      Requested Permissions:{' '}
                      <span className="font-mono text-[#F1F2F4]">
                        {it.requested_permissions.length ? it.requested_permissions.join(', ') : 'None'}
                      </span>
                    </div>

                    {it.p2p_summary && (
                      <div className="text-[11px] font-mono text-[#A4A8B0] tabular-nums">
                        P2P Measured: {it.p2p_summary.chunks_verified} chunks via [{it.p2p_summary.peers_used.join(', ')}] in {it.p2p_summary.duration_ms}ms ({it.p2p_summary.throughput_kbps} KiB/s)
                      </div>
                    )}
                    {it.error_message && (
                      <div className="text-xs text-[#E34B50]">{it.error_message}</div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {pairings.length > 0 && (
            <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
              <div className="px-6 py-3.5 border-b border-[#383C43] text-xs font-semibold text-[#F1F2F4]">Web-to-Desktop Pairing Sessions</div>
              <div className="divide-y divide-[#383C43] text-xs font-mono">
                {pairings.map((pr) => (
                  <div key={String(pr.id)} className="px-6 py-3 flex items-center justify-between gap-4">
                    <div>
                      <span className="text-[#F1F2F4]">Code {String(pr.pairing_code)}</span>
                      <span className="text-[#A4A8B0] ml-3">{String(pr.origin)} · {String(pr.status)}</span>
                    </div>
                    {String(pr.status) === 'PENDING' && coreUser.role !== 'auditor' && (
                      <button
                        type="button"
                        onClick={() => approvePairing(String(pr.id))}
                        className="px-3 py-1 text-xs rounded bg-[#398DDF] text-[#F1F2F4]"
                      >
                        Approve Pairing
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 3. EXTENSION MANAGER & PERMISSION SANDBOX */}
      {activeTab === 'extensions' && (
        <div className="space-y-6">
          {updates.length > 0 && (
            <div className="bg-[#202226] border border-[#E1B45B]/60 rounded-lg p-5 space-y-2 text-xs">
              <div className="font-semibold text-[#E1B45B]">Update Center ({updates.length} available)</div>
              {updates.map((u) => (
                <div key={String(u.extension_id)} className="flex items-center justify-between">
                  <span className="text-[#F1F2F4]">
                    {String(u.project_name)}: v{String(u.installed_version)} -&gt; v{String(u.latest_version)}
                    {Boolean(u.requires_permission_reapproval) && ' (New permissions require explicit re-approval)'}
                  </span>
                </div>
              ))}
            </div>
          )}

          <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-[#383C43] text-sm font-semibold text-[#F1F2F4]">
              Installed Extensions &amp; Least-Privilege Capability Gate ({extensions.length})
            </div>
            {extensions.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#A4A8B0]">
                No extensions installed yet. Install a verified package from BM-DDOS Nexus via the Desktop Connector.
              </div>
            ) : (
              <div className="divide-y divide-[#383C43]">
                {extensions.map((ext) => (
                  <div key={ext.id} className="p-5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-4">
                      <div>
                        <div className="text-sm font-semibold text-[#F1F2F4]">
                          {ext.project_name} <span className="font-mono text-xs text-[#A4A8B0]">v{ext.version} · {ext.package_id}</span>
                        </div>
                        <div className="text-xs font-mono text-[#A4A8B0] mt-0.5">
                          Sandbox: {ext.isolation_mode} · Status: {ext.status} · Signer FP: {ext.signer_fingerprint.slice(0, 16)}...
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => toggleExt(ext.id, !ext.enabled)}
                          className="px-3 py-1.5 text-xs rounded border border-[#383C43] bg-[#272A30] text-[#F1F2F4]"
                        >
                          {ext.enabled ? 'Disable' : 'Enable'}
                        </button>
                      </div>
                    </div>

                    <div className="text-xs text-[#A4A8B0]">
                      Granted Permissions:{' '}
                      <span className="font-mono text-[#65B98D]">
                        {ext.granted_permissions.length ? ext.granted_permissions.join(', ') : 'None'}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <span className="text-[11px] text-[#A4A8B0]">Test Capability Gate:</span>
                      {(['READ_EVENTS', 'REQUEST_NETWORK_ACCESS', 'REQUEST_FILE_ACCESS'] as ExtensionPermission[]).map((cap) => (
                        <button
                          key={cap}
                          type="button"
                          onClick={() => testCapability(ext.id, cap)}
                          className="px-2 py-1 text-[11px] font-mono rounded bg-[#111214] border border-[#383C43] text-[#F1F2F4] hover:border-[#398DDF]"
                        >
                          Invoke {cap}
                        </button>
                      ))}
                    </div>
                    {capResult[ext.id] && (
                      <div className={`text-xs font-mono ${capResult[ext.id].allowed ? 'text-[#65B98D]' : 'text-[#E34B50]'}`}>
                        {capResult[ext.id].allowed
                          ? 'ALLOWED inside sandbox (zero Core admin secrets exposed)'
                          : `BLOCKED: ${capResult[ext.id].reason}`}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 4. CLOUDFLARE CONTROL PLANE & COST GUARDRAILS */}
      {activeTab === 'cloudflare' && cfPlan && (
        <div className="space-y-6">
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-2">
            <div className="flex items-center gap-2 text-xs font-mono text-[#E1B45B]">
              <ShieldAlert className="w-4 h-4" />
              <span>STATUS: {cfPlan.deployment_status}</span>
            </div>
            <h2 className="text-base font-semibold text-[#F1F2F4]">Cloudflare Control Plane Architecture &amp; Free-Tier Cost Guardrails</h2>
            <p className="text-xs text-[#A4A8B0]">
              Local configuration files are prepared under <code className="font-mono">cloudflare/</code>. Production publishing, DNS edits, and paid upgrades are strictly disabled without explicit user approval.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5 space-y-2 text-xs">
              <div className="font-semibold text-[#F1F2F4]">Cloudflare Control Plane Responsibilities</div>
              <ul className="space-y-1.5 text-[#A4A8B0] list-disc pl-4">
                {cfPlan.architecture_split.cloudflare_control_plane.map((item: string) => <li key={item}>{item}</li>)}
              </ul>
            </div>
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5 space-y-2 text-xs">
              <div className="font-semibold text-[#F1F2F4]">P2P Data Plane Responsibilities</div>
              <ul className="space-y-1.5 text-[#A4A8B0] list-disc pl-4">
                {cfPlan.architecture_split.p2p_data_plane.map((item: string) => <li key={item}>{item}</li>)}
              </ul>
            </div>
          </div>

          <div className="bg-[#202226] border border-[#383C43] rounded-lg overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#383C43] text-[#A4A8B0]">
                <tr>
                  <th className="px-4 py-3 font-medium">Service</th>
                  <th className="px-4 py-3 font-medium">Free-Tier Quota Reference</th>
                  <th className="px-4 py-3 font-medium">Billing Trigger / Guardrail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#383C43]">
                {cfPlan.free_tier_limits_reference.map((row: any) => (
                  <tr key={row.service}>
                    <td className="px-4 py-3 font-medium text-[#F1F2F4]">{row.service}</td>
                    <td className="px-4 py-3 font-mono text-[#A4A8B0]">{row.quota}</td>
                    <td className="px-4 py-3 text-[#E1B45B]">{row.paid_trigger}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
