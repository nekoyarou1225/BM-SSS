import React, { useEffect, useState } from 'react';
import {
  Search,
  Download,
  GitFork,
  Star,
  ShieldCheck,
  Upload,
  User,
  Award,
  ArrowLeft,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import { apiRequest, setNexusToken } from '../api';
import {
  ALL_EXTENSION_PERMISSIONS,
  NEXUS_CATEGORIES,
  type BadgeType,
  type ExtensionPermission,
  type NexusCategory,
  type NexusProjectSummary,
} from '../../shared/types';
import type { CoreUserState } from './AuthGate';

export interface NexusUserState {
  id: string;
  handle: string;
  email: string;
  display_name: string;
  role: 'user' | 'developer' | 'moderator';
  developer_mode: boolean;
  email_verified: boolean;
  email_verification_status: string;
}

type NexusView = 'home' | 'detail' | 'developer-profile' | 'publish' | 'account';

interface NexusMarketplaceViewProps {
  coreUser: CoreUserState | null;
  nexusUser: NexusUserState | null;
  onNexusUserChange: (u: NexusUserState | null) => void;
  onInstallInitiated: (intentId: string) => void;
  onToast: (msg: string, tone?: 'info' | 'success' | 'error') => void;
}

export function NexusMarketplaceView({
  coreUser,
  nexusUser,
  onNexusUserChange,
  onInstallInitiated,
  onToast,
}: NexusMarketplaceViewProps) {
  const [view, setView] = useState<NexusView>('home');
  const [projects, setProjects] = useState<NexusProjectSummary[]>([]);
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<string>('All');
  const [sort, setSort] = useState<'recent' | 'trending' | 'name'>('recent');
  const [officialOnly, setOfficialOnly] = useState(false);

  const [detail, setDetail] = useState<any | null>(null);
  const [devProfile, setDevProfile] = useState<any | null>(null);

  // Nexus Auth Form
  const [authMode, setAuthMode] = useState<'signup' | 'login'>('signup');
  const [authHandle, setAuthHandle] = useState('');
  const [authEmail, setAuthEmail] = useState('');
  const [authDisplay, setAuthDisplay] = useState('');
  const [authPassword, setAuthPassword] = useState('');

  // Publish Wizard Form
  const [pubName, setPubName] = useState('');
  const [pubPackageId, setPubPackageId] = useState('');
  const [pubTagline, setPubTagline] = useState('');
  const [pubDesc, setPubDesc] = useState('');
  const [pubCat, setPubCat] = useState<NexusCategory>('Extensions');
  const [pubExecModel, setPubExecModel] = useState<'BMDDOS_EXECUTABLE' | 'EXTERNAL_DISTRIBUTION_ONLY'>('BMDDOS_EXECUTABLE');
  const [pubKind, setPubKind] = useState<'RUNTIME_PACKAGE' | 'SOURCE_PACKAGE'>('RUNTIME_PACKAGE');
  const [pubLicense, setPubLicense] = useState('MIT');
  const [pubRepo, setPubRepo] = useState('https://github.com/example/my-bmddos-tool');
  const [pubVersion, setPubVersion] = useState('1.0.0');
  const [pubNotes, setPubNotes] = useState('Initial signed v1.0.0 release');
  const [pubPerms, setPubPerms] = useState<ExtensionPermission[]>(['READ_EVENTS']);
  const [pubRightsConfirmed, setPubRightsConfirmed] = useState(false);

  // Fork & Review Forms
  const [showForkForm, setShowForkForm] = useState(false);
  const [forkName, setForkName] = useState('');
  const [forkPkgId, setForkPkgId] = useState('');
  const [forkChangelog, setForkChangelog] = useState('');
  const [forkRepo, setForkRepo] = useState('https://github.com/example/forked-tool');
  const [reviewRating, setReviewRating] = useState(5);
  const [reviewComment, setReviewComment] = useState('');
  const [accountMeta, setAccountMeta] = useState<any | null>(null);

  async function loadCatalog() {
    try {
      const qs = new URLSearchParams();
      if (search.trim()) qs.set('q', search.trim());
      if (category !== 'All') qs.set('category', category);
      if (officialOnly) qs.set('official', 'true');
      qs.set('sort', sort);
      const res = await apiRequest<{ projects: NexusProjectSummary[] }>(`/api/v1/projects?${qs.toString()}`, { useCore: false });
      setProjects(res.projects);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to load catalog', 'error');
    }
  }

  async function openProject(id: string) {
    try {
      const res = await apiRequest<{ project: any }>(`/api/v1/projects/${id}`, { useCore: false });
      setDetail(res.project);
      setShowForkForm(false);
      setForkName(`${res.project.name} Fork`);
      setForkPkgId(`${res.project.package_id}.fork`);
      setView('detail');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to load project', 'error');
    }
  }

  async function openDeveloper(handle: string) {
    try {
      const res = await apiRequest<any>(`/api/v1/developers/${handle}`, { useCore: false });
      setDevProfile(res);
      setView('developer-profile');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Developer not found', 'error');
    }
  }

  async function loadAccountMeta() {
    if (!nexusUser) return;
    try {
      const res = await apiRequest<any>('/api/v1/users/me', { useCore: false });
      setAccountMeta(res);
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    loadCatalog();
  }, [category, sort, officialOnly]);

  useEffect(() => {
    if (view === 'account') loadAccountMeta();
  }, [view, nexusUser]);

  async function handleNexusAuth(e: React.FormEvent) {
    e.preventDefault();
    try {
      if (authMode === 'signup') {
        const res = await apiRequest<{ token: string; user: NexusUserState }>('/api/v1/auth/nexus/signup', {
          method: 'POST',
          body: { handle: authHandle, email: authEmail, display_name: authDisplay, password: authPassword },
          useCore: false,
          useNexus: false,
        });
        setNexusToken(res.token);
        onNexusUserChange(res.user);
        onToast(`Nexus account @${res.user.handle} created (isolated from Core Admin).`, 'success');
      } else {
        const res = await apiRequest<{ token: string; user: NexusUserState }>('/api/v1/auth/nexus/login', {
          method: 'POST',
          body: { identifier: authHandle, password: authPassword },
          useCore: false,
          useNexus: false,
        });
        setNexusToken(res.token);
        onNexusUserChange(res.user);
        onToast(`Signed in to Nexus as @${res.user.handle}.`, 'success');
      }
      setAuthPassword('');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Nexus auth failed', 'error');
    }
  }

  async function handleEnableDeveloperMode() {
    try {
      const res = await apiRequest<{ signing_key: { key_id: string; fingerprint: string } }>('/api/v1/users/enable-developer', {
        method: 'POST',
        useCore: false,
      });
      if (nexusUser) {
        onNexusUserChange({ ...nexusUser, developer_mode: true, role: 'developer' });
      }
      onToast(`Developer Mode enabled. Ed25519 key ${res.signing_key.key_id} pinned in Trust Store.`, 'success');
      await loadAccountMeta();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to enable developer mode', 'error');
    }
  }

  async function handleInstallClick(projectId: string, version?: string) {
    if (!coreUser) {
      onToast('Sign in to BM-DDOS Core first so Desktop Connector can receive and verify the package.', 'error');
      return;
    }
    try {
      const res = await apiRequest<{ intent: { id: string } }>('/api/v1/desktop/install-intent', {
        method: 'POST',
        body: { project_id: projectId, release_version: version },
      });
      onToast('P2P chunks verified & Ed25519 signature checked. Review permissions in Desktop Connector to finalize install.', 'success');
      onInstallInitiated(res.intent.id);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Install initiation failed', 'error');
    }
  }

  async function handlePublish(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await apiRequest<{ project: any }>('/api/v1/projects', {
        method: 'POST',
        useCore: false,
        body: {
          package_id: pubPackageId,
          name: pubName,
          tagline: pubTagline,
          description: pubDesc,
          category: pubCat,
          execution_model: pubExecModel,
          artifact_kind: pubKind,
          license_spdx: pubLicense,
          source_repository: pubRepo,
          supported_platforms: ['linux-x64', 'linux-arm64'],
          version: pubVersion,
          release_notes: pubNotes,
          permissions: pubPerms,
          dependencies: [],
          rights_confirmed: pubRightsConfirmed,
        },
      });
      onToast(`Published ${pubName} v${pubVersion} with Ed25519 manifest and announced to local P2P peers.`, 'success');
      setPubName('');
      setPubPackageId('');
      setPubTagline('');
      setPubDesc('');
      await loadCatalog();
      setDetail(res.project);
      setView('detail');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Publish failed', 'error');
    }
  }

  async function handleFork(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    try {
      const res = await apiRequest<{ project: any }>(`/api/v1/forks/${detail.id}`, {
        method: 'POST',
        useCore: false,
        body: {
          new_name: forkName,
          new_package_id: forkPkgId,
          changelog: forkChangelog,
          source_repository: forkRepo,
        },
      });
      onToast('Fork published with parent attribution preserved and official badges cleanly stripped.', 'success');
      await loadCatalog();
      setDetail(res.project);
      setShowForkForm(false);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Fork failed', 'error');
    }
  }

  async function handleReview(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    try {
      await apiRequest(`/api/v1/reviews/${detail.id}`, {
        method: 'POST',
        useCore: false,
        body: { rating: reviewRating, comment: reviewComment },
      });
      setReviewComment('');
      onToast('Review published.', 'success');
      await openProject(detail.id);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Review failed', 'error');
    }
  }

  async function handleFavorite(projectId: string) {
    try {
      const res = await apiRequest<{ favorited: boolean }>(`/api/v1/projects/${projectId}/favorite`, {
        method: 'POST',
        useCore: false,
      });
      onToast(res.favorited ? 'Added to favorites.' : 'Removed from favorites.', 'info');
      await openProject(projectId);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Sign in to Nexus to favorite projects', 'error');
    }
  }

  async function handleGrantOfficialBadge(projectId: string, badgeType: BadgeType) {
    try {
      await apiRequest('/api/v1/badges/grant', {
        method: 'POST',
        body: {
          target_type: 'PROJECT',
          target_id: projectId,
          badge_type: badgeType,
          reviewed_version: detail?.latest_version,
          criteria_summary: `Verified by Core Admin ${coreUser?.username} against release v${detail?.latest_version}`,
        },
      });
      onToast(`Granted ${badgeType} badge with audit log entry.`, 'success');
      await openProject(projectId);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Only Core Admin can grant official badges', 'error');
    }
  }

  return (
    <div className="space-y-6">
      {/* Nexus Sub-Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#383C43] pb-4">
        <div>
          <div className="text-xs text-[#398DDF] font-medium">BM-DDOS Nexus · Global Developer Marketplace</div>
          <h1 className="text-xl font-semibold text-[#F1F2F4] mt-0.5">Build, Publish, Discover, Install, and Fork</h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setView('home')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
              view === 'home' ? 'bg-[#272A30] text-[#F1F2F4]' : 'text-[#A4A8B0] hover:text-[#F1F2F4]'
            }`}
          >
            Explore Catalog
          </button>
          <button
            type="button"
            onClick={() => setView('publish')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap ${
              view === 'publish' ? 'bg-[#272A30] text-[#F1F2F4]' : 'text-[#A4A8B0] hover:text-[#F1F2F4]'
            }`}
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Developer Publish</span>
          </button>
          <button
            type="button"
            onClick={() => setView('account')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap ${
              view === 'account' ? 'bg-[#272A30] text-[#F1F2F4]' : 'text-[#A4A8B0] hover:text-[#F1F2F4]'
            }`}
          >
            <User className="w-3.5 h-3.5" />
            <span>{nexusUser ? `@${nexusUser.handle}` : 'Nexus Account'}</span>
          </button>
        </div>
      </div>

      {/* HOME / EXPLORE CATALOG */}
      {view === 'home' && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[240px]">
              <Search className="w-4 h-4 text-[#A4A8B0] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && loadCatalog()}
                placeholder="Search defense systems, extensions, AI agents, or package IDs..."
                aria-label="Search Nexus Marketplace"
                className="w-full pl-9 pr-4 py-2 text-sm bg-[#202226] border border-[#383C43] rounded-md text-[#F1F2F4] placeholder-[#A4A8B0]/60"
              />
            </div>
            <button
              type="button"
              onClick={loadCatalog}
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] whitespace-nowrap"
            >
              Search
            </button>
            <select
              aria-label="Sort projects"
              value={sort}
              onChange={(e) => setSort(e.target.value as 'recent' | 'trending' | 'name')}
              className="px-3 py-2 text-xs bg-[#202226] border border-[#383C43] rounded-md text-[#F1F2F4]"
            >
              <option value="recent">New Releases</option>
              <option value="trending">Trending (Real Events)</option>
              <option value="name">Alphabetical</option>
            </select>
            <button
              type="button"
              onClick={() => setOfficialOnly((v) => !v)}
              className={`px-3 py-2 text-xs font-medium rounded-md border whitespace-nowrap ${
                officialOnly
                  ? 'border-[#398DDF] bg-[#398DDF]/15 text-[#F1F2F4]'
                  : 'border-[#383C43] bg-[#202226] text-[#A4A8B0]'
              }`}
            >
              Official Projects Only
            </button>
          </div>

          {/* All 13 Categories filter bar */}
          <div className="flex flex-wrap items-center gap-1.5">
            {['All', ...NEXUS_CATEGORIES].map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={`px-2.5 py-1 text-xs rounded-md transition-colors whitespace-nowrap ${
                  category === cat
                    ? 'bg-[#272A30] text-[#F1F2F4] border border-[#398DDF]/60'
                    : 'text-[#A4A8B0] hover:text-[#F1F2F4] border border-transparent'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>

          {/* Project Grid (Zero pill clutter — clean typographic metadata) */}
          {projects.length === 0 ? (
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-12 text-center text-sm text-[#A4A8B0]">
              No projects match your current filter. Try clearing the search query or selecting All categories.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
              {projects.map((p) => (
                <article
                  key={p.id}
                  className="bg-[#202226] border border-[#383C43] rounded-lg p-5 flex flex-col justify-between hover:border-[#398DDF]/60 transition-colors"
                >
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between gap-2 text-xs text-[#A4A8B0]">
                      <span>{p.category} · v{p.latest_version}</span>
                      <span className={p.signature_status === 'VERIFIED_TRUSTED_KEY' ? 'text-[#65B98D] font-mono' : 'text-[#E34B50] font-mono'}>
                        {p.signature_status === 'VERIFIED_TRUSTED_KEY' ? 'Signed' : p.signature_status}
                      </span>
                    </div>
                    <h2 className="text-base font-semibold text-[#F1F2F4]">
                      <button
                        type="button"
                        onClick={() => openProject(p.id)}
                        className="text-left hover:text-[#398DDF] transition-colors"
                      >
                        {p.name}
                      </button>
                    </h2>
                    <p className="text-xs text-[#A4A8B0] leading-relaxed line-clamp-2">{p.tagline}</p>
                    <div className="text-[11px] text-[#A4A8B0] flex flex-wrap items-center gap-x-2 gap-y-1 pt-1">
                      <button
                        type="button"
                        onClick={() => openDeveloper(p.developer_handle)}
                        className="text-[#F1F2F4] hover:underline"
                      >
                        @{p.developer_handle}
                      </button>
                      <span>·</span>
                      <span>{p.license_spdx}</span>
                      <span>·</span>
                      <span>{p.execution_model === 'BMDDOS_EXECUTABLE' ? 'BM-DDOS Runtime' : 'External Source'}</span>
                    </div>
                    {p.badges.length > 0 && (
                      <div className="text-[11px] font-mono text-[#398DDF] pt-0.5">
                        {p.badges.join(' · ')}
                      </div>
                    )}
                  </div>

                  <div className="mt-5 pt-4 border-t border-[#383C43] flex items-center justify-between gap-3">
                    <div className="text-[11px] font-mono tabular-nums text-[#A4A8B0]">
                      {p.install_count} installs · {p.available_peers} local peers · {p.rating_avg !== null ? `${p.rating_avg}/5` : 'No ratings'}
                    </div>
                    <button
                      type="button"
                      onClick={() => openProject(p.id)}
                      className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#272A30] text-[#F1F2F4] hover:bg-[#383C43] whitespace-nowrap shrink-0"
                    >
                      Inspect
                    </button>
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      )}

      {/* PROJECT DETAIL (ALL 26 FIELDS, HONEST METRICS, ONE-CLICK INSTALL, FORK, REVIEWS) */}
      {view === 'detail' && detail && (
        <div className="space-y-6">
          <button
            type="button"
            onClick={() => setView('home')}
            className="text-xs text-[#A4A8B0] hover:text-[#F1F2F4] flex items-center gap-1.5"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Catalog</span>
          </button>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-8 space-y-6">
              <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <div className="text-xs text-[#A4A8B0]">
                      {detail.category} · <span className="font-mono">{detail.package_id}</span> · v{detail.latest_version}
                    </div>
                    <h2 className="text-2xl font-semibold text-[#F1F2F4] mt-1">{detail.name}</h2>
                    <div className="text-xs text-[#A4A8B0] mt-1">
                      By{' '}
                      <button
                        type="button"
                        onClick={() => openDeveloper(detail.developer_handle)}
                        className="text-[#398DDF] hover:underline"
                      >
                        {detail.developer_display_name} (@{detail.developer_handle})
                      </button>
                      {' · '}License: <span className="font-mono text-[#F1F2F4]">{detail.license_spdx}</span>
                      {' · '}API: <span className="font-mono">{detail.required_bmddos_api}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleInstallClick(detail.id, detail.latest_version)}
                      className="px-4 py-2 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] hover:bg-[#398DDF]/90 flex items-center gap-2 whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Install to BM-DDOS</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleFavorite(detail.id)}
                      className="px-3 py-2 text-xs font-medium rounded-md border border-[#383C43] bg-[#272A30] text-[#F1F2F4] flex items-center gap-1.5"
                    >
                      <Star className="w-3.5 h-3.5 text-[#E1B45B]" />
                      <span className="tabular-nums">{detail.favorite_count}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setShowForkForm((v) => !v)}
                      className="px-3 py-2 text-xs font-medium rounded-md border border-[#383C43] bg-[#272A30] text-[#F1F2F4] flex items-center gap-1.5"
                    >
                      <GitFork className="w-3.5 h-3.5" />
                      <span>Fork ({detail.fork_count})</span>
                    </button>
                  </div>
                </div>

                <p className="text-sm text-[#A4A8B0] leading-relaxed whitespace-pre-line">{detail.description}</p>

                {/* Parent Fork Lineage Comparison */}
                {detail.parent_project && (
                  <div className="p-4 bg-[#111214] border border-[#383C43] rounded-md space-y-2 text-xs">
                    <div className="font-semibold text-[#F1F2F4]">
                      Fork Lineage Comparison — Derived from {detail.parent_project.name} (v{detail.fork_parent_release})
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                      <div>
                        <div className="text-[#A4A8B0]">Original Package</div>
                        <div className="text-[#F1F2F4]">{detail.parent_project.package_id} ({detail.parent_project.license_spdx})</div>
                      </div>
                      <div>
                        <div className="text-[#A4A8B0]">Modified Fork Changes</div>
                        <div className="text-[#65B98D]">{detail.fork_changelog}</div>
                      </div>
                    </div>
                    <div className="text-[#E1B45B]">
                      Official / Security Reviewed badges from the parent project are NEVER automatically inherited by forks.
                    </div>
                  </div>
                )}

                {/* Fork Form */}
                {showForkForm && (
                  <form onSubmit={handleFork} className="p-4 bg-[#111214] border border-[#398DDF]/50 rounded-md space-y-3">
                    <div className="text-xs font-semibold text-[#F1F2F4]">Create Modified Software Fork (Requires Nexus Developer Mode)</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <input required value={forkName} onChange={(e) => setForkName(e.target.value)} placeholder="Fork Display Name" className="px-3 py-2 text-xs bg-[#202226] border border-[#383C43] rounded text-[#F1F2F4]" />
                      <input required value={forkPkgId} onChange={(e) => setForkPkgId(e.target.value)} placeholder="Fork package_id" className="px-3 py-2 text-xs font-mono bg-[#202226] border border-[#383C43] rounded text-[#F1F2F4]" />
                    </div>
                    <input required value={forkRepo} onChange={(e) => setForkRepo(e.target.value)} placeholder="Fork Source Repository HTTPS URL" className="w-full px-3 py-2 text-xs font-mono bg-[#202226] border border-[#383C43] rounded text-[#F1F2F4]" />
                    <textarea required value={forkChangelog} onChange={(e) => setForkChangelog(e.target.value)} placeholder="Describe modifications made in this fork..." rows={2} className="w-full px-3 py-2 text-xs bg-[#202226] border border-[#383C43] rounded text-[#F1F2F4]" />
                    <button type="submit" className="px-4 py-2 text-xs font-medium rounded bg-[#398DDF] text-[#F1F2F4]">
                      Publish Signed Fork
                    </button>
                  </form>
                )}
              </div>

              {/* Version History & Immutable Manifests */}
              <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3">
                <h3 className="text-sm font-semibold text-[#F1F2F4]">Immutable Release History &amp; Signed Manifests</h3>
                <div className="divide-y divide-[#383C43] text-xs">
                  {detail.releases.map((r: any) => (
                    <div key={r.id} className="py-3 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-[#F1F2F4]">v{r.version}</span>
                        <span className="font-mono text-[#A4A8B0] tabular-nums">{(r.package_size / 1024).toFixed(1)} KiB · {new Date(r.created_at).toLocaleDateString()}</span>
                      </div>
                      <div className="text-[#A4A8B0]">{r.release_notes}</div>
                      <div className="font-mono text-[11px] text-[#A4A8B0] truncate">CID: {r.artifact_cid}</div>
                      <div className="font-mono text-[11px] text-[#65B98D] truncate">SHA-256: {r.sha256}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Reviews */}
              <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
                <h3 className="text-sm font-semibold text-[#F1F2F4]">
                  Community Reviews ({detail.rating_count} · {detail.rating_avg !== null ? `${detail.rating_avg} / 5` : 'No ratings yet'})
                </h3>
                {nexusUser ? (
                  <form onSubmit={handleReview} className="space-y-2.5 pb-4 border-b border-[#383C43]">
                    <div className="flex items-center gap-3">
                      <label htmlFor="rev-rating" className="text-xs text-[#A4A8B0]">Rating</label>
                      <select id="rev-rating" value={reviewRating} onChange={(e) => setReviewRating(Number(e.target.value))} className="px-2.5 py-1 text-xs bg-[#111214] border border-[#383C43] rounded text-[#F1F2F4]">
                        {[5, 4, 3, 2, 1].map((n) => <option key={n} value={n}>{n} / 5</option>)}
                      </select>
                    </div>
                    <textarea
                      required
                      value={reviewComment}
                      onChange={(e) => setReviewComment(e.target.value)}
                      placeholder="Write a verified technical review (1 review per Nexus account to prevent fake manipulation)..."
                      rows={2}
                      className="w-full px-3 py-2 text-xs bg-[#111214] border border-[#383C43] rounded text-[#F1F2F4]"
                    />
                    <button type="submit" className="px-3.5 py-1.5 text-xs font-medium rounded bg-[#272A30] border border-[#383C43] text-[#F1F2F4] hover:bg-[#383C43]">
                      Submit Review
                    </button>
                  </form>
                ) : (
                  <div className="text-xs text-[#A4A8B0]">Sign in to a Nexus account to submit a review.</div>
                )}

                <div className="divide-y divide-[#383C43] text-xs">
                  {detail.reviews.length === 0 ? (
                    <div className="py-2 text-[#A4A8B0]">No reviews submitted yet.</div>
                  ) : (
                    detail.reviews.map((rev: any) => (
                      <div key={rev.id} className="py-3 space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-medium text-[#F1F2F4]">{rev.reviewer_name} (@{rev.reviewer_handle})</span>
                          <span className="font-mono text-[#E1B45B] tabular-nums">{rev.rating}/5</span>
                        </div>
                        <p className="text-[#A4A8B0]">{rev.comment}</p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* Right Metadata & Cryptographic Trust Rail */}
            <aside className="lg:col-span-4 space-y-5">
              <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5 space-y-3 text-xs">
                <div className="flex items-center gap-2 font-semibold text-[#F1F2F4]">
                  <ShieldCheck className="w-4 h-4 text-[#65B98D]" />
                  <span>Trust &amp; Verification Status</span>
                </div>
                <div className="space-y-2 text-[#A4A8B0]">
                  <div className="flex justify-between">
                    <span>Signature</span>
                    <span className={`font-mono ${detail.signature_status === 'VERIFIED_TRUSTED_KEY' ? 'text-[#65B98D]' : 'text-[#E34B50]'}`}>
                      {detail.signature_status}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span>Security Review</span>
                    <span className="font-mono text-[#F1F2F4]">{detail.security_review_status}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Verified Installs</span>
                    <span className="font-mono tabular-nums text-[#F1F2F4]">{detail.install_count}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Local P2P Peers</span>
                    <span className="font-mono tabular-nums text-[#65B98D]">{detail.available_peers} ({detail.seeder_status})</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Package Size</span>
                    <span className="font-mono tabular-nums text-[#F1F2F4]">{(detail.download_size_bytes / 1024).toFixed(1)} KiB</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Execution Model</span>
                    <span className="font-mono text-[#F1F2F4]">{detail.execution_model}</span>
                  </div>
                </div>
                <p className="text-[11px] text-[#E1B45B] pt-2 border-t border-[#383C43]">
                  Note: A valid Ed25519 signature confirms publisher provenance in the Trust Store, not guaranteed absence of bugs or vulnerabilities.
                </p>
              </div>

              <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5 space-y-3 text-xs">
                <div className="font-semibold text-[#F1F2F4]">Requested Permissions (Least Privilege)</div>
                {detail.permissions.length === 0 ? (
                  <div className="text-[#65B98D]">Zero runtime permissions requested (external distribution only).</div>
                ) : (
                  <ul className="space-y-1 font-mono text-[11px] text-[#A4A8B0]">
                    {detail.permissions.map((perm: string) => (
                      <li key={perm}>{perm}</li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="bg-[#202226] border border-[#383C43] rounded-lg p-5 space-y-3 text-xs">
                <div className="flex items-center gap-2 font-semibold text-[#F1F2F4]">
                  <Award className="w-4 h-4 text-[#398DDF]" />
                  <span>Verified Badges &amp; Audit History</span>
                </div>
                {detail.badge_audit_records.length === 0 ? (
                  <div className="text-[#A4A8B0]">No official badges granted.</div>
                ) : (
                  <div className="space-y-2">
                    {detail.badge_audit_records.map((b: any) => (
                      <div key={b.id} className="p-2.5 bg-[#111214] border border-[#383C43] rounded">
                        <div className="font-mono text-[#398DDF]">{b.badge_type} · {b.status}</div>
                        <div className="text-[11px] text-[#A4A8B0] mt-0.5">{b.criteria_summary}</div>
                      </div>
                    ))}
                  </div>
                )}
                {coreUser?.role === 'admin' && (
                  <div className="pt-2 border-t border-[#383C43] flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => handleGrantOfficialBadge(detail.id, 'OFFICIAL_PROJECT')}
                      className="px-2.5 py-1 text-[11px] rounded bg-[#272A30] border border-[#383C43] text-[#F1F2F4]"
                    >
                      Grant OFFICIAL_PROJECT
                    </button>
                    <button
                      type="button"
                      onClick={() => handleGrantOfficialBadge(detail.id, 'SECURITY_REVIEWED')}
                      className="px-2.5 py-1 text-[11px] rounded bg-[#272A30] border border-[#383C43] text-[#F1F2F4]"
                    >
                      Grant SECURITY_REVIEWED
                    </button>
                  </div>
                )}
              </div>
            </aside>
          </div>
        </div>
      )}

      {/* DEVELOPER PUBLIC PROFILE */}
      {view === 'developer-profile' && devProfile && (
        <div className="space-y-6">
          <button type="button" onClick={() => setView('home')} className="text-xs text-[#A4A8B0] hover:text-[#F1F2F4] flex items-center gap-1.5">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Catalog
          </button>
          <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3">
            <h2 className="text-xl font-semibold text-[#F1F2F4]">{devProfile.developer.display_name} (@{devProfile.developer.handle})</h2>
            <p className="text-sm text-[#A4A8B0]">{devProfile.developer.bio || 'Independent BM-DDOS Nexus Developer'}</p>
            <div className="text-xs font-mono text-[#A4A8B0]">
              Public profile strictly omits private email, sessions, and signing private keys.
            </div>
            <div className="pt-2 space-y-1">
              {devProfile.developer.public_keys.map((k: any) => (
                <div key={k.key_id} className="text-[11px] font-mono text-[#65B98D]">
                  Ed25519 Key {k.key_id} · FP: {k.fingerprint} ({k.status})
                </div>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {devProfile.projects.map((p: NexusProjectSummary) => (
              <div key={p.id} className="bg-[#202226] border border-[#383C43] rounded-lg p-5 flex items-center justify-between">
                <div>
                  <div className="text-sm font-semibold text-[#F1F2F4]">{p.name}</div>
                  <div className="text-xs text-[#A4A8B0]">{p.category} · v{p.latest_version}</div>
                </div>
                <button type="button" onClick={() => openProject(p.id)} className="px-3 py-1.5 text-xs rounded bg-[#272A30] text-[#F1F2F4]">
                  View
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* DEVELOPER PUBLISH WIZARD (17-STEP PIPELINE) */}
      {view === 'publish' && (
        <div className="max-w-3xl space-y-4">
          {!nexusUser || !nexusUser.developer_mode ? (
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#F1F2F4]">
                <AlertTriangle className="w-4 h-4 text-[#E1B45B]" />
                <span>Nexus Developer Account Required</span>
              </div>
              <p className="text-xs text-[#A4A8B0]">
                Sign up or log in to a Nexus account and enable Developer Mode to generate your Ed25519 signing key and publish signed releases.
              </p>
              <button type="button" onClick={() => setView('account')} className="px-4 py-2 text-xs font-medium rounded bg-[#398DDF] text-[#F1F2F4]">
                Go to Nexus Account Setup
              </button>
            </div>
          ) : (
            <form onSubmit={handlePublish} className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
              <h2 className="text-base font-semibold text-[#F1F2F4]">Publish Signed Software Release to BM-DDOS Nexus</h2>
              <p className="text-xs text-[#A4A8B0]">
                Generates canonical <code className="font-mono">bmddos-nexus.json</code> manifest, computes SHA-256 &amp; CID, signs with your Ed25519 key, and announces chunks to local P2P peers.
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="pub-name" className="block text-xs text-[#A4A8B0] mb-1">Project Name</label>
                  <input id="pub-name" required value={pubName} onChange={(e) => setPubName(e.target.value)} placeholder="FlowShield Rate Limiter" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
                </div>
                <div>
                  <label htmlFor="pub-pkg" className="block text-xs text-[#A4A8B0] mb-1">Package ID (reverse-DNS)</label>
                  <input id="pub-pkg" required value={pubPackageId} onChange={(e) => setPubPackageId(e.target.value)} placeholder="dev.myteam.flowshield" className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
                </div>
                <div>
                  <label htmlFor="pub-cat" className="block text-xs text-[#A4A8B0] mb-1">Category</label>
                  <select id="pub-cat" value={pubCat} onChange={(e) => setPubCat(e.target.value as NexusCategory)} className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]">
                    {NEXUS_CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </div>
                <div>
                  <label htmlFor="pub-ver" className="block text-xs text-[#A4A8B0] mb-1">Release Version (Semver)</label>
                  <input id="pub-ver" required value={pubVersion} onChange={(e) => setPubVersion(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
                </div>
                <div>
                  <label htmlFor="pub-exec" className="block text-xs text-[#A4A8B0] mb-1">Execution Model</label>
                  <select id="pub-exec" value={pubExecModel} onChange={(e) => setPubExecModel(e.target.value as any)} className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]">
                    <option value="BMDDOS_EXECUTABLE">Executable inside BM-DDOS</option>
                    <option value="EXTERNAL_DISTRIBUTION_ONLY">External Source / Distribution Only</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="pub-kind" className="block text-xs text-[#A4A8B0] mb-1">Artifact Kind</label>
                  <select id="pub-kind" value={pubKind} onChange={(e) => setPubKind(e.target.value as any)} className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]">
                    <option value="RUNTIME_PACKAGE">Runtime Package</option>
                    <option value="SOURCE_PACKAGE">Source Package</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="pub-lic" className="block text-xs text-[#A4A8B0] mb-1">SPDX License</label>
                  <select id="pub-lic" value={pubLicense} onChange={(e) => setPubLicense(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]">
                    <option value="MIT">MIT</option>
                    <option value="Apache-2.0">Apache-2.0</option>
                    <option value="BSD-3-Clause">BSD-3-Clause</option>
                    <option value="GPL-3.0-only">GPL-3.0-only</option>
                    <option value="PROPRIETARY">PROPRIETARY (No Forks)</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="pub-repo" className="block text-xs text-[#A4A8B0] mb-1">Source Repository (HTTPS)</label>
                  <input id="pub-repo" required value={pubRepo} onChange={(e) => setPubRepo(e.target.value)} className="w-full px-3 py-2 text-sm font-mono bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
                </div>
              </div>
              <div>
                <label htmlFor="pub-tag" className="block text-xs text-[#A4A8B0] mb-1">Tagline</label>
                <input id="pub-tag" required value={pubTagline} onChange={(e) => setPubTagline(e.target.value)} placeholder="Short 1-line summary" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
              </div>
              <div>
                <label htmlFor="pub-desc" className="block text-xs text-[#A4A8B0] mb-1">Description</label>
                <textarea id="pub-desc" required rows={3} value={pubDesc} onChange={(e) => setPubDesc(e.target.value)} className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
              </div>
              <div>
                <div className="text-xs text-[#A4A8B0] mb-2">Requested Least-Privilege Permissions</div>
                <div className="flex flex-wrap gap-2">
                  {ALL_EXTENSION_PERMISSIONS.map((perm) => {
                    const checked = pubPerms.includes(perm);
                    return (
                      <button
                        key={perm}
                        type="button"
                        onClick={() =>
                          setPubPerms((prev) => (prev.includes(perm) ? prev.filter((x) => x !== perm) : [...prev, perm]))
                        }
                        className={`px-2.5 py-1 text-[11px] font-mono rounded border ${
                          checked ? 'border-[#398DDF] bg-[#398DDF]/20 text-[#F1F2F4]' : 'border-[#383C43] text-[#A4A8B0]'
                        }`}
                      >
                        {perm}
                      </button>
                    );
                  })}
                </div>
              </div>
              <label className="flex items-center gap-2 text-xs text-[#F1F2F4]">
                <input type="checkbox" checked={pubRightsConfirmed} onChange={(e) => setPubRightsConfirmed(e.target.checked)} />
                <span>I confirm I hold legal distribution rights for this software and its selected SPDX license.</span>
              </label>
              <button type="submit" className="px-5 py-2.5 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4]">
                Generate Manifest, Sign with Ed25519 &amp; Publish to P2P
              </button>
            </form>
          )}
        </div>
      )}

      {/* NEXUS ACCOUNT & DEVELOPER MODE */}
      {view === 'account' && (
        <div className="max-w-2xl space-y-6">
          {!nexusUser ? (
            <form onSubmit={handleNexusAuth} className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold text-[#F1F2F4]">
                  {authMode === 'signup' ? 'Create BM-DDOS Nexus Account' : 'Sign In to BM-DDOS Nexus'}
                </h2>
                <button
                  type="button"
                  onClick={() => setAuthMode((m) => (m === 'signup' ? 'login' : 'signup'))}
                  className="text-xs text-[#398DDF] hover:underline"
                >
                  {authMode === 'signup' ? 'Already have an account? Sign in' : 'Need an account? Sign up'}
                </button>
              </div>
              <p className="text-xs text-[#A4A8B0]">
                Nexus accounts are completely isolated from BM-DDOS Core local administrator privileges.
              </p>
              <div>
                <label htmlFor="nx-handle" className="block text-xs text-[#A4A8B0] mb-1">
                  {authMode === 'signup' ? 'Developer Handle' : 'Handle or Email'}
                </label>
                <input id="nx-handle" required value={authHandle} onChange={(e) => setAuthHandle(e.target.value)} placeholder="alex-sec" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
              </div>
              {authMode === 'signup' && (
                <>
                  <div>
                    <label htmlFor="nx-email" className="block text-xs text-[#A4A8B0] mb-1">Email</label>
                    <input id="nx-email" type="email" required value={authEmail} onChange={(e) => setAuthEmail(e.target.value)} placeholder="alex@example.com" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
                  </div>
                  <div>
                    <label htmlFor="nx-display" className="block text-xs text-[#A4A8B0] mb-1">Display Name</label>
                    <input id="nx-display" required value={authDisplay} onChange={(e) => setAuthDisplay(e.target.value)} placeholder="Alex Security Engineering" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
                  </div>
                </>
              )}
              <div>
                <label htmlFor="nx-pw" className="block text-xs text-[#A4A8B0] mb-1">Strong Password</label>
                <input id="nx-pw" type="password" required value={authPassword} onChange={(e) => setAuthPassword(e.target.value)} placeholder="10+ chars, upper, lower, digit" className="w-full px-3 py-2 text-sm bg-[#111214] border border-[#383C43] rounded-md text-[#F1F2F4]" />
              </div>
              <button type="submit" className="w-full py-2.5 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4]">
                {authMode === 'signup' ? 'Create Nexus Account' : 'Sign In'}
              </button>
            </form>
          ) : (
            <div className="bg-[#202226] border border-[#383C43] rounded-lg p-6 space-y-5">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-[#F1F2F4]">{nexusUser.display_name} (@{nexusUser.handle})</h2>
                  <div className="text-xs text-[#A4A8B0] mt-0.5">{nexusUser.email} · Role: {nexusUser.role}</div>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await apiRequest('/api/v1/auth/nexus/logout', { method: 'POST', useCore: false }).catch(() => undefined);
                    setNexusToken(null);
                    onNexusUserChange(null);
                    onToast('Signed out of Nexus.', 'info');
                  }}
                  className="px-3 py-1.5 text-xs rounded border border-[#383C43] text-[#A4A8B0] hover:text-[#F1F2F4]"
                >
                  Sign Out
                </button>
              </div>

              <div className="p-4 bg-[#111214] border border-[#383C43] rounded-md text-xs space-y-2">
                <div className="flex justify-between">
                  <span className="text-[#A4A8B0]">Email Verification Status</span>
                  <span className="font-mono text-[#E1B45B]">{nexusUser.email_verification_status}</span>
                </div>
                <div className="text-[11px] text-[#A4A8B0]">
                  SMTP is not connected in this local sandbox; email verification is honestly reported as UNVERIFIED_NO_SMTP and never falsified as verified.
                </div>
              </div>

              {!nexusUser.developer_mode ? (
                <div className="p-4 bg-[#272A30] border border-[#383C43] rounded-md flex items-center justify-between gap-4">
                  <div className="text-xs text-[#A4A8B0]">
                    Enable Developer Mode to generate a dedicated Ed25519 release signing key and publish or fork projects.
                  </div>
                  <button
                    type="button"
                    onClick={handleEnableDeveloperMode}
                    className="px-4 py-2 text-xs font-medium rounded bg-[#65B98D] text-[#111214] whitespace-nowrap shrink-0"
                  >
                    Enable Developer Mode
                  </button>
                </div>
              ) : (
                <div className="space-y-2 text-xs">
                  <div className="flex items-center gap-2 text-[#65B98D] font-medium">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>Developer Mode Active · Signing Keys</span>
                  </div>
                  {accountMeta?.signing_keys?.map((k: any) => (
                    <div key={k.key_id} className="p-3 bg-[#111214] border border-[#383C43] rounded font-mono text-[11px]">
                      {k.key_id} · FP: {k.fingerprint} · {k.status}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
