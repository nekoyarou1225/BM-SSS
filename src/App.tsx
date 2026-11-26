import React, { useEffect, useState } from 'react';
import {
  Shield,
  Cpu,
  Store,
  Network,
  LogOut,
  Menu,
  X,
} from 'lucide-react';
import { apiRequest, setCoreToken } from './api';
import { AuthGate, type CoreUserState } from './components/AuthGate';
import { CoreCommandCenter, type CoreTab } from './components/CoreCommandCenter';
import { DefenseRuntimeView } from './components/DefenseRuntimeView';
import { NexusMarketplaceView, type NexusUserState } from './components/NexusMarketplaceView';
import { DistributionAndRuntimeView, type DistTab } from './components/DistributionAndRuntimeView';

type PlatformSection = 'core' | 'defense' | 'nexus' | 'distribution';

export default function App() {
  const [bootLoading, setBootLoading] = useState(true);
  const [adminInitialized, setAdminInitialized] = useState(false);
  const [envPasscodeOverride, setEnvPasscodeOverride] = useState(false);
  const [coreUser, setCoreUser] = useState<CoreUserState | null>(null);
  const [nexusUser, setNexusUser] = useState<NexusUserState | null>(null);
  const [publicNexusMode, setPublicNexusMode] = useState(false);

  const [section, setSection] = useState<PlatformSection>('core');
  const [coreTab, setCoreTab] = useState<CoreTab>('overview');
  const [distTab, setDistTab] = useState<DistTab>('p2p');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState<{ msg: string; tone: 'info' | 'success' | 'error' } | null>(null);

  function showToast(msg: string, tone: 'info' | 'success' | 'error' = 'info') {
    setToast({ msg, tone });
    setTimeout(() => {
      setToast((curr) => (curr?.msg === msg ? null : curr));
    }, 5500);
  }

  async function loadHealth() {
    try {
      const h = await apiRequest<{ admin_initialized: boolean; env_passcode_override: boolean }>('/api/v1/health', {
        useCore: false,
        useNexus: false,
      });
      setAdminInitialized(h.admin_initialized);
      setEnvPasscodeOverride(h.env_passcode_override);
    } finally {
      setBootLoading(false);
    }
  }

  useEffect(() => {
    loadHealth();
  }, []);

  async function handleCoreLogout() {
    await apiRequest('/api/v1/auth/core/logout', { method: 'POST' }).catch(() => undefined);
    setCoreToken(null);
    setCoreUser(null);
    setPublicNexusMode(false);
    await loadHealth();
  }

  if (bootLoading) {
    return (
      <div className="min-h-screen bg-[#111214] text-[#A4A8B0] flex items-center justify-center text-sm font-mono">
        Initializing BM-DDOS v2.0 security boundaries...
      </div>
    );
  }

  if (!coreUser && !publicNexusMode) {
    return (
      <AuthGate
        adminInitialized={adminInitialized}
        envPasscodeOverride={envPasscodeOverride}
        onAuthenticated={(u) => {
          setCoreUser(u);
          setAdminInitialized(true);
          setSection('core');
        }}
        onBrowsePublicNexus={() => {
          setPublicNexusMode(true);
          setSection('nexus');
        }}
      />
    );
  }

  const navItems: Array<{ id: PlatformSection; label: string; sub: string; icon: typeof Shield; requiresCore: boolean }> = [
    { id: 'core', label: 'BM-DDOS Core', sub: '9 Command Screens', icon: Shield, requiresCore: true },
    { id: 'defense', label: 'Defense Runtime', sub: '12 Isolation Screens', icon: Cpu, requiresCore: true },
    { id: 'nexus', label: 'BM-DDOS Nexus', sub: 'Global Marketplace', icon: Store, requiresCore: false },
    { id: 'distribution', label: 'P2P & Extensions', sub: 'Connector · Updates', icon: Network, requiresCore: true },
  ];

  const sectionLabel =
    section === 'core'
      ? 'BM-DDOS Core / Command Center'
      : section === 'defense'
      ? 'Defense Runtime Manager / Isolation Sandbox'
      : section === 'nexus'
      ? 'BM-DDOS Nexus / Global Developer Marketplace'
      : 'P2P Distribution / Connector & Extensions';

  return (
    <div className="min-h-screen bg-[#111214] text-[#F1F2F4] flex">
      {/* Desktop Sidebar (260px Graphite Surface) */}
      <aside className="hidden lg:flex w-64 shrink-0 bg-[#17191C] border-r border-[#383C43] flex-col justify-between">
        <div>
          <div className="h-16 px-6 border-b border-[#383C43] flex items-center">
            <span className="text-base font-semibold tracking-tight text-[#F1F2F4] whitespace-nowrap">
              BM-DDOS v2.0
            </span>
          </div>

          <nav aria-label="Primary Platform Navigation" className="p-3 space-y-1">
            {navItems.map((item) => {
              const locked = item.requiresCore && !coreUser;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    if (locked) {
                      setPublicNexusMode(false);
                      return;
                    }
                    setSection(item.id);
                  }}
                  className={`w-full px-3.5 py-2.5 rounded-md text-left flex items-center gap-3 transition-colors ${
                    active
                      ? 'bg-[#272A30] text-[#F1F2F4]'
                      : 'text-[#A4A8B0] hover:bg-[#202226] hover:text-[#F1F2F4]'
                  }`}
                >
                  <item.icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#398DDF]' : 'text-[#A4A8B0]'}`} />
                  <div className="min-w-0">
                    <div className="text-sm font-medium truncate">{item.label}</div>
                    <div className="text-[11px] text-[#A4A8B0] truncate">{locked ? 'Core Sign-In Required' : item.sub}</div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-4 border-t border-[#383C43] space-y-3 text-xs">
          {coreUser ? (
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-medium text-[#F1F2F4] truncate">{coreUser.username}</div>
                <div className="font-mono text-[11px] text-[#398DDF]">Core {coreUser.role}</div>
              </div>
              <button
                type="button"
                onClick={handleCoreLogout}
                aria-label="Sign out of Core"
                className="p-2 rounded-md text-[#A4A8B0] hover:text-[#F1F2F4] hover:bg-[#272A30]"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setPublicNexusMode(false)}
              className="w-full py-2 px-3 rounded-md bg-[#398DDF] text-[#F1F2F4] font-medium text-xs"
            >
              Sign In to Core
            </button>
          )}
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Top Bar (Contextual Breadcrumb + Single Action) */}
        <header className="h-16 px-6 border-b border-[#383C43] bg-[#17191C] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen((o) => !o)}
              aria-label="Toggle navigation menu"
              className="lg:hidden p-2 rounded-md text-[#A4A8B0] hover:text-[#F1F2F4]"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
            <div className="text-sm font-medium text-[#F1F2F4] truncate">{sectionLabel}</div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {coreUser ? (
              <button
                type="button"
                onClick={() => setSection(section === 'nexus' ? 'core' : 'nexus')}
                className="px-3.5 py-1.5 text-xs font-medium rounded-md border border-[#383C43] bg-[#202226] text-[#F1F2F4] hover:bg-[#272A30] whitespace-nowrap shrink-0"
              >
                {section === 'nexus' ? 'Return to Core' : 'Open Nexus Marketplace'}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setPublicNexusMode(false)}
                className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] whitespace-nowrap shrink-0"
              >
                Core Sign In
              </button>
            )}
          </div>
        </header>

        {/* Mobile Nav Drawer */}
        {mobileMenuOpen && (
          <nav className="lg:hidden bg-[#17191C] border-b border-[#383C43] px-4 py-3 flex flex-wrap gap-2">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  if (item.requiresCore && !coreUser) {
                    setPublicNexusMode(false);
                  } else {
                    setSection(item.id);
                  }
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                  section === item.id ? 'bg-[#272A30] text-[#F1F2F4]' : 'text-[#A4A8B0]'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>
        )}

        {/* Toast feedback */}
        {toast && (
          <div
            role="status"
            className={`mx-6 mt-4 px-4 py-3 rounded-md border text-xs flex items-center justify-between gap-4 ${
              toast.tone === 'error'
                ? 'bg-[#E34B50]/10 border-[#E34B50]/50 text-[#E34B50]'
                : toast.tone === 'success'
                ? 'bg-[#65B98D]/10 border-[#65B98D]/50 text-[#65B98D]'
                : 'bg-[#398DDF]/10 border-[#398DDF]/50 text-[#F1F2F4]'
            }`}
          >
            <span>{toast.msg}</span>
            <button type="button" onClick={() => setToast(null)} className="text-current opacity-75 hover:opacity-100">
              Dismiss
            </button>
          </div>
        )}

        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto">
          {section === 'core' && coreUser && (
            <CoreCommandCenter
              activeTab={coreTab}
              onSelectTab={setCoreTab}
              coreUser={coreUser}
              onGoToDefenseRuntime={() => setSection('defense')}
              onToast={showToast}
            />
          )}

          {section === 'defense' && coreUser && (
            <DefenseRuntimeView
              coreUser={coreUser}
              onToast={showToast}
              onGoToRedTeam={() => {
                setCoreTab('red-team');
                setSection('core');
              }}
            />
          )}

          {section === 'nexus' && (
            <NexusMarketplaceView
              coreUser={coreUser}
              nexusUser={nexusUser}
              onNexusUserChange={setNexusUser}
              onInstallInitiated={() => {
                setDistTab('connector');
                setSection('distribution');
              }}
              onToast={showToast}
            />
          )}

          {section === 'distribution' && coreUser && (
            <DistributionAndRuntimeView
              activeTab={distTab}
              onSelectTab={setDistTab}
              coreUser={coreUser}
              onToast={showToast}
            />
          )}
        </main>
      </div>
    </div>
  );
}
