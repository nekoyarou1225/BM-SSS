import React, { useState } from 'react';
import { Shield, Lock, KeyRound, AlertTriangle } from 'lucide-react';
import { apiRequest, setCoreToken } from '../api';
import type { CoreRole } from '../../shared/types';

export interface CoreUserState {
  id: string;
  username: string;
  role: CoreRole;
  must_change_password: boolean;
}

interface AuthGateProps {
  adminInitialized: boolean;
  envPasscodeOverride: boolean;
  onAuthenticated: (user: CoreUserState) => void;
  onBrowsePublicNexus: () => void;
}

export function AuthGate({
  adminInitialized,
  envPasscodeOverride,
  onAuthenticated,
  onBrowsePublicNexus,
}: AuthGateProps) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const isBootstrap = !adminInitialized;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (isBootstrap) {
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
      setLoading(true);
      try {
        const res = await apiRequest<{ token: string; user: CoreUserState }>('/api/v1/auth/core/bootstrap', {
          method: 'POST',
          body: { username, password },
          useCore: false,
        });
        setCoreToken(res.token);
        onAuthenticated(res.user);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Initialization failed');
      } finally {
        setLoading(false);
      }
      return;
    }

    setLoading(true);
    try {
      const res = await apiRequest<{ token: string; user: CoreUserState }>('/api/v1/auth/core/login', {
        method: 'POST',
        body: { username, password },
        useCore: false,
      });
      setCoreToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#111214] text-[#F1F2F4] flex flex-col">
      <header className="h-16 px-8 border-b border-[#383C43] flex items-center justify-between gap-8">
        <span className="text-base font-semibold tracking-tight text-[#F1F2F4] whitespace-nowrap shrink-0">
          BM-DDOS v2.0
        </span>
        <nav className="flex items-center gap-6 text-sm text-[#A4A8B0]">
          <button
            type="button"
            onClick={onBrowsePublicNexus}
            className="hover:text-[#F1F2F4] transition-colors whitespace-nowrap shrink-0"
          >
            Explore Nexus Marketplace
          </button>
        </nav>
        <div className="shrink-0">
          <button
            type="button"
            onClick={onBrowsePublicNexus}
            className="px-4 py-2 text-xs font-medium rounded-md border border-[#383C43] bg-[#202226] text-[#F1F2F4] hover:bg-[#272A30] transition-colors whitespace-nowrap shrink-0"
          >
            Public Catalog
          </button>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center p-6">
        <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
          <section className="lg:col-span-6 bg-[#202226] border border-[#383C43] rounded-lg p-8 flex flex-col justify-between">
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-xs text-[#A4A8B0]">
                <Shield className="w-4 h-4 text-[#398DDF]" />
                <span>Core Security Boundary</span>
                <span aria-hidden="true">·</span>
                <span>Zero Default Passwords</span>
              </div>
              <h1 className="text-2xl font-semibold text-[#F1F2F4] tracking-tight">
                {isBootstrap ? 'Initialize Local Core Administrator' : 'Sign In to BM-DDOS Core'}
              </h1>
              <p className="text-sm text-[#A4A8B0] leading-relaxed">
                {isBootstrap
                  ? 'No default or hardcoded administrator credentials exist in v2.0. Claim your local Core Administrator password now; this one-time bootstrap locks permanently once claimed.'
                  : 'Authenticate with your local Core account (admin, operator, or auditor). Core credentials are strictly isolated from BM-DDOS Nexus Marketplace developer accounts.'}
              </p>
            </div>

            <div className="mt-8 pt-6 border-t border-[#383C43] space-y-3 text-xs text-[#A4A8B0]">
              <div className="flex items-center justify-between">
                <span>Password Hashing</span>
                <span className="font-mono text-[#F1F2F4]">scrypt (N=16384, 16B salt)</span>
              </div>
              <div className="flex items-center justify-between">
                <span>Session Storage</span>
                <span className="font-mono text-[#F1F2F4]">In-Memory Bearer (No localStorage)</span>
              </div>
              <div className="flex items-center justify-between">
                <span>Brute-Force Lockout</span>
                <span className="font-mono text-[#F1F2F4]">5 failed attempts / 5m lock</span>
              </div>
              <div className="flex items-center justify-between">
                <span>Evidence Anchor</span>
                <span className="font-mono text-[#65B98D]">Ed25519 + SHA-256 Chain</span>
              </div>
            </div>
          </section>

          <section className="lg:col-span-6 bg-[#202226] border border-[#383C43] rounded-lg p-8">
            <form onSubmit={handleSubmit} className="space-y-5">
              <div className="flex items-center gap-2 text-sm font-medium text-[#F1F2F4]">
                {isBootstrap ? <KeyRound className="w-4 h-4 text-[#65B98D]" /> : <Lock className="w-4 h-4 text-[#398DDF]" />}
                <span>{isBootstrap ? 'First-Run Admin Claim' : 'Core Credentials'}</span>
              </div>

              {envPasscodeOverride && !isBootstrap && (
                <div className="p-3 rounded-md bg-[#272A30] border border-[#383C43] text-xs text-[#E1B45B]">
                  Environment passcode override (`BMDDOS_ADMIN_PASSCODE`) is active for the admin account.
                </div>
              )}

              <div>
                <label htmlFor="core-username" className="block text-xs font-medium text-[#A4A8B0] mb-1.5">
                  Core Username
                </label>
                <input
                  id="core-username"
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full px-3.5 py-2.5 text-sm rounded-md bg-[#111214] border border-[#383C43] text-[#F1F2F4] placeholder-[#A4A8B0]/50"
                  placeholder="admin"
                />
              </div>

              <div>
                <label htmlFor="core-password" className="block text-xs font-medium text-[#A4A8B0] mb-1.5">
                  {isBootstrap ? 'New Strong Password (10+ chars, upper, lower, digit)' : 'Password'}
                </label>
                <input
                  id="core-password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full px-3.5 py-2.5 text-sm rounded-md bg-[#111214] border border-[#383C43] text-[#F1F2F4]"
                  placeholder="Enter strong password"
                />
              </div>

              {isBootstrap && (
                <div>
                  <label htmlFor="core-confirm" className="block text-xs font-medium text-[#A4A8B0] mb-1.5">
                    Confirm Admin Password
                  </label>
                  <input
                    id="core-confirm"
                    type="password"
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm rounded-md bg-[#111214] border border-[#383C43] text-[#F1F2F4]"
                    placeholder="Re-enter password"
                  />
                </div>
              )}

              {error && (
                <div role="alert" className="p-3 rounded-md bg-[#E34B50]/10 border border-[#E34B50]/40 text-xs text-[#E34B50] flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 px-4 text-sm font-medium rounded-md bg-[#398DDF] text-[#F1F2F4] hover:bg-[#398DDF]/90 disabled:opacity-50 transition-colors"
              >
                {loading
                  ? 'Verifying...'
                  : isBootstrap
                  ? 'Claim Core Admin & Enter Command Center'
                  : 'Sign In to Core'}
              </button>
            </form>
          </section>
        </div>
      </main>
    </div>
  );
}
