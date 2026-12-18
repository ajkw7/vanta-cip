import React from 'react';
import {
  Activity,
  KeyRound,
  Lock,
  LogOut,
  Shield,
  UserCheck,
  Wifi,
  WifiOff,
} from 'lucide-react';
import type { AuthMeResponse } from '../types';

export type SseStatus = 'connected' | 'connecting' | 'disconnected';

interface DemoBannerProps {
  authMe: AuthMeResponse | null;
  sseStatus: SseStatus;
  hasToken: boolean;
  onOpenAuth: (initialTab?: 'login' | 'register' | 'apikey' | 'manage-keys') => void;
  onSignOut: () => void;
}

export const DemoBanner: React.FC<DemoBannerProps> = ({
  authMe,
  sseStatus,
  hasToken,
  onOpenAuth,
  onSignOut,
}) => {
  const isReadonly = authMe?.is_demo_readonly ?? false;
  const isPublicDemo = authMe?.public_demo_mode ?? false;

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
      {isReadonly && (
        <div className="border-b border-amber-500/20 bg-amber-500/10 px-4 py-1.5 text-xs text-amber-200">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Lock className="h-3.5 w-3.5 text-amber-400" />
              <span className="font-semibold tracking-wide uppercase">
                Demo Read-Only Mode
              </span>
              <span className="text-amber-200/80">
                {isPublicDemo
                  ? 'Public demo workspace is active. Mutations (scans, schedules, webhooks, alert acks) require signing in or providing an API key.'
                  : 'Current session is read-only. Sign in with operator/admin credentials to perform mutations.'}
              </span>
            </div>
            <button
              type="button"
              onClick={() => onOpenAuth('login')}
              className="rounded border border-amber-400/40 bg-amber-500/20 px-2.5 py-0.5 font-medium text-amber-100 transition hover:bg-amber-500/30"
            >
              Authenticate
            </button>
          </div>
        </div>
      )}

      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400 shadow-inner shadow-cyan-500/10">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold tracking-wider text-slate-100">
                VANTA-CIP
              </span>
              <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] font-medium text-cyan-300">
                CRYPTO INTEL
              </span>
              {authMe?.tenant_slug && (
                <span className="rounded border border-slate-800 bg-slate-900/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                  tenant:{authMe.tenant_slug}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">
              Cryptographic Posture, Trust Graph &amp; PQC Readiness Console
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Live SSE Pill */}
          <div
            title={`Alert stream status: ${sseStatus}`}
            className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
              sseStatus === 'connected'
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : sseStatus === 'connecting'
                  ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            {sseStatus === 'connected' ? (
              <>
                <span className="relative flex h-2 w-2">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-400" />
                </span>
                <Wifi className="h-3.5 w-3.5" />
                <span>LIVE SSE</span>
              </>
            ) : sseStatus === 'connecting' ? (
              <>
                <Activity className="h-3.5 w-3.5 animate-pulse" />
                <span>SSE CONNECTING</span>
              </>
            ) : (
              <>
                <WifiOff className="h-3.5 w-3.5" />
                <span>SSE OFFLINE</span>
              </>
            )}
          </div>

          {/* Auth identity badge */}
          {authMe && (
            <div className="hidden items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900/80 px-2.5 py-1 text-xs text-slate-300 sm:flex">
              <UserCheck className="h-3.5 w-3.5 text-cyan-400" />
              <span className="max-w-[160px] truncate font-mono">{authMe.email}</span>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                {authMe.role}
              </span>
            </div>
          )}

          {authMe?.role === 'admin' && (
            <button
              type="button"
              onClick={() => onOpenAuth('manage-keys')}
              className="flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-200"
            >
              <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
              <span>API Keys</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => onOpenAuth('login')}
            className="flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-500/25"
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>Sign In / Register / API Key</span>
          </button>

          {hasToken && (
            <button
              type="button"
              onClick={onSignOut}
              title="Clear stored auth token"
              className="flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 transition hover:border-rose-500/40 hover:text-rose-300"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Sign Out</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
};
