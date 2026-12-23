import React from 'react';
import { getApiKey, isStaticDemoMode } from '../api/client';
import type { AuthMeResponse } from '../types';
import type { AuthModalTab } from './AuthModal';

export type SseStatus = 'connected' | 'connecting' | 'disconnected';

interface DemoBannerProps {
  authMe: AuthMeResponse | null;
  sseStatus: SseStatus;
  /** With a session or a pasted API key. */
  signedIn: boolean;
  onOpenAuth: (initialTab?: AuthModalTab) => void;
  onSignOut: () => void;
}

const STREAM: Record<SseStatus, { label: string; dot: string }> = {
  connected: { label: 'Live', dot: 'bg-emerald-400' },
  connecting: { label: 'Connecting', dot: 'bg-amber-400' },
  disconnected: { label: 'Offline', dot: 'bg-rose-400' },
};

const LINK = 'text-slate-300 underline-offset-2 hover:text-slate-100 hover:underline';

export const DemoBanner: React.FC<DemoBannerProps> = ({
  authMe,
  sseStatus,
  signedIn,
  onOpenAuth,
  onSignOut,
}) => {
  // The static demo has no server, so it offers no sign-in and claims no live stream.
  const isStatic = isStaticDemoMode();
  const isReadonly = authMe?.is_demo_readonly ?? false;
  const stream = STREAM[sseStatus];

  return (
    <header>
      <div className="mx-auto flex max-w-6xl flex-wrap items-baseline justify-between gap-x-6 gap-y-2 px-4 pt-5 pb-3 text-xs">
        <div className="flex items-baseline gap-3">
          <span className="text-base font-semibold text-slate-100">Vanta CIP</span>
          {authMe?.tenant_slug && !isStatic && (
            <span className="text-slate-500">{authMe.tenant_slug}</span>
          )}
        </div>

        {isStatic ? (
          <p className="text-slate-400">
            Read-only demo with sample data.{' '}
            <a
              href="https://github.com/ajkw7/vanta-cip"
              className="text-slate-200 underline underline-offset-2 hover:text-slate-100"
            >
              Source on GitHub
            </a>
          </p>
        ) : (
          <div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
            <span title={`Alert stream: ${sseStatus}`} className="text-slate-400">
              <span className={`mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle ${stream.dot}`} />
              {stream.label}
            </span>
            {isReadonly && <span className="text-amber-300">Read-only</span>}
            {authMe && (
              <span className="hidden text-slate-400 sm:inline">
                {authMe.email ?? 'API key'} ({authMe.role})
              </span>
            )}
            {authMe?.role === 'admin' && (
              <button type="button" onClick={() => onOpenAuth('manage-keys')} className={LINK}>
                API keys
              </button>
            )}
            {authMe?.session && !getApiKey() && (
              <button type="button" onClick={() => onOpenAuth('account')} className={LINK}>
                Account
              </button>
            )}
            <button type="button" onClick={() => onOpenAuth('login')} className={LINK}>
              {signedIn ? 'Switch account' : 'Sign in'}
            </button>
            {signedIn && (
              <button type="button" onClick={onSignOut} className={LINK}>
                Sign out
              </button>
            )}
          </div>
        )}
      </div>
    </header>
  );
};
