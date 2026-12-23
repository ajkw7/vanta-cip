import React, { useState } from 'react';
import { apiClient } from '../api/client';
import { stepUpWithPasskey } from '../auth/passkeys';
import { cancelStepUp, confirmStepUp } from '../auth/stepUp';
import type { AuthMeResponse } from '../types';

/** Shown on top of the form whose action the server refused, which stays as it is. */
export const StepUpDialog: React.FC<{ authMe: AuthMeResponse | null }> = ({ authMe }) => {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [useRecovery, setUseRecovery] = useState(false);
  const [code, setCode] = useState('');

  const handleConfirm = async () => {
    if (!authMe) return;
    setBusy(true);
    setError(null);
    try {
      await stepUpWithPasskey(authMe);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey sign-in failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRecoveryConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authMe?.email) return;
    setBusy(true);
    setError(null);
    try {
      await apiClient.stepUpWithRecoveryCode(
        {
          email: authMe.email,
          code: code.trim(),
          tenant_slug: authMe.tenant_slug,
        },
        authMe,
      );
      setCode('');
      confirmStepUp();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery code verification failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-950/80 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="step-up-title"
        className="w-full max-w-sm space-y-3 rounded-xl border border-slate-700 bg-slate-900 p-5"
      >
        <h2 id="step-up-title" className="text-sm font-semibold text-slate-100">
          {useRecovery ? 'Confirm with a recovery code' : 'Confirm with a passkey'}
        </h2>
        <p className="text-xs text-slate-400">
          {useRecovery
            ? 'Enter one of your unused recovery codes. It can only be used once.'
            : 'This change needs a passkey sign-in from the last few minutes.'}
        </p>
        {error && <p className="text-xs text-rose-300">{error}</p>}
        {useRecovery ? (
          <form onSubmit={(e) => void handleRecoveryConfirm(e)} className="space-y-3">
            <input
              type="text"
              required
              autoFocus
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="XXXX-XXXX-XXXX-XXXX"
              aria-label="Recovery code"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => {
                  setUseRecovery(false);
                  setError(null);
                }}
                disabled={busy}
                className="text-xs text-cyan-400 hover:underline disabled:opacity-50"
              >
                Use passkey
              </button>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => cancelStepUp()}
                  disabled={busy}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy || !authMe?.email}
                  className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  {busy ? 'Verifying...' : 'Confirm'}
                </button>
              </div>
            </div>
          </form>
        ) : (
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => {
                setUseRecovery(true);
                setError(null);
              }}
              disabled={busy}
              className="text-xs text-cyan-400 hover:underline disabled:opacity-50"
            >
              Use a recovery code
            </button>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => cancelStepUp()}
                disabled={busy}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                autoFocus
                onClick={() => void handleConfirm()}
                disabled={busy || !authMe}
                className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
              >
                {busy ? 'Waiting for passkey...' : 'Use passkey'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
