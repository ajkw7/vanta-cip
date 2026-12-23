import React, { useCallback, useEffect, useState } from 'react';
import { Check, Copy, Trash2 } from 'lucide-react';
import { apiClient } from '../api/client';
import { addPasskey } from '../auth/passkeys';
import { goToProvider } from '../auth/sso';
import { withStepUp } from '../auth/stepUp';
import type {
  AuthMeResponse,
  AuthProvidersResponse,
  PasskeyItem,
  RecoveryCodeStatus,
  UserSession,
} from '../types';
import { formatDateTime } from '../utils/format';

const METHODS: Record<UserSession['method'], string> = {
  password: 'a password',
  oidc: 'SSO',
  passkey: 'a passkey',
  recovery_code: 'a recovery code',
};

const BUTTON =
  'rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 transition hover:bg-slate-800 disabled:opacity-50';

interface PasskeyRowProps {
  passkey: PasskeyItem;
  disabled: boolean;
  onDelete: (id: string) => void;
}

export const PasskeyRow: React.FC<PasskeyRowProps> = ({ passkey: p, disabled, onDelete }) => (
  <div className="flex items-center justify-between gap-3 px-3 py-2.5 text-xs">
    <div className="min-w-0">
      <div className="truncate font-medium text-slate-200">{p.label}</div>
      <div className="mt-0.5 text-slate-500">
        added {formatDateTime(p.created_at)} ·{' '}
        {p.last_used_at ? `last used ${formatDateTime(p.last_used_at)}` : 'never used'}
      </div>
    </div>
    <button
      type="button"
      onClick={() => onDelete(p.id)}
      disabled={disabled}
      title="Delete passkey"
      className="rounded p-1.5 text-slate-400 transition hover:bg-rose-500/15 hover:text-rose-300 disabled:opacity-40"
    >
      <Trash2 className="h-3.5 w-3.5" />
    </button>
  </div>
);

interface AccountTabProps {
  authMe: AuthMeResponse;
  session: UserSession;
  providers: AuthProvidersResponse | null;
  onError: (message: string | null) => void;
  onSignedOut: () => void;
}

export const AccountTab: React.FC<AccountTabProps> = ({
  authMe,
  session,
  providers,
  onError,
  onSignedOut,
}) => {
  const [passkeys, setPasskeys] = useState<PasskeyItem[] | null>(null);
  const [label, setLabel] = useState('');
  const [recoveryStatus, setRecoveryStatus] = useState<RecoveryCodeStatus | null>(null);
  const [newCodes, setNewCodes] = useState<string[] | null>(null);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadPasskeys = useCallback(async () => {
    try {
      setPasskeys((await apiClient.getPasskeys()).passkeys);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to load passkeys');
    }
  }, [onError]);

  const loadRecoveryStatus = useCallback(async () => {
    try {
      setRecoveryStatus(await apiClient.getRecoveryCodeStatus());
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to load recovery codes');
    }
  }, [onError]);

  useEffect(() => {
    void loadPasskeys();
    void loadRecoveryStatus();
  }, [loadPasskeys, loadRecoveryStatus]);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    onError(null);
    try {
      await action();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'That did not work');
    } finally {
      setBusy(false);
    }
  };

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await addPasskey(label.trim());
      setLabel('');
      await loadPasskeys();
    });
  };

  const handleDelete = (id: string) =>
    void run(async () => {
      await withStepUp(() => apiClient.deletePasskey(id));
      await loadPasskeys();
    });

  const handleLink = () =>
    void run(async () => goToProvider(await withStepUp(() => apiClient.startSsoLink())));

  const handleGenerateCodes = () =>
    void run(async () => {
      const generated = await withStepUp(() => apiClient.generateRecoveryCodes());
      setNewCodes(generated.codes);
      setCopiedCodes(false);
      setRecoveryStatus({
        total: generated.total,
        remaining: generated.remaining,
        created_at: generated.created_at,
      });
    });

  const handleCopyCodes = async () => {
    if (!newCodes) return;
    await navigator.clipboard.writeText(newCodes.join('\n'));
    setCopiedCodes(true);
    setTimeout(() => setCopiedCodes(false), 2000);
  };

  const handleSignOutEverywhere = () =>
    void run(async () => {
      await apiClient.logout(true);
      onSignedOut();
    });

  return (
    <div className="space-y-5 text-xs">
      <p className="text-slate-400">
        <span className="text-slate-200">{authMe.email}</span> in {authMe.tenant_slug}, signed in
        with {METHODS[session.method]} on {formatDateTime(session.authenticated_at)}.
      </p>

      {(providers?.passkey_enabled || Boolean(passkeys?.length)) && (
        <section className="space-y-2">
          <h3 className="font-medium text-slate-300">Passkeys</h3>
          {passkeys === null ? (
            <p className="text-slate-500">Loading passkeys...</p>
          ) : passkeys.length === 0 ? (
            <p className="text-slate-500">You have no passkeys yet.</p>
          ) : (
            <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/50">
              {passkeys.map((p) => (
                <PasskeyRow key={p.id} passkey={p} disabled={busy} onDelete={handleDelete} />
              ))}
            </div>
          )}
          {providers?.passkey_enabled && (
            <form onSubmit={handleAdd} className="flex gap-2">
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                aria-label="Name of the new passkey"
                placeholder="Name, such as Work laptop"
                className="min-w-0 flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <button type="submit" disabled={busy} className={BUTTON}>
                Add passkey
              </button>
            </form>
          )}
        </section>
      )}

      {providers?.oidc_enabled && (
        <section className="space-y-2">
          <h3 className="font-medium text-slate-300">Single sign-on</h3>
          <p className="text-slate-500">
            Link an identity of your login provider to sign in to this account with it.
          </p>
          <button type="button" onClick={handleLink} disabled={busy} className={BUTTON}>
            Link SSO identity
          </button>
        </section>
      )}

      <section className="space-y-2">
        <h3 className="font-medium text-slate-300">Recovery codes</h3>
        {recoveryStatus === null ? (
          <p className="text-slate-500">Loading recovery codes...</p>
        ) : recoveryStatus.total === 0 ? (
          <p className="text-slate-500">
            You have no recovery codes yet. Generate one-time codes in case you lose a passkey.
          </p>
        ) : (
          <p className="text-slate-500">
            {recoveryStatus.remaining} of {recoveryStatus.total} unused
            {recoveryStatus.created_at
              ? ` · generated ${formatDateTime(recoveryStatus.created_at)}`
              : ''}
            .
          </p>
        )}
        <button type="button" onClick={handleGenerateCodes} disabled={busy} className={BUTTON}>
          {recoveryStatus && recoveryStatus.total > 0
            ? 'Replace recovery codes'
            : 'Generate recovery codes'}
        </button>
        {newCodes && (
          <div className="space-y-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-emerald-300">
                Save these codes now — each works once and will not be shown again:
              </span>
              <button
                type="button"
                onClick={() => void handleCopyCodes()}
                className="flex shrink-0 items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/20 px-2 py-1 text-emerald-200 hover:bg-emerald-500/30"
              >
                {copiedCodes ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedCodes ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <div className="grid grid-cols-2 gap-1.5 font-mono text-emerald-200">
              {newCodes.map((code) => (
                <code key={code} className="rounded bg-slate-950 px-2 py-1 text-center">
                  {code}
                </code>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="space-y-2">
        <h3 className="font-medium text-slate-300">Sessions</h3>
        <p className="text-slate-500">
          Ends all your sessions, on all devices and in all tenants, including this one.
        </p>
        <button type="button" onClick={handleSignOutEverywhere} disabled={busy} className={BUTTON}>
          Sign out everywhere
        </button>
      </section>
    </div>
  );
};
