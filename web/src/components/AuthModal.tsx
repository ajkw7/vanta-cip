import React, { useEffect, useState } from 'react';
import { Check, Copy, KeyRound, Plus, ShieldAlert, Trash2, UserPlus, X } from 'lucide-react';
import { apiClient, getApiKey, getSessionId, setApiKey } from '../api/client';
import { signInWithPasskey } from '../auth/passkeys';
import { goToProvider } from '../auth/sso';
import { withStepUp } from '../auth/stepUp';
import type { ApiKeyItem, AuthMeResponse, AuthProvidersResponse, UserRole } from '../types';
import { formatDateTime } from '../utils/format';
import { AccountTab } from './AccountTab';

export type AuthModalTab = 'login' | 'register' | 'apikey' | 'manage-keys' | 'account';

interface AuthModalProps {
  isOpen: boolean;
  initialTab: AuthModalTab;
  authMe: AuthMeResponse | null;
  /** Changes when another account signs in. */
  session: number;
  onClose: () => void;
}

interface ApiKeyRowProps {
  apiKey: ApiKeyItem;
  canRevoke: boolean;
  onRevoke: (id: string) => void;
}

export const ApiKeyRow: React.FC<ApiKeyRowProps> = ({ apiKey: k, canRevoke, onRevoke }) => (
  <div className="flex items-center justify-between gap-3 px-3 py-2.5 text-xs">
    <div className="min-w-0">
      <div className="flex items-center gap-2">
        <span
          className={`font-medium ${k.revoked_at ? 'text-slate-500 line-through' : 'text-slate-200'}`}
        >
          {k.name}
        </span>
        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-xs text-cyan-300">
          {k.role}
        </span>
        {k.revoked_at && (
          <span className="shrink-0 text-slate-500">
            revoked
          </span>
        )}
      </div>
      <div className="mt-0.5 text-xs text-slate-500">
        {k.key_prefix}…
        {k.created_at ? ` · created ${formatDateTime(k.created_at)}` : ''}
        {k.revoked_at ? ` · revoked ${formatDateTime(k.revoked_at)}` : ''}
      </div>
    </div>
    {!k.revoked_at && (
      <button
        type="button"
        onClick={() => onRevoke(k.id)}
        disabled={!canRevoke}
        title="Revoke API key"
        className="rounded p-1.5 text-slate-400 transition hover:bg-rose-500/15 hover:text-rose-300 disabled:opacity-40"
      >
        <Trash2 className="h-3.5 w-3.5" />
      </button>
    )}
  </div>
);

export const AuthModal: React.FC<AuthModalProps> = ({
  isOpen,
  initialTab,
  authMe,
  session,
  onClose,
}) => {
  const [tab, setTab] = useState<AuthModalTab>(initialTab);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<AuthProvidersResponse | null>(null);

  // Login state
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginTenant, setLoginTenant] = useState('');
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [recoveryCode, setRecoveryCode] = useState('');

  // Register state
  const [tenantName, setTenantName] = useState('');
  const [tenantSlug, setTenantSlug] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regPassword, setRegPassword] = useState('');

  // Bearer / API Key paste state
  const [rawApiKey, setRawApiKey] = useState('');

  // Admin API Keys drawer state
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [loadingKeys, setLoadingKeys] = useState(false);
  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyRole, setNewKeyRole] = useState<UserRole>('operator');
  const [createdSecret, setCreatedSecret] = useState<string | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setTab(initialTab);
      setError(null);
      setCreatedSecret(null);
    }
  }, [isOpen, initialTab]);

  useEffect(() => {
    if (!isOpen) return;
    apiClient.getAuthProviders().then(setProviders, () => {
      // Offer only the password form
    });
  }, [isOpen]);

  const loadApiKeys = async () => {
    const startedIn = getSessionId();
    setLoadingKeys(true);
    setError(null);
    try {
      const resp = await apiClient.getApiKeys();
      if (getSessionId() === startedIn) setApiKeys(resp.api_keys ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load API keys');
    } finally {
      setLoadingKeys(false);
    }
  };

  useEffect(() => {
    setApiKeys([]);
    if (isOpen && tab === 'manage-keys') {
      void loadApiKeys();
    }
  }, [isOpen, tab, session]);

  useEffect(() => {
    setCreatedSecret(null);
  }, [session]);

  if (!isOpen) return null;

  const userSession = getApiKey() ? null : authMe?.session;

  const runSignIn = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    void runSignIn(async () => {
      if (useRecoveryCode) {
        await apiClient.loginWithRecoveryCode({
          email: loginEmail.trim(),
          code: recoveryCode.trim(),
          tenant_slug: loginTenant.trim() || undefined,
        });
        setRecoveryCode('');
      } else {
        await apiClient.login({
          email: loginEmail.trim(),
          password: loginPassword,
          tenant_slug: loginTenant.trim() || undefined,
        });
        setLoginPassword('');
      }
      onClose();
    });
  };

  const handlePasskeyLogin = () =>
    void runSignIn(async () => {
      await signInWithPasskey(loginEmail.trim(), loginTenant.trim());
      setLoginPassword('');
      onClose();
    });

  const handleSsoLogin = () =>
    void runSignIn(async () => goToProvider(await apiClient.startSso(loginTenant.trim())));

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiClient.register({
        tenant_name: tenantName.trim(),
        tenant_slug: tenantSlug.trim(),
        display_name: displayName.trim(),
        email: regEmail.trim(),
        password: regPassword,
      });
      setRegPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handleUseApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawApiKey.trim()) {
      setError('Please enter an API key or Bearer token.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setApiKey(rawApiKey.trim());
      setRawApiKey('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to authenticate with key');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyName.trim()) return;
    setBusy(true);
    setError(null);
    setCreatedSecret(null);
    try {
      const payload = { name: newKeyName.trim(), role: newKeyRole };
      const resp = await withStepUp(() => apiClient.createApiKey(payload));
      const secret = resp.token ?? resp.secret ?? resp.key ?? null;
      if (secret) {
        setCreatedSecret(secret);
      }
      setNewKeyName('');
      await loadApiKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create API key');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteApiKey = async (id: string) => {
    setError(null);
    try {
      await withStepUp(() => apiClient.deleteApiKey(id));
      await loadApiKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke API key');
    }
  };

  const copySecret = async () => {
    if (!createdSecret) return;
    try {
      await navigator.clipboard.writeText(createdSecret);
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 2000);
    } catch {
      // ignore clipboard failures
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-xl overflow-hidden rounded-xl border border-slate-800 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100 ">
              Authentication &amp; Access Control
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Modal Tabs */}
        <div className="flex border-b border-slate-800 bg-slate-950/50 px-5 pt-2">
          {(
            [
              ...(userSession ? [{ id: 'account', label: 'Account' } as const] : []),
              { id: 'login', label: 'Sign In' },
              { id: 'register', label: 'Register Tenant' },
              { id: 'apikey', label: 'Use API Key' },
              { id: 'manage-keys', label: 'Admin API Keys' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setTab(item.id);
                setError(null);
              }}
              className={`border-b-2 px-3 py-2 text-xs font-medium transition ${
                tab === item.id
                  ? 'border-cyan-400 text-cyan-300'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="max-h-[75vh] overflow-y-auto p-5">
          {error && (
            <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {tab === 'account' &&
            (authMe && userSession ? (
              <AccountTab
                key={session}
                authMe={authMe}
                session={userSession}
                providers={providers}
                onError={setError}
                onSignedOut={onClose}
              />
            ) : (
              <p className="text-xs text-slate-400">You are not signed in.</p>
            ))}

          {tab === 'login' && (
            <form onSubmit={handleLogin} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  Email
                </label>
                <input
                  type="email"
                  required
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  placeholder="secops@acme.io"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label className="block text-xs font-medium text-slate-300">
                    {useRecoveryCode ? 'Recovery code' : 'Password'}
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      setUseRecoveryCode((prev) => !prev);
                      setError(null);
                    }}
                    className="text-xs text-cyan-400 hover:underline"
                  >
                    {useRecoveryCode ? 'Use password instead' : 'Use a recovery code'}
                  </button>
                </div>
                {useRecoveryCode ? (
                  <input
                    type="text"
                    required
                    value={recoveryCode}
                    onChange={(e) => setRecoveryCode(e.target.value)}
                    placeholder="XXXX-XXXX-XXXX-XXXX"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                ) : (
                  <input
                    type="password"
                    required
                    value={loginPassword}
                    onChange={(e) => setLoginPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                )}
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  Tenant slug (optional, if you belong to several)
                </label>
                <input
                  type="text"
                  value={loginTenant}
                  onChange={(e) => setLoginTenant(e.target.value)}
                  placeholder="acme-sec"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
              >
                {busy ? 'Signing in...' : 'Sign In'}
              </button>
              {(providers?.oidc_enabled || providers?.passkey_enabled) && (
                <div className="flex gap-2">
                  {providers.oidc_enabled && (
                    <button
                      type="button"
                      onClick={handleSsoLogin}
                      disabled={busy}
                      className="flex-1 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
                    >
                      Sign in with SSO
                    </button>
                  )}
                  {providers.passkey_enabled && (
                    <button
                      type="button"
                      onClick={handlePasskeyLogin}
                      disabled={busy}
                      className="flex-1 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
                    >
                      Sign in with a passkey
                    </button>
                  )}
                </div>
              )}
            </form>
          )}

          {tab === 'register' && (
            <form onSubmit={handleRegister} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    Tenant Name
                  </label>
                  <input
                    type="text"
                    required
                    value={tenantName}
                    onChange={(e) => setTenantName(e.target.value)}
                    placeholder="Acme Security"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    Tenant Slug
                  </label>
                  <input
                    type="text"
                    required
                    value={tenantSlug}
                    onChange={(e) => setTenantSlug(e.target.value)}
                    placeholder="acme-sec"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  Display Name
                </label>
                <input
                  type="text"
                  required
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Alice Vance"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    Admin Email
                  </label>
                  <input
                    type="email"
                    required
                    value={regEmail}
                    onChange={(e) => setRegEmail(e.target.value)}
                    placeholder="alice@acme.io"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    Password
                  </label>
                  <input
                    type="password"
                    required
                    value={regPassword}
                    onChange={(e) => setRegPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
              >
                <UserPlus className="h-4 w-4" />
                <span>{busy ? 'Creating Tenant...' : 'Create Tenant & Sign In'}</span>
              </button>
            </form>
          )}

          {tab === 'apikey' && (
            <form onSubmit={handleUseApiKey} className="space-y-3.5">
              <p className="text-xs text-slate-400">
                Provide a VANTA-CIP API key or JWT Bearer token. It is kept only in this page's
                memory, so you have to enter it again after a reload.
              </p>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  API Key / Bearer Token
                </label>
                <input
                  type="password"
                  required
                  value={rawApiKey}
                  onChange={(e) => setRawApiKey(e.target.value)}
                  placeholder="vcip_live_..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
              >
                {busy ? 'Verifying...' : 'Apply API Key'}
              </button>
            </form>
          )}

          {tab === 'manage-keys' && (
            <div className="space-y-4">
              {authMe?.role !== 'admin' && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                  Current role is <span className="font-mono font-semibold">{authMe?.role ?? 'unknown'}</span>.
                  Admin role is required to create or revoke API keys.
                </div>
              )}

              <form
                onSubmit={handleCreateApiKey}
                className="flex flex-wrap items-end gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3"
              >
                <div className="min-w-[160px] flex-1">
                  <label className="mb-1 block text-xs font-medium text-slate-400">
                    Key Name
                  </label>
                  <input
                    type="text"
                    required
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    placeholder="ci-scanner-bot"
                    className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-400">
                    Role
                  </label>
                  <select
                    value={newKeyRole}
                    onChange={(e) => setNewKeyRole(e.target.value as UserRole)}
                    className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="viewer">viewer</option>
                    <option value="operator">operator</option>
                    <option value="admin">admin</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={busy || authMe?.role !== 'admin'}
                  className="flex items-center gap-1 rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-40"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>Issue Key</span>
                </button>
              </form>

              {createdSecret && (
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3">
                  <div className="mb-1 text-xs font-semibold text-emerald-300">
                    New API Key Issued (copy now — shown once):
                  </div>
                  <div className="flex items-center gap-2">
                    <code className="flex-1 overflow-x-auto rounded bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-emerald-200">
                      {createdSecret}
                    </code>
                    <button
                      type="button"
                      onClick={copySecret}
                      className="rounded border border-emerald-500/40 bg-emerald-500/20 p-1.5 text-emerald-200 hover:bg-emerald-500/30"
                    >
                      {copiedSecret ? (
                        <Check className="h-4 w-4" />
                      ) : (
                        <Copy className="h-4 w-4" />
                      )}
                    </button>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>Active Tenant API Keys ({apiKeys.filter((k) => !k.revoked_at).length})</span>
                  <button
                    type="button"
                    onClick={loadApiKeys}
                    className="text-cyan-400 hover:underline"
                  >
                    Refresh
                  </button>
                </div>

                {loadingKeys ? (
                  <div className="py-6 text-center text-xs text-slate-500">
                    Loading API keys...
                  </div>
                ) : apiKeys.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-slate-800 py-6 text-center text-xs text-slate-500">
                    No API keys found for this tenant.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/50">
                    {apiKeys.map((k) => (
                      <ApiKeyRow
                        key={k.id}
                        apiKey={k}
                        canRevoke={authMe?.role === 'admin'}
                        onRevoke={handleDeleteApiKey}
                      />
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
