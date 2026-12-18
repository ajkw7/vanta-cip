import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  Plus,
  ShieldAlert,
  Trash2,
  UserPlus,
  X,
} from 'lucide-react';
import { apiClient, setAuthToken } from '../api/client';
import type { ApiKeyItem, AuthMeResponse, UserRole } from '../types';
import { formatDateTime } from '../utils/format';

export type AuthModalTab = 'login' | 'register' | 'apikey' | 'manage-keys';

interface AuthModalProps {
  isOpen: boolean;
  initialTab: AuthModalTab;
  authMe: AuthMeResponse | null;
  onClose: () => void;
  onAuthenticated: () => Promise<void> | void;
}

export const AuthModal: React.FC<AuthModalProps> = ({
  isOpen,
  initialTab,
  authMe,
  onClose,
  onAuthenticated,
}) => {
  const [tab, setTab] = useState<AuthModalTab>(initialTab);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Login state
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');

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

  const loadApiKeys = async () => {
    setLoadingKeys(true);
    setError(null);
    try {
      const resp = await apiClient.getApiKeys();
      setApiKeys(resp.api_keys ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load API keys');
    } finally {
      setLoadingKeys(false);
    }
  };

  useEffect(() => {
    if (isOpen && tab === 'manage-keys') {
      void loadApiKeys();
    }
  }, [isOpen, tab]);

  if (!isOpen) return null;

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiClient.login({ email: loginEmail.trim(), password: loginPassword });
      await onAuthenticated();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  };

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
      await onAuthenticated();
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
      setAuthToken(rawApiKey.trim());
      await onAuthenticated();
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
      const resp = await apiClient.createApiKey({
        name: newKeyName.trim(),
        role: newKeyRole,
      });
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
      await apiClient.deleteApiKey(id);
      setApiKeys((prev) => prev.filter((k) => k.id !== id));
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
            <h2 className="text-sm font-semibold tracking-wide text-slate-100 uppercase">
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
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  Password
                </label>
                <input
                  type="password"
                  required
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  placeholder="••••••••••••"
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
                Provide a VANTA-CIP API key or JWT Bearer token. It will be stored in{' '}
                <code className="text-cyan-300">localStorage</code> and sent on all{' '}
                <code className="text-cyan-300">/api/v1/*</code> requests.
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
                  <label className="mb-1 block text-[11px] font-medium text-slate-400">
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
                  <label className="mb-1 block text-[11px] font-medium text-slate-400">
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
                  <span>Active Tenant API Keys ({apiKeys.length})</span>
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
                      <div
                        key={k.id}
                        className="flex items-center justify-between gap-3 px-3 py-2.5 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-medium text-slate-200">{k.name}</span>
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                              {k.role}
                            </span>
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                            {k.prefix ? `${k.prefix}…` : k.id}
                            {k.created_at ? ` · created ${formatDateTime(k.created_at)}` : ''}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleDeleteApiKey(k.id)}
                          disabled={authMe?.role !== 'admin'}
                          title="Revoke API key"
                          className="rounded p-1.5 text-slate-400 transition hover:bg-rose-500/15 hover:text-rose-300 disabled:opacity-40"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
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
