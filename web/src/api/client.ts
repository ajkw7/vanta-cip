import type {
  AcknowledgeAlertResponse,
  AlertsResponse,
  ApiKeysResponse,
  AuthMeResponse,
  AuthProvidersResponse,
  AuthResponse,
  BlastRadiusResponse,
  CertificatesResponse,
  CreateApiKeyRequest,
  CreateApiKeyResponse,
  CreateScheduleRequest,
  CreateWebhookRequest,
  GenerateRecoveryCodesResponse,
  LoginRequest,
  OverviewResponse,
  PasskeyLoginChallenge,
  PasskeyLoginRequest,
  PasskeyRegistrationChallenge,
  PasskeyRegistrationRequest,
  PasskeysResponse,
  RecoveryCodeStatus,
  RecoveryLoginRequest,
  RegisterRequest,
  ScanJobsResponse,
  ScanSchedule,
  SchedulesResponse,
  ServicesResponse,
  SsoCallbackRequest,
  SsoLinkResponse,
  SsoStartResponse,
  TriggerTlsScanRequest,
  TriggerTlsScanResponse,
  TrustGraphResponse,
  WebhookConfig,
  WebhooksResponse,
} from '../types';
import {
  getDemoAlerts,
  getDemoApiKeys,
  getDemoAuthMe,
  getDemoBlastRadius,
  getDemoCertificates,
  getDemoExportPayload,
  getDemoOverview,
  getDemoScanJobs,
  getDemoSchedules,
  getDemoServices,
  getDemoTrustGraph,
  getDemoWebhooks,
} from './demoData';

const STATIC_DEMO_READONLY_MESSAGE =
  'Static demo is read-only. Run cip-api locally or on Fly.io to execute live scans.';

export function isStaticDemoMode(): boolean {
  return import.meta.env.VITE_STATIC_DEMO === 'true';
}

function rejectStaticDemoReadOnly<T>(): Promise<T> {
  return Promise.reject(new ApiError(403, STATIC_DEMO_READONLY_MESSAGE));
}

export class ApiError extends Error {
  readonly status: number;
  readonly body: unknown;

  constructor(status: number, message: string, body?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

// Older versions kept the session token here.
try {
  if (typeof window !== 'undefined') {
    window.localStorage.removeItem('vanta_cip_auth_token');
  }
} catch {
  // Ignore storage access errors in restricted contexts
}

/** A pasted API key. User sessions are in a cookie that scripts cannot read. */
let apiKey: string | null = null;

export function getApiKey(): string | null {
  return apiKey;
}

// Counts sign-ins and sign-outs, so views can drop the previous session's data.
let sessionId = 0;
const sessionListeners = new Set<() => void>();

export function getSessionId(): number {
  return sessionId;
}

export function subscribeToSession(listener: () => void): () => void {
  sessionListeners.add(listener);
  return () => {
    sessionListeners.delete(listener);
  };
}

export function startNewSession(): void {
  sessionId += 1;
  sessionListeners.forEach((listener) => listener());
}

export function setApiKey(key: string | null): void {
  if (key === apiKey) return;
  apiKey = key;
  startNewSession();
}

/** Whether both answers of auth/me are about the same user in the same tenant. */
export function isSameAccount(a: AuthMeResponse | null, b: AuthMeResponse | null): boolean {
  if (!a || !b) return a === b;
  return (
    a.tenant_id === b.tenant_id &&
    a.email === b.email &&
    a.is_demo_readonly === b.is_demo_readonly
  );
}

/** Sends a request, with the pasted API key unless `withApiKey` is false. */
async function send(path: string, init: RequestInit = {}, withApiKey = true): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set('X-CIP-Session', 'cookie');
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (apiKey && withApiKey) {
    headers.set('Authorization', `Bearer ${apiKey}`);
  }

  const res = await fetch(path, {
    ...init,
    headers,
  });

  if (!res.ok) {
    let body: unknown = null;
    let message = `Request failed with status ${res.status}`;
    try {
      const text = await res.text();
      if (text) {
        try {
          body = JSON.parse(text);
          if (
            typeof body === 'object' &&
            body !== null &&
            'error' in body &&
            typeof (body as { error: unknown }).error === 'string'
          ) {
            message = (body as { error: string }).error;
          } else if (
            typeof body === 'object' &&
            body !== null &&
            'message' in body &&
            typeof (body as { message: unknown }).message === 'string'
          ) {
            message = (body as { message: string }).message;
          } else {
            message = text;
          }
        } catch {
          body = text;
          message = text;
        }
      }
    } catch {
      // ignore body parse failure
    }
    throw new ApiError(res.status, message, body);
  }
  return res;
}

async function request<T>(path: string, init: RequestInit = {}, withApiKey = true): Promise<T> {
  const res = await send(path, init, withApiKey);

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

function post<T>(path: string, payload?: unknown, withApiKey = true): Promise<T> {
  const body = payload === undefined ? undefined : JSON.stringify(payload);
  return request<T>(path, { method: 'POST', body }, withApiKey);
}

// While a sign-in replaces the cookie, auth/me may answer for the ended session.
let signInsStarted = 0;
let signInsRunning = 0;

async function duringSignIn<T>(run: () => Promise<T>): Promise<T> {
  signInsStarted += 1;
  signInsRunning += 1;
  try {
    return await run();
  } finally {
    signInsRunning -= 1;
  }
}

/** Switches the page to the session that the server has just put in the cookie. */
async function adoptCookieSession(): Promise<void> {
  apiKey = null;
  let kept = true;
  try {
    kept = Boolean((await request<AuthMeResponse>('/api/v1/auth/me')).session);
  } catch (err) {
    kept = !(err instanceof ApiError && err.status === 401);
  }
  startNewSession();
  if (!kept) {
    throw new Error(
      'The browser did not keep the session cookie. Open the dashboard over HTTPS, or set CIP_DEV_MODE=true for local use.',
    );
  }
}

function signIn(path: string, payload: unknown): Promise<AuthResponse> {
  if (isStaticDemoMode()) {
    return rejectStaticDemoReadOnly<AuthResponse>();
  }
  return duringSignIn(async () => {
    const resp = await post<AuthResponse>(path, payload, false);
    await adoptCookieSession();
    return resp;
  });
}

export const apiClient = {
  getAuthMe(): Promise<AuthMeResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve(getDemoAuthMe());
    }
    return request<AuthMeResponse>('/api/v1/auth/me');
  },

  /** auth/me again: null if signed out, undefined if there is no reliable answer. */
  async recheckAuthMe(): Promise<AuthMeResponse | null | undefined> {
    if (signInsRunning > 0) return undefined;
    const before = signInsStarted;
    let me: AuthMeResponse | null;
    try {
      me = await apiClient.getAuthMe();
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) return undefined;
      me = null;
    }
    return signInsStarted === before ? me : undefined;
  },

  getAuthProviders(): Promise<AuthProvidersResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({
        password_enabled: false,
        oidc_enabled: false,
        passkey_enabled: false,
      });
    }
    return request<AuthProvidersResponse>('/api/v1/auth/providers');
  },

  login(payload: LoginRequest): Promise<AuthResponse> {
    return signIn('/api/v1/auth/login', payload);
  },

  register(payload: RegisterRequest): Promise<AuthResponse> {
    return signIn('/api/v1/auth/register', payload);
  },

  /** Ends the session on the server. The page stays signed in if that fails. */
  async logout(everywhere = false): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    if (everywhere) {
      // Without a session, the server would end nothing and still answer 204.
      const me = await request<AuthMeResponse>('/api/v1/auth/me', {}, false);
      if (!me.session) {
        throw new Error('Your session has already ended. Sign in again to end the others.');
      }
    }
    await post<void>(`/api/v1/auth/logout${everywhere ? '?everywhere=true' : ''}`, undefined, false);
    apiKey = null;
    startNewSession();
  },

  startSso(tenantSlug?: string): Promise<SsoStartResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<SsoStartResponse>();
    }
    const query = tenantSlug ? `?tenant_slug=${encodeURIComponent(tenantSlug)}` : '';
    return request<SsoStartResponse>(`/api/v1/auth/oidc/start${query}`);
  },

  startSsoLink(): Promise<SsoStartResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<SsoStartResponse>();
    }
    return post<SsoStartResponse>('/api/v1/auth/oidc/link/start');
  },

  finishSso(payload: SsoCallbackRequest): Promise<AuthResponse | SsoLinkResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<AuthResponse | SsoLinkResponse>();
    }
    return duringSignIn(async () => {
      const resp = await post<AuthResponse | SsoLinkResponse>(
        '/api/v1/auth/oidc/callback',
        payload,
        false,
      );
      if (!('linked' in resp)) await adoptCookieSession();
      return resp;
    });
  },

  startPasskeyLogin(email?: string): Promise<PasskeyLoginChallenge> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<PasskeyLoginChallenge>();
    }
    return post<PasskeyLoginChallenge>('/api/v1/auth/passkey/login/start', { email });
  },

  finishPasskeyLogin(payload: PasskeyLoginRequest): Promise<AuthResponse> {
    return signIn('/api/v1/auth/passkey/login/finish', payload);
  },

  /**
   * Signs `me` in again with a passkey. Views keep their data, unless the passkey
   * turns out to belong to someone else.
   */
  stepUp(payload: PasskeyLoginRequest, me: AuthMeResponse): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    return duringSignIn(async () => {
      const resp = await post<AuthResponse>('/api/v1/auth/passkey/login/finish', payload, false);
      apiKey = null;
      if (resp.tenant_id !== me.tenant_id || resp.email !== me.email) {
        startNewSession();
        throw new Error(`That passkey belongs to ${resp.email}, who is now signed in.`);
      }
    });
  },

  getPasskeys(): Promise<PasskeysResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ passkeys: [] });
    }
    return request<PasskeysResponse>('/api/v1/auth/passkeys');
  },

  startPasskeyRegistration(): Promise<PasskeyRegistrationChallenge> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<PasskeyRegistrationChallenge>();
    }
    return post<PasskeyRegistrationChallenge>('/api/v1/auth/passkey/register/start');
  },

  finishPasskeyRegistration(payload: PasskeyRegistrationRequest): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    return post<void>('/api/v1/auth/passkey/register/finish', payload);
  },

  deletePasskey(id: string): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    return request<void>(`/api/v1/auth/passkeys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  getRecoveryCodeStatus(): Promise<RecoveryCodeStatus> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ total: 0, remaining: 0, created_at: null });
    }
    return request<RecoveryCodeStatus>('/api/v1/auth/recovery-codes');
  },

  generateRecoveryCodes(): Promise<GenerateRecoveryCodesResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<GenerateRecoveryCodesResponse>();
    }
    return post<GenerateRecoveryCodesResponse>('/api/v1/auth/recovery-codes');
  },

  loginWithRecoveryCode(payload: RecoveryLoginRequest): Promise<AuthResponse> {
    return signIn('/api/v1/auth/recovery/login', payload);
  },

  /**
   * Signs `me` in again with a one-time recovery code. Views keep their data,
   * unless the code turns out to belong to someone else.
   */
  stepUpWithRecoveryCode(payload: RecoveryLoginRequest, me: AuthMeResponse): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    return duringSignIn(async () => {
      const resp = await post<AuthResponse>('/api/v1/auth/recovery/login', payload, false);
      apiKey = null;
      if (resp.tenant_id !== me.tenant_id || resp.email !== me.email) {
        startNewSession();
        throw new Error(`That recovery code belongs to ${resp.email}, who is now signed in.`);
      }
    });
  },

  getOverview(): Promise<OverviewResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve(getDemoOverview());
    }
    return request<OverviewResponse>('/api/v1/overview');
  },

  getCertificates(): Promise<CertificatesResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ certificates: getDemoCertificates() });
    }
    return request<CertificatesResponse>('/api/v1/certificates');
  },

  getServices(): Promise<ServicesResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ services: getDemoServices() });
    }
    return request<ServicesResponse>('/api/v1/services');
  },

  getAlerts(): Promise<AlertsResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ alerts: getDemoAlerts() });
    }
    return request<AlertsResponse>('/api/v1/alerts');
  },

  acknowledgeAlert(id: string): Promise<AcknowledgeAlertResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<AcknowledgeAlertResponse>();
    }
    return request<AcknowledgeAlertResponse>(
      `/api/v1/alerts/${encodeURIComponent(id)}/acknowledge`,
      { method: 'POST' },
    );
  },

  getAlertsStreamUrl(): string {
    if (apiKey) {
      return `/api/v1/alerts/stream?token=${encodeURIComponent(apiKey)}`;
    }
    return '/api/v1/alerts/stream';
  },

  getTrustGraph(): Promise<TrustGraphResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve(getDemoTrustGraph());
    }
    return request<TrustGraphResponse>('/api/v1/trust-graph');
  },

  getBlastRadius(algorithm: string): Promise<BlastRadiusResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve(getDemoBlastRadius(algorithm));
    }
    return request<BlastRadiusResponse>(
      `/api/v1/blast-radius?algorithm=${encodeURIComponent(algorithm)}`,
    );
  },

  getSchedules(): Promise<SchedulesResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ schedules: getDemoSchedules() });
    }
    return request<SchedulesResponse>('/api/v1/schedules');
  },

  createSchedule(payload: CreateScheduleRequest): Promise<ScanSchedule> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<ScanSchedule>();
    }
    return request<ScanSchedule>('/api/v1/schedules', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  deleteSchedule(id: string): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    return request<void>(`/api/v1/schedules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  triggerTlsScan(payload: TriggerTlsScanRequest): Promise<TriggerTlsScanResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<TriggerTlsScanResponse>();
    }
    return request<TriggerTlsScanResponse>('/api/v1/scans/tls', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  getScanJobs(): Promise<ScanJobsResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ jobs: getDemoScanJobs() });
    }
    return request<ScanJobsResponse>('/api/v1/scans/jobs');
  },

  getWebhooks(): Promise<WebhooksResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ webhooks: getDemoWebhooks() });
    }
    return request<WebhooksResponse>('/api/v1/webhooks');
  },

  createWebhook(payload: CreateWebhookRequest): Promise<WebhookConfig> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<WebhookConfig>();
    }
    return request<WebhookConfig>('/api/v1/webhooks', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  deleteWebhook(id: string): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    return request<void>(`/api/v1/webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  getApiKeys(): Promise<ApiKeysResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve({ api_keys: getDemoApiKeys() });
    }
    return request<ApiKeysResponse>('/api/v1/api-keys');
  },

  createApiKey(payload: CreateApiKeyRequest): Promise<CreateApiKeyResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<CreateApiKeyResponse>();
    }
    return request<CreateApiKeyResponse>('/api/v1/api-keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  deleteApiKey(id: string): Promise<void> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<void>();
    }
    return request<void>(`/api/v1/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  async exportTwinJson(): Promise<Blob> {
    if (isStaticDemoMode()) {
      return new Blob([getDemoExportPayload()], { type: 'application/json' });
    }
    const res = await send('/api/v1/export');
    return res.blob();
  },
};
