import type {
  AcknowledgeAlertResponse,
  AlertsResponse,
  ApiKeysResponse,
  AuthMeResponse,
  AuthResponse,
  BlastRadiusResponse,
  CertificatesResponse,
  CreateApiKeyRequest,
  CreateApiKeyResponse,
  CreateScheduleRequest,
  CreateWebhookRequest,
  LoginRequest,
  OverviewResponse,
  RegisterRequest,
  ScanJobsResponse,
  ScanSchedule,
  SchedulesResponse,
  ServicesResponse,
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

const TOKEN_STORAGE_KEY = 'vanta_cip_auth_token';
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

let inMemoryToken: string | null = null;

export function getAuthToken(): string | null {
  if (inMemoryToken) return inMemoryToken;
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage.getItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage access errors in restricted contexts
  }
  return null;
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

export function setAuthToken(token: string | null): void {
  const changed = token !== getAuthToken();
  inMemoryToken = token;
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      if (token) {
        window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
      } else {
        window.localStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    }
  } catch {
    // Ignore storage access errors in restricted contexts
  }
  if (changed) {
    sessionId += 1;
    sessionListeners.forEach((listener) => listener());
  }
}

export function clearAuthToken(): void {
  setAuthToken(null);
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const token = getAuthToken();
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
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

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

export const apiClient = {
  getAuthMe(): Promise<AuthMeResponse> {
    if (isStaticDemoMode()) {
      return Promise.resolve(getDemoAuthMe());
    }
    return request<AuthMeResponse>('/api/v1/auth/me');
  },

  async login(payload: LoginRequest): Promise<AuthResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<AuthResponse>();
    }
    const resp = await request<AuthResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (resp.token) {
      setAuthToken(resp.token);
    }
    return resp;
  },

  async register(payload: RegisterRequest): Promise<AuthResponse> {
    if (isStaticDemoMode()) {
      return rejectStaticDemoReadOnly<AuthResponse>();
    }
    const resp = await request<AuthResponse>('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (resp.token) {
      setAuthToken(resp.token);
    }
    return resp;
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
    const token = getAuthToken();
    if (token) {
      return `/api/v1/alerts/stream?token=${encodeURIComponent(token)}`;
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
    const headers = new Headers();
    const token = getAuthToken();
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    const res = await fetch('/api/v1/export', { headers });
    if (!res.ok) {
      throw new ApiError(res.status, `Export failed with status ${res.status}`);
    }
    return res.blob();
  },
};
