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

const TOKEN_STORAGE_KEY = 'vanta_cip_auth_token';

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

export function setAuthToken(token: string | null): void {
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
    return request<AuthMeResponse>('/api/v1/auth/me');
  },

  async login(payload: LoginRequest): Promise<AuthResponse> {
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
    return request<OverviewResponse>('/api/v1/overview');
  },

  getCertificates(): Promise<CertificatesResponse> {
    return request<CertificatesResponse>('/api/v1/certificates');
  },

  getServices(): Promise<ServicesResponse> {
    return request<ServicesResponse>('/api/v1/services');
  },

  getAlerts(): Promise<AlertsResponse> {
    return request<AlertsResponse>('/api/v1/alerts');
  },

  acknowledgeAlert(id: string): Promise<AcknowledgeAlertResponse> {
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
    return request<TrustGraphResponse>('/api/v1/trust-graph');
  },

  getBlastRadius(algorithm: string): Promise<BlastRadiusResponse> {
    return request<BlastRadiusResponse>(
      `/api/v1/blast-radius?algorithm=${encodeURIComponent(algorithm)}`,
    );
  },

  getSchedules(): Promise<SchedulesResponse> {
    return request<SchedulesResponse>('/api/v1/schedules');
  },

  createSchedule(payload: CreateScheduleRequest): Promise<ScanSchedule> {
    return request<ScanSchedule>('/api/v1/schedules', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  deleteSchedule(id: string): Promise<void> {
    return request<void>(`/api/v1/schedules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  triggerTlsScan(payload: TriggerTlsScanRequest): Promise<TriggerTlsScanResponse> {
    return request<TriggerTlsScanResponse>('/api/v1/scans/tls', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  getScanJobs(): Promise<ScanJobsResponse> {
    return request<ScanJobsResponse>('/api/v1/scans/jobs');
  },

  getWebhooks(): Promise<WebhooksResponse> {
    return request<WebhooksResponse>('/api/v1/webhooks');
  },

  createWebhook(payload: CreateWebhookRequest): Promise<WebhookConfig> {
    return request<WebhookConfig>('/api/v1/webhooks', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  deleteWebhook(id: string): Promise<void> {
    return request<void>(`/api/v1/webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  getApiKeys(): Promise<ApiKeysResponse> {
    return request<ApiKeysResponse>('/api/v1/api-keys');
  },

  createApiKey(payload: CreateApiKeyRequest): Promise<CreateApiKeyResponse> {
    return request<CreateApiKeyResponse>('/api/v1/api-keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  deleteApiKey(id: string): Promise<void> {
    return request<void>(`/api/v1/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  async exportTwinJson(): Promise<Blob> {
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
