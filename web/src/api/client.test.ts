import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  apiClient,
  clearAuthToken,
  getAuthToken,
  getSessionId,
  setAuthToken,
  subscribeToSession,
} from './client';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('apiClient', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    clearAuthToken();
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearAuthToken();
  });

  it('fetches /api/v1/auth/me and attaches Bearer token when set', async () => {
    setAuthToken('tok_test_123');
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        tenant_id: 't1',
        tenant_slug: 'acme',
        email: 'sec@acme.io',
        role: 'admin',
        is_demo_readonly: false,
        public_demo_mode: false,
      }),
    );

    const me = await apiClient.getAuthMe();
    expect(me.tenant_slug).toBe('acme');
    expect(me.role).toBe('admin');

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/auth/me');
    const headers = new Headers(init?.headers);
    expect(headers.get('Authorization')).toBe('Bearer tok_test_123');
  });

  it('starts a new session on every sign-in and sign-out', () => {
    const seen: number[] = [];
    const unsubscribe = subscribeToSession(() => seen.push(getSessionId()));
    const start = getSessionId();

    setAuthToken('tenant_a');
    setAuthToken('tenant_a');
    setAuthToken('tenant_b');
    clearAuthToken();
    expect(seen).toEqual([start + 1, start + 2, start + 3]);

    unsubscribe();
    setAuthToken('tenant_c');
    expect(seen).toHaveLength(3);
  });

  it('stores token on login and sends JSON payload', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        token: 'jwt_abc',
        tenant_id: 't1',
        tenant_slug: 'acme',
        role: 'operator',
        email: 'op@acme.io',
      }),
    );

    const resp = await apiClient.login({
      email: 'op@acme.io',
      password: 'secret',
    });

    expect(resp.token).toBe('jwt_abc');
    expect(getAuthToken()).toBe('jwt_abc');

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/auth/login');
    expect(init?.method).toBe('POST');
    expect(init?.body).toBe(JSON.stringify({ email: 'op@acme.io', password: 'secret' }));
  });

  it('encodes blast-radius algorithm query parameter', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        algorithm: 'RSA/2048+SHA1',
        impacts: [{ kind: 'certificate', id: 'c1', label: 'api.acme.io' }],
      }),
    );

    const res = await apiClient.getBlastRadius('RSA/2048+SHA1');
    expect(res.impacts).toHaveLength(1);
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/v1/blast-radius?algorithm=RSA%2F2048%2BSHA1',
    );
  });

  it('posts alert acknowledge and TLS scan payloads', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse({ acknowledged: true }))
      .mockResolvedValueOnce(
        jsonResponse({ job_id: 'job_1', status: 'queued', scanned: 0 }),
      );

    const ack = await apiClient.acknowledgeAlert('alert/1');
    expect(ack.acknowledged).toBe(true);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/alerts/alert%2F1/acknowledge');
    expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');

    const scan = await apiClient.triggerTlsScan({
      targets: ['api.acme.io:443'],
      async: true,
    });
    expect(scan.job_id).toBe('job_1');
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/scans/tls');
  });

  it('throws ApiError with parsed server message on non-2xx responses', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ error: 'demo mode is read-only' }, 403),
    );

    await expect(
      apiClient.createSchedule({
        name: 'nightly',
        target_host: 'example.com',
        target_port: 443,
        interval_secs: 86400,
      }),
    ).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      message: 'demo mode is read-only',
    } satisfies Partial<ApiError>);
  });

  it('handles 204 No Content on delete operations', async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(apiClient.deleteWebhook('wh_1')).resolves.toBeUndefined();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/webhooks/wh_1');
    expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
  });
});
