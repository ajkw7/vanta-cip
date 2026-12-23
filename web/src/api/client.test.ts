import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  apiClient,
  getApiKey,
  getSessionId,
  setApiKey,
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
    setApiKey(null);
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setApiKey(null);
  });

  it('fetches /api/v1/auth/me and attaches a pasted API key', async () => {
    setApiKey('tok_test_123');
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
    expect(headers.get('X-CIP-Session')).toBe('cookie');
    expect(apiClient.getAlertsStreamUrl()).toBe('/api/v1/alerts/stream?token=tok_test_123');
  });

  it('starts a new session on every sign-in and sign-out', () => {
    const seen: number[] = [];
    const unsubscribe = subscribeToSession(() => seen.push(getSessionId()));
    const start = getSessionId();

    setApiKey('tenant_a');
    setApiKey('tenant_a');
    setApiKey('tenant_b');
    setApiKey(null);
    expect(seen).toEqual([start + 1, start + 2, start + 3]);

    unsubscribe();
    setApiKey('tenant_c');
    expect(seen).toHaveLength(3);
  });

  const me = {
    tenant_id: 't1',
    tenant_slug: 'acme',
    email: 'op@acme.io',
    role: 'operator' as const,
    is_demo_readonly: false,
    public_demo_mode: false,
    session: { method: 'password' as const, authenticated_at: '2026-01-02T03:04:05Z' },
  };
  const signedIn = { tenant_id: 't1', tenant_slug: 'acme', role: 'operator', email: 'op@acme.io' };
  const assertion = {
    challenge_id: 'c',
    credential_id: 'id',
    client_data_json: 'cd',
    authenticator_data: 'ad',
    signature: 's',
  };

  it('signs in with the cookie alone, which replaces a pasted key', async () => {
    setApiKey('cip_pasted');
    const before = getSessionId();
    // Even if a server sent a token, nothing may keep it.
    fetchMock
      .mockResolvedValueOnce(jsonResponse({ ...signedIn, token: 'jwt_abc' }))
      .mockResolvedValueOnce(jsonResponse(me));

    await apiClient.login({ email: 'op@acme.io', password: 'secret' });

    expect(getApiKey()).toBeNull();
    expect(getSessionId()).toBe(before + 1);
    expect(apiClient.getAlertsStreamUrl()).toBe('/api/v1/alerts/stream');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/auth/login');
    expect(init?.method).toBe('POST');
    expect(init?.body).toBe(JSON.stringify({ email: 'op@acme.io', password: 'secret' }));
    for (const [, sent] of fetchMock.mock.calls) {
      const headers = new Headers(sent?.headers);
      expect(headers.get('X-CIP-Session')).toBe('cookie');
      expect(headers.has('Authorization')).toBe(false);
    }
  });

  it('says so when the browser dropped the session cookie', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(signedIn))
      .mockResolvedValueOnce(jsonResponse({ error: 'missing credentials' }, 401));
    await expect(apiClient.login({ email: 'a', password: 'b' })).rejects.toThrow(/HTTPS/);
  });

  it('removes the token of older versions and stores nothing', async () => {
    const stored = new Map([['vanta_cip_auth_token', 'old']]);
    const setItem = vi.fn();
    const removeItem = (key: string) => stored.delete(key);
    vi.stubGlobal('window', { localStorage: { setItem, removeItem } });
    vi.resetModules();
    const fresh = await import('./client');
    expect(stored.size).toBe(0);
    expect(fresh.getApiKey()).toBeNull();

    fetchMock
      .mockResolvedValueOnce(jsonResponse({ ...signedIn, token: 'jwt_abc' }))
      .mockResolvedValueOnce(jsonResponse(me));
    await fresh.apiClient.login({ email: 'op@acme.io', password: 'secret' });
    fresh.setApiKey('cip_pasted');
    expect(setItem).not.toHaveBeenCalled();
  });

  it('signs out only once the server has', async () => {
    setApiKey('cip_pasted');
    const before = getSessionId();
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: 'database is down' }, 500));
    await expect(apiClient.logout()).rejects.toThrow('database is down');
    expect(getSessionId()).toBe(before);
    expect(getApiKey()).toBe('cip_pasted');

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await apiClient.logout();
    expect(getSessionId()).toBe(before + 1);
    expect(getApiKey()).toBeNull();
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/auth/logout');
  });

  it('does not claim to have signed out everywhere without a session', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ ...me, session: null }));
    await expect(apiClient.logout(true)).rejects.toThrow(/already ended/);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    fetchMock
      .mockResolvedValueOnce(jsonResponse(me))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    await apiClient.logout(true);
    expect(fetchMock.mock.calls[2][0]).toBe('/api/v1/auth/logout?everywhere=true');
  });

  it('keeps the views when the same account steps up, and only then', async () => {
    const before = getSessionId();
    fetchMock.mockResolvedValueOnce(jsonResponse(signedIn));
    await apiClient.stepUp(assertion, me);
    expect(getSessionId()).toBe(before);

    for (const other of [{ email: 'b@acme.io' }, { tenant_id: 't2' }]) {
      const current = getSessionId();
      fetchMock.mockResolvedValueOnce(jsonResponse({ ...signedIn, ...other }));
      await expect(apiClient.stepUp(assertion, me)).rejects.toThrow(/belongs to/);
      expect(getSessionId()).toBe(current + 1);
    }
  });

  it('ignores a recheck that a sign-in overlaps', async () => {
    let answer: (response: Response) => void = () => {};
    fetchMock.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
    const recheck = apiClient.recheckAuthMe();
    fetchMock.mockResolvedValueOnce(jsonResponse(signedIn));
    await apiClient.stepUp(assertion, me);
    answer(jsonResponse({ error: 'session ended' }, 401));
    expect(await recheck).toBeUndefined();

    fetchMock.mockResolvedValueOnce(jsonResponse({ error: 'session ended' }, 401));
    expect(await apiClient.recheckAuthMe()).toBeNull();
    fetchMock.mockRejectedValueOnce(new TypeError('offline'));
    expect(await apiClient.recheckAuthMe()).toBeUndefined();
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

  it('calls recovery code endpoints for status, generation, and login', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ total: 10, remaining: 9, created_at: '2026-01-02T03:04:05Z' }),
    );
    const status = await apiClient.getRecoveryCodeStatus();
    expect(status.remaining).toBe(9);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/recovery-codes');

    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          codes: ['ABCD-EFGH-JKLM-NPQR'],
          total: 1,
          remaining: 1,
          created_at: '2026-01-02T03:04:05Z',
        },
        201,
      ),
    );
    const generated = await apiClient.generateRecoveryCodes();
    expect(generated.codes).toEqual(['ABCD-EFGH-JKLM-NPQR']);
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/auth/recovery-codes');
    expect(fetchMock.mock.calls[1][1]?.method).toBe('POST');

    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        tenant_id: 't1',
        tenant_slug: 'acme',
        role: 'admin',
        email: 'a@acme.io',
        tenants: [{ tenant_id: 't1', tenant_slug: 'acme', role: 'admin' }],
      }),
    );
    await apiClient.loginWithRecoveryCode({
      email: 'a@acme.io',
      code: 'ABCD-EFGH-JKLM-NPQR',
    });
    expect(fetchMock.mock.calls[2][0]).toBe('/api/v1/auth/recovery/login');
    expect(fetchMock.mock.calls[2][1]?.method).toBe('POST');
  });
});
