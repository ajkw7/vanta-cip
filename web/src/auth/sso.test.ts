import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, apiClient } from '../api/client';
import { finishSso, goToProvider, takeSsoReturn } from './sso';
import { confirmStepUp, isStepUpPending } from './stepUp';

const signedIn = {
  tenant_id: 't1',
  tenant_slug: 'acme',
  role: 'viewer' as const,
  email: 'a@acme.io',
  tenants: [],
};

/** An address bar that `replaceState` changes. */
function page(search: string) {
  const location = { search };
  const replaceState = vi.fn((_state: unknown, _title: string, url?: string | URL | null) => {
    location.search = new URL(String(url), 'https://cip.test').search;
  });
  return { location, replaceState, take: () => takeSsoReturn(location, { replaceState }, '/cip/') };
}

describe('takeSsoReturn', () => {
  it('gives the code once and removes it from the address', () => {
    const { take, replaceState } = page('?code=c%2B1&state=s&iss=x');
    expect(take()).toEqual({ code: 'c+1', state: 's' });
    expect(replaceState).toHaveBeenCalledExactlyOnceWith(null, '', '/cip/');
    expect(take()).toBeNull();
  });

  it('takes errors and leaves other addresses alone', () => {
    expect(page('?error=access_denied&state=s').take()).toEqual({ error: 'access_denied' });
    const other = page('?code=c');
    expect(other.take()).toBeNull();
    expect(other.replaceState).not.toHaveBeenCalled();
  });
});

describe('finishSso', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('posts the code once and tells logins from links', async () => {
    const post = vi.spyOn(apiClient, 'finishSso').mockResolvedValueOnce(signedIn);
    expect(await finishSso({ code: 'c', state: 's' })).toEqual({
      kind: 'success',
      text: 'Signed in to acme as a@acme.io.',
    });
    expect(post).toHaveBeenCalledExactlyOnceWith({ code: 'c', state: 's' });

    post.mockResolvedValueOnce({ linked: true, issuer: 'https://idp.test', email: null });
    expect((await finishSso({ code: 'c', state: 's' })).text).toContain('Linked the SSO identity');
  });

  it('reports failures without posting provider errors or showing their text', async () => {
    const post = vi.spyOn(apiClient, 'finishSso');
    const cancelled = await finishSso({ error: 'access_denied' });
    expect(cancelled.kind).toBe('error');
    expect((await finishSso({ error: 'server_error' })).text).toContain('(server_error)');
    expect((await finishSso({ error: 'Call 555-1234 now' })).text).not.toContain('555');
    expect(post).not.toHaveBeenCalled();

    post.mockRejectedValueOnce(new ApiError(409, 'already linked'));
    expect(await finishSso({ code: 'c', state: 's' })).toEqual({
      kind: 'error',
      text: 'SSO did not work: already linked',
    });
  });

  it('repeats the callback once after a step-up', async () => {
    const post = vi
      .spyOn(apiClient, 'finishSso')
      .mockRejectedValueOnce(new ApiError(403, 'step up', { code: 'step_up_required' }))
      .mockResolvedValueOnce({ linked: true, issuer: 'https://idp.test', email: 'a@acme.io' });
    const result = finishSso({ code: 'c', state: 's' });
    await vi.waitFor(() => expect(isStepUpPending()).toBe(true));
    confirmStepUp();
    expect((await result).kind).toBe('success');
    expect(post).toHaveBeenCalledTimes(2);
  });
});

describe('goToProvider', () => {
  it('opens only http(s) addresses', () => {
    const assign = vi.fn();
    goToProvider({ authorization_url: 'https://idp.test/auth?x=1', state: 's' }, { assign });
    expect(assign).toHaveBeenCalledExactlyOnceWith('https://idp.test/auth?x=1');
    for (const url of ['javascript:alert(1)', 'data:text/html,x', '/auth', '']) {
      expect(() => goToProvider({ authorization_url: url, state: 's' }, { assign })).toThrow();
    }
    expect(assign).toHaveBeenCalledTimes(1);
  });
});
