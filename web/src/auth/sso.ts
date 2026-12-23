import { apiClient } from '../api/client';
import type { SsoCallbackRequest, SsoStartResponse } from '../types';
import { withStepUp } from './stepUp';

export interface Notice {
  kind: 'info' | 'success' | 'error';
  text: string;
}

export type SsoReturn = SsoCallbackRequest | { error: string };

/** Sends the browser to the login provider. */
export function goToProvider(
  start: SsoStartResponse,
  location: Pick<Location, 'assign'> = window.location,
): void {
  const url = URL.canParse(start.authorization_url) ? new URL(start.authorization_url) : null;
  if (url?.protocol !== 'https:' && url?.protocol !== 'http:') {
    throw new Error('The server sent an invalid address for the login provider.');
  }
  location.assign(url.href);
}

/**
 * Takes what the login provider added to the address, and removes it from the
 * address bar and the history. Any path will do, as CIP_OIDC_REDIRECT_URI sets it.
 */
export function takeSsoReturn(
  location: Pick<Location, 'search'>,
  history: Pick<History, 'replaceState'>,
  base: string,
): SsoReturn | null {
  const params = new URLSearchParams(location.search);
  const error = params.get('error');
  const code = params.get('code');
  const state = params.get('state');
  if (!error && !(code && state)) return null;
  history.replaceState(null, '', base);
  return error ? { error } : { code: code!, state: state! };
}

// Anyone can make a link with an error in it, so its description is not shown.
function describeProviderError(error: string): string {
  if (error === 'access_denied') {
    return 'The login provider refused access, or you cancelled there.';
  }
  const code = /^[a-z_]{1,40}$/.test(error) ? ` (${error})` : '';
  return `The login provider reported an error${code}. Try again.`;
}

/** Call this once per return, outside of React: the server accepts a code only once. */
export async function finishSso(result: SsoReturn): Promise<Notice> {
  if ('error' in result) {
    return { kind: 'error', text: describeProviderError(result.error) };
  }
  try {
    const done = await withStepUp(() => apiClient.finishSso(result));
    const text =
      'linked' in done
        ? `Linked the SSO identity${done.email ? ` ${done.email}` : ''}. You can now sign in with it.`
        : `Signed in to ${done.tenant_slug} as ${done.email}.`;
    return { kind: 'success', text };
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'unknown error';
    return { kind: 'error', text: `SSO did not work: ${reason}` };
  }
}
