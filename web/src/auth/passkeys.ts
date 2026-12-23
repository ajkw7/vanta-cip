import { apiClient } from '../api/client';
import type { AuthMeResponse, PasskeyDescriptor, PasskeyLoginRequest } from '../types';
import { confirmStepUp, withStepUp } from './stepUp';

export function toBase64Url(data: ArrayBuffer | Uint8Array): string {
  let binary = '';
  for (const byte of new Uint8Array(data)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function descriptors(list: PasskeyDescriptor[]): PublicKeyCredentialDescriptor[] {
  return list.map(({ type, id }) => ({ type, id: fromBase64Url(id) }));
}

function requirePasskeySupport(): void {
  if (globalThis.isSecureContext === false) {
    throw new Error('Passkeys need HTTPS. Open the dashboard with an https:// address.');
  }
  if (typeof PublicKeyCredential === 'undefined' || !navigator.credentials) {
    throw new Error('This browser does not support passkeys.');
  }
}

const BROWSER_ERRORS: Record<string, string> = {
  NotAllowedError: 'The passkey request was cancelled or timed out.',
  AbortError: 'The passkey request was cancelled or timed out.',
  InvalidStateError: 'This device already has a passkey for your account.',
  NotSupportedError: 'This device cannot create a kind of passkey that the server accepts.',
  SecurityError:
    'The passkeys of this server are for another address (see CIP_WEBAUTHN_RP_ID).',
};

/** Runs a browser dialog and puts its errors in plain words. */
async function askBrowser(dialog: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  let credential: Credential | null;
  try {
    credential = await dialog();
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    throw new Error(BROWSER_ERRORS[name] ?? 'The browser could not use a passkey.', { cause: err });
  }
  if (!credential) throw new Error(BROWSER_ERRORS.NotAllowedError);
  return credential as PublicKeyCredential;
}

async function askForPasskey(email?: string, tenantSlug?: string): Promise<PasskeyLoginRequest> {
  requirePasskeySupport();
  const start = await apiClient.startPasskeyLogin(email || undefined);
  const credential = await askBrowser(() =>
    navigator.credentials.get({
      publicKey: {
        challenge: fromBase64Url(start.challenge),
        rpId: start.rp_id,
        allowCredentials: descriptors(start.allow_credentials),
        timeout: start.timeout_ms,
        userVerification: 'preferred',
      },
    }),
  );
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    challenge_id: start.challenge_id,
    credential_id: toBase64Url(credential.rawId),
    client_data_json: toBase64Url(response.clientDataJSON),
    authenticator_data: toBase64Url(response.authenticatorData),
    signature: toBase64Url(response.signature),
    tenant_slug: tenantSlug || undefined,
  };
}

/** Without an email, the browser offers all passkeys it has for this site. */
export async function signInWithPasskey(email?: string, tenantSlug?: string): Promise<void> {
  await apiClient.finishPasskeyLogin(await askForPasskey(email, tenantSlug));
}

/** Answers the pending step-up request by signing `me` in again. */
export async function stepUpWithPasskey(me: AuthMeResponse): Promise<void> {
  await apiClient.stepUp(await askForPasskey(me.email ?? undefined, me.tenant_slug), me);
  confirmStepUp();
}

export async function addPasskey(label: string): Promise<void> {
  requirePasskeySupport();
  const start = await withStepUp(() => apiClient.startPasskeyRegistration());
  const credential = await askBrowser(() =>
    navigator.credentials.create({
      publicKey: {
        challenge: fromBase64Url(start.challenge),
        rp: start.rp,
        user: { ...start.user, id: fromBase64Url(start.user.id) },
        pubKeyCredParams: start.pub_key_cred_params,
        excludeCredentials: descriptors(start.exclude_credentials),
        timeout: start.timeout_ms,
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      },
    }),
  );
  const response = credential.response as AuthenticatorAttestationResponse;
  // Only the last request is repeated, or the device would create a second passkey.
  await withStepUp(() =>
    apiClient.finishPasskeyRegistration({
      challenge_id: start.challenge_id,
      client_data_json: toBase64Url(response.clientDataJSON),
      attestation_object: toBase64Url(response.attestationObject),
      label: label || undefined,
      transports: response.getTransports?.() ?? [],
    }),
  );
}
