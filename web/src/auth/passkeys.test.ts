import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, apiClient } from '../api/client';
import { addPasskey, fromBase64Url, signInWithPasskey, toBase64Url } from './passkeys';
import { confirmStepUp, isStepUpPending } from './stepUp';

const bytes = (...values: number[]) => Uint8Array.from(values).buffer;

function stubBrowser(credentials: Partial<CredentialsContainer>) {
  vi.stubGlobal('PublicKeyCredential', class {});
  vi.stubGlobal('navigator', { credentials });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('base64url', () => {
  it('round-trips all lengths and byte values', () => {
    for (const length of [0, 1, 2, 3, 4, 32, 256, 70_000]) {
      const data = Uint8Array.from({ length }, (_, i) => (i * 7 + 251) % 256);
      const text = toBase64Url(data);
      expect(text).toMatch(/^[A-Za-z0-9_-]*$/);
      expect(fromBase64Url(text).join()).toBe(data.join());
    }
    expect(toBase64Url(bytes(0xfb, 0xff))).toBe('-_8');
    expect([...fromBase64Url('-_8=')]).toEqual([0xfb, 0xff]);
  });
});

describe('signInWithPasskey', () => {
  const start = {
    challenge_id: 'ch',
    challenge: '-_8',
    rp_id: 'cip.test',
    allow_credentials: [{ type: 'public-key' as const, id: 'AQI' }],
    timeout_ms: 60_000,
  };

  it('passes the challenge to the browser and its answer to the server', async () => {
    const get = vi.fn().mockResolvedValue({
      rawId: bytes(1, 2),
      response: {
        clientDataJSON: bytes(3),
        authenticatorData: bytes(4),
        signature: bytes(0xfb, 0xff),
      },
    });
    stubBrowser({ get });
    const begin = vi.spyOn(apiClient, 'startPasskeyLogin').mockResolvedValue(start);
    const finish = vi.spyOn(apiClient, 'finishPasskeyLogin').mockResolvedValue({} as never);

    await signInWithPasskey('', 'acme');
    expect(begin).toHaveBeenCalledWith(undefined);
    const { publicKey } = get.mock.calls[0][0];
    expect([...publicKey.challenge]).toEqual([0xfb, 0xff]);
    expect([...publicKey.allowCredentials[0].id]).toEqual([1, 2]);
    expect(publicKey.rpId).toBe('cip.test');
    expect(finish).toHaveBeenCalledExactlyOnceWith({
      challenge_id: 'ch',
      credential_id: 'AQI',
      client_data_json: 'Aw',
      authenticator_data: 'BA',
      signature: '-_8',
      tenant_slug: 'acme',
    });
  });

  it('explains a cancellation and missing support', async () => {
    const begin = vi.spyOn(apiClient, 'startPasskeyLogin').mockResolvedValue(start);
    vi.stubGlobal('navigator', {});
    await expect(signInWithPasskey()).rejects.toThrow('does not support passkeys');
    expect(begin).not.toHaveBeenCalled();

    stubBrowser({ get: vi.fn().mockRejectedValue(new DOMException('', 'NotAllowedError')) });
    await expect(signInWithPasskey()).rejects.toThrow('cancelled');

    vi.stubGlobal('isSecureContext', false);
    await expect(signInWithPasskey()).rejects.toThrow('HTTPS');
  });
});

describe('addPasskey', () => {
  it('asks the device only once when the server wants a step-up at the end', async () => {
    const create = vi.fn().mockResolvedValue({
      rawId: bytes(1),
      response: { clientDataJSON: bytes(3), attestationObject: bytes(4), getTransports: () => ['usb'] },
    });
    stubBrowser({ create });
    vi.spyOn(apiClient, 'startPasskeyRegistration').mockResolvedValue({
      challenge_id: 'ch',
      challenge: 'AQ',
      rp: { id: 'cip.test', name: 'Vanta CIP' },
      user: { id: 'Ag', name: 'a@acme.io', displayName: 'a@acme.io' },
      pub_key_cred_params: [{ type: 'public-key', alg: -7 }],
      exclude_credentials: [],
      timeout_ms: 60_000,
    });
    const finish = vi
      .spyOn(apiClient, 'finishPasskeyRegistration')
      .mockRejectedValueOnce(new ApiError(403, 'step up', { code: 'step_up_required' }))
      .mockResolvedValueOnce();

    const added = addPasskey('Laptop');
    await vi.waitFor(() => expect(isStepUpPending()).toBe(true));
    confirmStepUp();
    await added;
    expect(create).toHaveBeenCalledTimes(1);
    expect([...create.mock.calls[0][0].publicKey.user.id]).toEqual([2]);
    expect(finish).toHaveBeenCalledTimes(2);
    expect(finish).toHaveBeenLastCalledWith({
      challenge_id: 'ch',
      client_data_json: 'Aw',
      attestation_object: 'BA',
      label: 'Laptop',
      transports: ['usb'],
    });
  });
});
