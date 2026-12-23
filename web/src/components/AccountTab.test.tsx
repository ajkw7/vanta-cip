import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AccountTab } from './AccountTab';

describe('AccountTab', () => {
  const session = { method: 'oidc' as const, authenticated_at: '2026-01-02T03:04:05Z' };
  const tab = (enabled: boolean) =>
    renderToStaticMarkup(
      <AccountTab
        authMe={{
          tenant_id: 't1',
          tenant_slug: 'acme',
          email: 'a@acme.io',
          role: 'viewer',
          is_demo_readonly: false,
          public_demo_mode: false,
          session,
        }}
        session={session}
        providers={{ password_enabled: true, oidc_enabled: enabled, passkey_enabled: enabled }}
        onError={() => {}}
        onSignedOut={() => {}}
      />,
    );

  it('offers only what the server has enabled', () => {
    expect(tab(true)).toContain('with SSO on 2026-01-02 03:04:05 UTC');
    expect(tab(true)).toContain('Add passkey');
    expect(tab(true)).toContain('Link SSO identity');
    expect(tab(false)).not.toContain('Add passkey');
    expect(tab(false)).not.toContain('Link SSO identity');
    expect(tab(false)).toContain('Recovery codes');
    expect(tab(false)).toContain('Generate recovery codes');
    expect(tab(false)).toContain('Sign out everywhere');
  });

  it('describes sessions started with a recovery code', () => {
    const recoverySession = {
      method: 'recovery_code' as const,
      authenticated_at: '2026-01-02T03:04:05Z',
    };
    const html = renderToStaticMarkup(
      <AccountTab
        authMe={{
          tenant_id: 't1',
          tenant_slug: 'acme',
          email: 'a@acme.io',
          role: 'viewer',
          is_demo_readonly: false,
          public_demo_mode: false,
          session: recoverySession,
        }}
        session={recoverySession}
        providers={{ password_enabled: true, oidc_enabled: false, passkey_enabled: false }}
        onError={() => {}}
        onSignedOut={() => {}}
      />,
    );
    expect(html).toContain('with a recovery code on 2026-01-02 03:04:05 UTC');
  });
});
