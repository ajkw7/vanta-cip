import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ApiKeyRow } from './AuthModal';

describe('ApiKeyRow', () => {
  const row = (revokedAt: string | null) =>
    renderToStaticMarkup(
      <ApiKeyRow
        apiKey={{
          id: 'id-1',
          name: 'ci',
          role: 'viewer',
          key_prefix: 'cip_0a1b2c3d',
          revoked_at: revokedAt,
        }}
        canRevoke
        onRevoke={() => {}}
      />,
    );

  it('tells revoked keys from active ones', () => {
    expect(row(null)).toContain('cip_0a1b2c3d…');
    expect(row(null)).toContain('title="Revoke API key"');
    expect(row(null)).not.toContain('revoked');
    expect(row('2026-01-02T03:04:05Z')).toContain('revoked 2026-01-02 03:04:05 UTC');
    expect(row('2026-01-02T03:04:05Z')).not.toContain('<button');
  });
});
