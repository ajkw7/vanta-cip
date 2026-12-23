import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { Certificate } from '../types';
import { CertificatesTab, certificateMatches } from './CertificatesTab';

const ca: Certificate = {
  id: '1',
  subject: 'CN=Root CA',
  issuer: 'CN=Root CA',
  key_algorithm: null,
  key_bits: null,
  signature_algorithm: 'ecdsa-with-SHA256',
  not_before: '2025-01-01T00:00:00Z',
  not_after: '2030-01-01T00:00:00Z',
  risk_score: null,
  compliant: true,
  post_quantum: false,
  violations: [],
  service_label: null,
  last_seen_at: '2026-01-01T00:00:00Z',
};

describe('CertificatesTab', () => {
  it('searches certificates without a service or key details', () => {
    expect(certificateMatches(ca, 'api')).toBe(false);
    expect(certificateMatches(ca, 'root')).toBe(true);
    expect(certificateMatches(ca, 'sha256')).toBe(true);
    expect(certificateMatches({ ...ca, service_label: 'API:443' }, 'api')).toBe(true);
  });

  it('shows missing values as a dash', () => {
    const html = renderToStaticMarkup(
      <CertificatesTab certificates={[ca]} loading={false} onRefresh={() => {}} />,
    );
    expect(html).toContain('CN=Root CA');
    expect(html).not.toContain('null');
  });
});
