import type {
  AlertItem,
  AlertStreamEvent,
  ApiKeyItem,
  AuthMeResponse,
  BlastRadiusImpact,
  BlastRadiusResponse,
  Certificate,
  OverviewResponse,
  ScanJob,
  ScanSchedule,
  ServiceEndpoint,
  TrustGraphEdge,
  TrustGraphResponse,
  WebhookConfig,
} from '../types';

const DEMO_TENANT_ID = '00000000-0000-4000-8000-00000000de01';
const DEMO_TENANT_SLUG = 'demo';

export const DEMO_AUTH_ME: AuthMeResponse = {
  tenant_id: DEMO_TENANT_ID,
  tenant_slug: DEMO_TENANT_SLUG,
  email: 'viewer@demo.vanta-cip.local',
  role: 'viewer',
  is_demo_readonly: true,
  public_demo_mode: true,
  session: null,
};

const DEMO_CERTIFICATES: Certificate[] = [
  {
    id: 'cert-root-ca-01',
    subject: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'ECDSA',
    key_bits: 384,
    signature_algorithm: 'ecdsa-with-SHA384',
    not_before: '2022-01-15T00:00:00Z',
    not_after: '2037-01-15T00:00:00Z',
    risk_score: 5,
    compliant: true,
    post_quantum: false,
    violations: [],
    service_label: null,
    last_seen_at: '2026-12-26T12:40:00Z',
  },
  {
    id: 'cert-pqc-ca-01',
    subject: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'ML-DSA-65',
    key_bits: 1952,
    signature_algorithm: 'ML-DSA-65',
    not_before: '2025-06-01T00:00:00Z',
    not_after: '2032-06-01T00:00:00Z',
    risk_score: 0,
    compliant: true,
    post_quantum: true,
    violations: [],
    service_label: null,
    last_seen_at: '2026-12-26T12:45:00Z',
  },
  {
    id: 'cert-pqc-gw-01',
    subject: 'CN=pqc-gateway.demo.vanta-cip.io',
    issuer: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'ML-DSA-65',
    key_bits: 1952,
    signature_algorithm: 'ML-DSA-65',
    not_before: '2026-03-10T00:00:00Z',
    not_after: '2027-09-10T00:00:00Z',
    risk_score: 4,
    compliant: true,
    post_quantum: true,
    violations: [],
    service_label: 'pqc-gateway.demo.vanta-cip.io:443',
    last_seen_at: '2026-12-26T12:55:00Z',
  },
  {
    id: 'cert-vault-pqc-02',
    subject: 'CN=vault-kem.internal.vanta-cip.io',
    issuer: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'ML-DSA-65',
    key_bits: 1952,
    signature_algorithm: 'ML-DSA-65',
    not_before: '2026-08-01T00:00:00Z',
    not_after: '2027-11-30T00:00:00Z',
    risk_score: 6,
    compliant: true,
    post_quantum: true,
    violations: [],
    service_label: 'vault-kem.internal.vanta-cip.io:8200',
    last_seen_at: '2026-12-26T12:52:00Z',
  },
  {
    id: 'cert-api-ecdsa-01',
    subject: 'CN=api.demo.vanta-cip.io',
    issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'ECDSA',
    key_bits: 256,
    signature_algorithm: 'ecdsa-with-SHA256',
    not_before: '2026-01-10T00:00:00Z',
    not_after: '2027-04-10T00:00:00Z',
    risk_score: 18,
    compliant: true,
    post_quantum: false,
    violations: [],
    service_label: 'api.demo.vanta-cip.io:443',
    last_seen_at: '2026-12-26T12:58:00Z',
  },
  {
    id: 'cert-auth-ecdsa-02',
    subject: 'CN=auth.demo.vanta-cip.io',
    issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'ECDSA',
    key_bits: 256,
    signature_algorithm: 'ecdsa-with-SHA256',
    not_before: '2026-02-15T00:00:00Z',
    not_after: '2027-05-15T00:00:00Z',
    risk_score: 22,
    compliant: true,
    post_quantum: false,
    violations: [],
    service_label: 'auth.demo.vanta-cip.io:443',
    last_seen_at: '2026-12-26T12:57:00Z',
  },
  {
    id: 'cert-checkout-rsa-01',
    subject: 'CN=checkout.demo.vanta-cip.io',
    issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'RSA',
    key_bits: 2048,
    signature_algorithm: 'sha256WithRSAEncryption',
    not_before: '2026-01-05T00:00:00Z',
    not_after: '2027-01-05T00:00:00Z',
    risk_score: 74,
    compliant: false,
    post_quantum: false,
    violations: ['EXPIRING_WITHIN_14_DAYS', 'QUANTUM_VULNERABLE_KEY'],
    service_label: 'checkout.demo.vanta-cip.io:443',
    last_seen_at: '2026-12-26T12:56:00Z',
  },
  {
    id: 'cert-legacy-sha1-01',
    subject: 'CN=legacy-billing.internal.vanta-cip.io',
    issuer: 'CN=Vanta Legacy RSA Sub-CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'RSA',
    key_bits: 2048,
    signature_algorithm: 'sha1WithRSAEncryption',
    not_before: '2021-05-20T00:00:00Z',
    not_after: '2027-02-20T00:00:00Z',
    risk_score: 94,
    compliant: false,
    post_quantum: false,
    violations: ['WEAK_SIGNATURE_SHA1', 'DEPRECATED_CIPHER_PATH', 'QUANTUM_VULNERABLE_KEY'],
    service_label: 'legacy-billing.internal.vanta-cip.io:8443',
    last_seen_at: '2026-12-26T12:50:00Z',
  },
  {
    id: 'cert-rsa-4096-01',
    subject: 'CN=partners.demo.vanta-cip.io',
    issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'RSA',
    key_bits: 4096,
    signature_algorithm: 'sha384WithRSAEncryption',
    not_before: '2025-11-01T00:00:00Z',
    not_after: '2027-11-01T00:00:00Z',
    risk_score: 34,
    compliant: true,
    post_quantum: false,
    violations: [],
    service_label: 'partners.demo.vanta-cip.io:443',
    last_seen_at: '2026-12-26T12:51:00Z',
  },
  {
    id: 'cert-edge-expired-01',
    subject: 'CN=staging-metrics.internal.vanta-cip.io',
    issuer: 'CN=Vanta Legacy RSA Sub-CA, O=Vanta Demo Corp, C=US',
    key_algorithm: 'RSA',
    key_bits: 1024,
    signature_algorithm: 'sha1WithRSAEncryption',
    not_before: '2020-01-01T00:00:00Z',
    not_after: '2026-12-10T00:00:00Z',
    risk_score: 98,
    compliant: false,
    post_quantum: false,
    violations: ['EXPIRED_CERTIFICATE', 'WEAK_KEY_UNDER_2048', 'WEAK_SIGNATURE_SHA1'],
    service_label: 'staging-metrics.internal.vanta-cip.io:9090',
    last_seen_at: '2026-12-26T12:48:00Z',
  },
];

const DEMO_SERVICES: ServiceEndpoint[] = [
  {
    id: 'svc-pqc-gw',
    label: 'pqc-gateway.demo.vanta-cip.io:443',
    host: 'pqc-gateway.demo.vanta-cip.io',
    port: 443,
    protocol: 'https',
    protocol_version: 'TLS 1.3',
    cipher_suite: 'TLS_AES_256_GCM_SHA384 (X25519MLKEM768)',
    certificate_validation: 'trusted',
    risk_score: 4,
    compliant: true,
    violations: [],
    last_scanned_at: '2026-12-26T12:55:00Z',
  },
  {
    id: 'svc-vault-kem',
    label: 'vault-kem.internal.vanta-cip.io:8200',
    host: 'vault-kem.internal.vanta-cip.io',
    port: 8200,
    protocol: 'https',
    protocol_version: 'TLS 1.3',
    cipher_suite: 'TLS_AES_256_GCM_SHA384 (X25519MLKEM768)',
    certificate_validation: 'trusted',
    risk_score: 6,
    compliant: true,
    violations: [],
    last_scanned_at: '2026-12-26T12:52:00Z',
  },
  {
    id: 'svc-api',
    label: 'api.demo.vanta-cip.io:443',
    host: 'api.demo.vanta-cip.io',
    port: 443,
    protocol: 'https',
    protocol_version: 'TLS 1.3',
    cipher_suite: 'TLS_AES_128_GCM_SHA256',
    certificate_validation: 'trusted',
    risk_score: 18,
    compliant: true,
    violations: [],
    last_scanned_at: '2026-12-26T12:58:00Z',
  },
  {
    id: 'svc-auth',
    label: 'auth.demo.vanta-cip.io:443',
    host: 'auth.demo.vanta-cip.io',
    port: 443,
    protocol: 'https',
    protocol_version: 'TLS 1.3',
    cipher_suite: 'TLS_CHACHA20_POLY1305_SHA256',
    certificate_validation: 'trusted',
    risk_score: 22,
    compliant: true,
    violations: [],
    last_scanned_at: '2026-12-26T12:57:00Z',
  },
  {
    id: 'svc-checkout',
    label: 'checkout.demo.vanta-cip.io:443',
    host: 'checkout.demo.vanta-cip.io',
    port: 443,
    protocol: 'https',
    protocol_version: 'TLS 1.2',
    cipher_suite: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    certificate_validation: 'trusted',
    risk_score: 74,
    compliant: false,
    violations: ['EXPIRING_WITHIN_14_DAYS', 'TLS_1_2_LEGACY_PREFERENCE'],
    last_scanned_at: '2026-12-26T12:56:00Z',
  },
  {
    id: 'svc-legacy-billing',
    label: 'legacy-billing.internal.vanta-cip.io:8443',
    host: 'legacy-billing.internal.vanta-cip.io',
    port: 8443,
    protocol: 'https',
    protocol_version: 'TLS 1.2',
    cipher_suite: 'TLS_RSA_WITH_AES_128_CBC_SHA',
    certificate_validation: 'untrusted: weak signature algorithm (SHA-1)',
    risk_score: 94,
    compliant: false,
    violations: ['WEAK_SIGNATURE_SHA1', 'NO_FORWARD_SECRECY'],
    last_scanned_at: '2026-12-26T12:50:00Z',
  },
  {
    id: 'svc-partners',
    label: 'partners.demo.vanta-cip.io:443',
    host: 'partners.demo.vanta-cip.io',
    port: 443,
    protocol: 'https',
    protocol_version: 'TLS 1.3',
    cipher_suite: 'TLS_AES_256_GCM_SHA384',
    certificate_validation: 'trusted',
    risk_score: 34,
    compliant: true,
    violations: [],
    last_scanned_at: '2026-12-26T12:51:00Z',
  },
  {
    id: 'svc-staging-metrics',
    label: 'staging-metrics.internal.vanta-cip.io:9090',
    host: 'staging-metrics.internal.vanta-cip.io',
    port: 9090,
    protocol: 'https',
    protocol_version: 'TLS 1.1',
    cipher_suite: 'TLS_RSA_WITH_AES_128_CBC_SHA',
    certificate_validation: 'untrusted: certificate expired',
    risk_score: 98,
    compliant: false,
    violations: ['EXPIRED_CERTIFICATE', 'DEPRECATED_TLS_1_1', 'WEAK_KEY_UNDER_2048'],
    last_scanned_at: '2026-12-26T12:48:00Z',
  },
];

const DEMO_ALERTS: AlertItem[] = [
  {
    id: 'alert-01',
    severity: 'critical',
    source: 'policy-engine',
    subject_label: 'staging-metrics.internal.vanta-cip.io:9090',
    message: 'Certificate expired 16 days ago and uses 1024-bit RSA signed with SHA-1.',
    status: 'open',
    first_seen_at: '2026-12-10T00:15:00Z',
    last_seen_at: '2026-12-26T12:48:00Z',
  },
  {
    id: 'alert-02',
    severity: 'critical',
    source: 'policy-engine',
    subject_label: 'legacy-billing.internal.vanta-cip.io:8443',
    message: 'Weak SHA-1 signature detected alongside static RSA key exchange (no PFS).',
    status: 'open',
    first_seen_at: '2026-12-18T09:00:00Z',
    last_seen_at: '2026-12-26T12:50:00Z',
  },
  {
    id: 'alert-03',
    severity: 'high',
    source: 'expiry-monitor',
    subject_label: 'checkout.demo.vanta-cip.io:443',
    message: 'RSA-2048 leaf certificate expires in 10 days (2027-01-05). Schedule renewal to ECDSA/ML-DSA.',
    status: 'open',
    first_seen_at: '2026-12-22T06:00:00Z',
    last_seen_at: '2026-12-26T12:56:00Z',
  },
  {
    id: 'alert-04',
    severity: 'medium',
    source: 'pqc-readiness',
    subject_label: 'partners.demo.vanta-cip.io:443',
    message: 'Endpoint relies on classical RSA-4096 key exchange; plan hybrid ML-KEM upgrade.',
    status: 'open',
    first_seen_at: '2026-12-20T14:30:00Z',
    last_seen_at: '2026-12-26T12:51:00Z',
  },
  {
    id: 'alert-05',
    severity: 'low',
    source: 'tls-discovery',
    subject_label: 'api.demo.vanta-cip.io:443',
    message: 'TLS 1.3 handshake verified healthy; ECDSA P-256 leaf rotates automatically.',
    status: 'acknowledged',
    first_seen_at: '2026-12-15T11:00:00Z',
    last_seen_at: '2026-12-26T12:58:00Z',
  },
];

const DEMO_ALERT_STREAM_EVENTS: AlertStreamEvent[] = [
  {
    id: 'evt-stream-01',
    tenant_id: DEMO_TENANT_ID,
    severity: 'critical',
    source: 'policy-engine',
    subject_label: 'staging-metrics.internal.vanta-cip.io:9090',
    message: 'Expired RSA-1024 / SHA-1 certificate still served on TLS 1.1 listener.',
    observed_at: 1798289280,
  },
  {
    id: 'evt-stream-02',
    tenant_id: DEMO_TENANT_ID,
    severity: 'high',
    source: 'expiry-monitor',
    subject_label: 'checkout.demo.vanta-cip.io:443',
    message: 'Certificate renewal threshold breached: 10 days remaining until expiry.',
    observed_at: 1798289760,
  },
  {
    id: 'evt-stream-03',
    tenant_id: DEMO_TENANT_ID,
    severity: 'critical',
    source: 'policy-engine',
    subject_label: 'legacy-billing.internal.vanta-cip.io:8443',
    message: 'SHA-1 signature violation raised on internal billing endpoint.',
    observed_at: 1798289400,
  },
];

const DEMO_TRUST_EDGES: TrustGraphEdge[] = [
  {
    id: 'edge-01',
    from_subject: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    from_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_subject: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    kind: 'issued_by',
  },
  {
    id: 'edge-02',
    from_subject: 'CN=pqc-gateway.demo.vanta-cip.io',
    from_issuer: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    to_subject: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    to_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    kind: 'issued_by',
  },
  {
    id: 'edge-03',
    from_subject: 'CN=vault-kem.internal.vanta-cip.io',
    from_issuer: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    to_subject: 'CN=Vanta PQC Issuing CA, O=Vanta Demo Corp, C=US',
    to_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    kind: 'issued_by',
  },
  {
    id: 'edge-04',
    from_subject: 'CN=api.demo.vanta-cip.io',
    from_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_subject: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    kind: 'issued_by',
  },
  {
    id: 'edge-05',
    from_subject: 'CN=auth.demo.vanta-cip.io',
    from_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_subject: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    kind: 'issued_by',
  },
  {
    id: 'edge-06',
    from_subject: 'CN=checkout.demo.vanta-cip.io',
    from_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_subject: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    kind: 'issued_by',
  },
  {
    id: 'edge-07',
    from_subject: 'CN=partners.demo.vanta-cip.io',
    from_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_subject: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    to_issuer: 'CN=Vanta Enterprise Root CA, O=Vanta Demo Corp, C=US',
    kind: 'issued_by',
  },
];

const DEMO_SCHEDULES: ScanSchedule[] = [
  {
    id: 'sched-01',
    name: 'Public Edge TLS Sweep',
    target_host: 'api.demo.vanta-cip.io',
    target_port: 443,
    interval_secs: 3600,
    enabled: true,
    next_run_at: '2026-12-26T13:58:00Z',
    last_run_at: '2026-12-26T12:58:00Z',
    last_status: 'completed',
    last_error: null,
  },
  {
    id: 'sched-02',
    name: 'PQC Gateway Verification',
    target_host: 'pqc-gateway.demo.vanta-cip.io',
    target_port: 443,
    interval_secs: 1800,
    enabled: true,
    next_run_at: '2026-12-26T13:25:00Z',
    last_run_at: '2026-12-26T12:55:00Z',
    last_status: 'completed',
    last_error: null,
  },
  {
    id: 'sched-03',
    name: 'Legacy Billing Audit',
    target_host: 'legacy-billing.internal.vanta-cip.io',
    target_port: 8443,
    interval_secs: 21600,
    enabled: true,
    next_run_at: '2026-12-26T18:50:00Z',
    last_run_at: '2026-12-26T12:50:00Z',
    last_status: 'completed_with_findings',
    last_error: null,
  },
];

const DEMO_SCAN_JOBS: ScanJob[] = [
  {
    id: 'job-20261226-01',
    kind: 'tls_scan',
    status: 'completed',
    attempts: 1,
    scanned_count: 8,
    error: null,
    traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
    created_at: '2026-12-26T12:54:12Z',
    started_at: '2026-12-26T12:54:13Z',
    finished_at: '2026-12-26T12:58:02Z',
  },
  {
    id: 'job-20261226-02',
    kind: 'policy_eval',
    status: 'completed',
    attempts: 1,
    scanned_count: 10,
    error: null,
    traceparent: '00-7d1c42f8b0aa432998de2123c77e12a1-92b100ac44f1e202-01',
    created_at: '2026-12-26T12:58:03Z',
    started_at: '2026-12-26T12:58:03Z',
    finished_at: '2026-12-26T12:58:05Z',
  },
  {
    id: 'job-20261226-03',
    kind: 'tls_scan',
    status: 'completed',
    attempts: 2,
    scanned_count: 3,
    error: null,
    traceparent: '00-91a3bc02ef78400c8812d9345a11f020-330f92bb18a201cc-01',
    created_at: '2026-12-26T11:45:00Z',
    started_at: '2026-12-26T11:45:02Z',
    finished_at: '2026-12-26T11:45:19Z',
  },
  {
    id: 'job-20261226-04',
    kind: 'tls_scan',
    status: 'failed',
    attempts: 3,
    scanned_count: 0,
    error: 'TLS handshake timeout connecting to retired-edge.internal.vanta-cip.io:443',
    traceparent: '00-c0e11234a5b64d7e9f0123456789abcd-55aa11bb22cc33dd-01',
    created_at: '2026-12-26T10:12:00Z',
    started_at: '2026-12-26T10:12:01Z',
    finished_at: '2026-12-26T10:12:31Z',
  },
];

const DEMO_WEBHOOKS: WebhookConfig[] = [
  {
    id: 'wh-01',
    name: 'SecOps PagerDuty Bridge',
    url: 'https://hooks.demo.vanta-cip.local/pagerduty',
    min_severity: 'critical',
    created_at: '2026-11-04T09:30:00Z',
  },
  {
    id: 'wh-02',
    name: 'Platform Slack #crypto-alerts',
    url: 'https://hooks.demo.vanta-cip.local/slack-crypto',
    min_severity: 'high',
    created_at: '2026-11-12T15:15:00Z',
  },
];

const DEMO_API_KEYS: ApiKeyItem[] = [
  {
    id: 'key-01',
    name: 'ci-readonly-auditor',
    role: 'viewer',
    key_prefix: 'vcip_demo_ro_9f2a',
    created_at: '2026-10-01T08:00:00Z',
    last_used_at: '2026-12-26T12:15:00Z',
    revoked_at: null,
  },
  {
    id: 'key-02',
    name: 'legacy-scanner-bot',
    role: 'operator',
    key_prefix: 'vcip_demo_op_4c81',
    created_at: '2026-08-19T14:20:00Z',
    last_used_at: '2026-11-30T19:00:00Z',
    revoked_at: '2026-12-01T00:00:00Z',
  },
];

function countScores(min: number, max: number): number {
  return DEMO_CERTIFICATES.filter((c) => (c.risk_score ?? 0) >= min && (c.risk_score ?? 0) <= max)
    .length;
}

function countNames(name: (cert: Certificate) => string | null): { name: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const cert of DEMO_CERTIFICATES) {
    const key = name(cert) ?? 'Unknown';
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts]
    .map(([key, count]) => ({ name: key, count }))
    .sort((a, b) => b.count - a.count);
}

const DEMO_OVERVIEW: OverviewResponse = {
  tenant_slug: DEMO_TENANT_SLUG,
  is_demo_readonly: true,
  queue_backend: 'static-demo',
  summary: {
    certificates: DEMO_CERTIFICATES.length,
    services: DEMO_SERVICES.length,
    average_risk:
      DEMO_CERTIFICATES.reduce((sum, c) => sum + (c.risk_score ?? 0), 0) / DEMO_CERTIFICATES.length,
    max_score: Math.max(...DEMO_CERTIFICATES.map((c) => c.risk_score ?? 0)),
    high_risk: DEMO_CERTIFICATES.filter((c) => (c.risk_score ?? 0) >= 70).length,
    policy_compliant: DEMO_CERTIFICATES.filter((c) => c.compliant).length,
    policy_violations: DEMO_CERTIFICATES.filter((c) => !c.compliant).length,
    post_quantum_ready: DEMO_CERTIFICATES.filter((c) => c.post_quantum).length,
    open_alerts: DEMO_ALERTS.filter((a) => a.status === 'open').length,
    active_schedules: DEMO_SCHEDULES.filter((s) => s.enabled).length,
  },
  risk_buckets: [
    { bucket: 'Low (0-29)', count: countScores(0, 29) },
    { bucket: 'Moderate (30-59)', count: countScores(30, 59) },
    { bucket: 'High (60-79)', count: countScores(60, 79) },
    { bucket: 'Critical (80-100)', count: countScores(80, 100) },
  ],
  key_algorithms: countNames((c) => c.key_algorithm),
  signature_algorithms: countNames((c) => c.signature_algorithm),
  recent_events: [
    {
      id: 'rev-01',
      kind: 'alert',
      node_label: 'staging-metrics.internal.vanta-cip.io:9090',
      detail: 'Expired RSA-1024 certificate using SHA-1 detected on TLS 1.1',
      observed_at: '2026-12-26T12:48:00Z',
    },
    {
      id: 'rev-02',
      kind: 'scan',
      node_label: 'pqc-gateway.demo.vanta-cip.io:443',
      detail: 'Verified ML-DSA-65 certificate and X25519MLKEM768 key share',
      observed_at: '2026-12-26T12:55:00Z',
    },
    {
      id: 'rev-03',
      kind: 'expiry',
      node_label: 'checkout.demo.vanta-cip.io:443',
      detail: 'RSA-2048 leaf expires in 10 days; renewal recommended',
      observed_at: '2026-12-26T12:56:00Z',
    },
    {
      id: 'rev-04',
      kind: 'policy',
      node_label: 'legacy-billing.internal.vanta-cip.io:8443',
      detail: 'Non-compliant SHA-1 signature and missing forward secrecy',
      observed_at: '2026-12-26T12:50:00Z',
    },
  ],
};

/** The moment the sample data was written for. Everything is shifted so that this is now. */
const SAMPLE_NOW_MS = Date.parse('2026-12-26T13:02:00Z');
const SAMPLE_SHIFT_MS = Date.now() - SAMPLE_NOW_MS;

/** Copies sample data, with its times moved to the present. */
function cloneValue<T>(value: T): T {
  return JSON.parse(JSON.stringify(value), (key, v: unknown) => {
    if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(v)) {
      return new Date(Date.parse(v) + SAMPLE_SHIFT_MS).toISOString();
    }
    if (typeof v === 'number' && key === 'observed_at') {
      return v + Math.round(SAMPLE_SHIFT_MS / 1000);
    }
    return v;
  }) as T;
}

export function getDemoAuthMe(): AuthMeResponse {
  return cloneValue(DEMO_AUTH_ME);
}

export function getDemoOverview(): OverviewResponse {
  return cloneValue(DEMO_OVERVIEW);
}

export function getDemoCertificates(): Certificate[] {
  return cloneValue(DEMO_CERTIFICATES);
}

export function getDemoServices(): ServiceEndpoint[] {
  return cloneValue(DEMO_SERVICES);
}

export function getDemoAlerts(): AlertItem[] {
  return cloneValue(DEMO_ALERTS);
}

export function getDemoAlertStreamEvents(): AlertStreamEvent[] {
  return cloneValue(DEMO_ALERT_STREAM_EVENTS);
}

export function getDemoTrustGraph(): TrustGraphResponse {
  return cloneValue({
    certificates: DEMO_CERTIFICATES,
    services: DEMO_SERVICES,
    edges: DEMO_TRUST_EDGES,
  });
}

export function getDemoBlastRadius(algorithm: string): BlastRadiusResponse {
  const needle = algorithm.trim().toLowerCase();
  const impacts: BlastRadiusImpact[] = [];

  for (const cert of DEMO_CERTIFICATES) {
    const keyAlg = (cert.key_algorithm ?? '').toLowerCase();
    const sigAlg = (cert.signature_algorithm ?? '').toLowerCase();
    const keyDescriptor = cert.key_bits ? `${keyAlg}-${cert.key_bits}` : keyAlg;
    if (
      !needle ||
      keyAlg.includes(needle) ||
      keyDescriptor.includes(needle) ||
      sigAlg.includes(needle)
    ) {
      impacts.push({
        kind: 'certificate',
        id: cert.id,
        label: cert.subject,
      });
    }
  }

  for (const svc of DEMO_SERVICES) {
    const cipher = svc.cipher_suite.toLowerCase();
    const matchingCert = DEMO_CERTIFICATES.find((c) => c.service_label === svc.label);
    const certMatches =
      matchingCert &&
      ((matchingCert.key_algorithm ?? '').toLowerCase().includes(needle) ||
        (matchingCert.signature_algorithm ?? '').toLowerCase().includes(needle));
    if (!needle || cipher.includes(needle) || certMatches) {
      impacts.push({
        kind: 'service',
        id: svc.id,
        label: svc.label,
      });
    }
  }

  return cloneValue({
    algorithm,
    impacts,
  });
}

export function getDemoSchedules(): ScanSchedule[] {
  return cloneValue(DEMO_SCHEDULES);
}

export function getDemoScanJobs(): ScanJob[] {
  return cloneValue(DEMO_SCAN_JOBS);
}

export function getDemoWebhooks(): WebhookConfig[] {
  return cloneValue(DEMO_WEBHOOKS);
}

export function getDemoApiKeys(): ApiKeyItem[] {
  return cloneValue(DEMO_API_KEYS);
}

export function getDemoExportPayload(): string {
  return JSON.stringify(
    cloneValue({
      tenant_slug: DEMO_TENANT_SLUG,
      exported_at: '2026-12-26T13:00:00Z',
      mode: 'static-demo',
      certificates: DEMO_CERTIFICATES,
      services: DEMO_SERVICES,
      alerts: DEMO_ALERTS,
      trust_edges: DEMO_TRUST_EDGES,
      schedules: DEMO_SCHEDULES,
      scan_jobs: DEMO_SCAN_JOBS,
    }),
    null,
    2,
  );
}
