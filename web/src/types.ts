export type UserRole = 'viewer' | 'operator' | 'admin';

export interface AuthMeResponse {
  tenant_id: string;
  tenant_slug: string;
  /** Null for API keys. */
  email: string | null;
  role: UserRole;
  is_demo_readonly: boolean;
  public_demo_mode: boolean;
  /** Null for API keys and the public demo. */
  session: UserSession | null;
}

export interface UserSession {
  method: 'password' | 'oidc' | 'passkey' | 'recovery_code';
  authenticated_at: string;
}

export interface RecoveryCodeStatus {
  total: number;
  remaining: number;
  created_at: string | null;
}

export interface GenerateRecoveryCodesResponse extends RecoveryCodeStatus {
  codes: string[];
}

export interface RecoveryLoginRequest {
  email: string;
  code: string;
  tenant_slug?: string;
}

export interface AuthProvidersResponse {
  password_enabled: boolean;
  oidc_enabled: boolean;
  passkey_enabled: boolean;
}

export interface LoginRequest {
  email: string;
  password: string;
  tenant_slug?: string;
}

export interface RegisterRequest {
  tenant_name: string;
  tenant_slug: string;
  email: string;
  password: string;
  display_name: string;
}

export interface TenantMembership {
  tenant_id: string;
  tenant_slug: string;
  role: UserRole;
}

export interface AuthResponse extends TenantMembership {
  email: string;
  tenants: TenantMembership[];
}

export interface SsoStartResponse {
  authorization_url: string;
  state: string;
}

export interface SsoCallbackRequest {
  code: string;
  state: string;
}

export interface SsoLinkResponse {
  linked: true;
  issuer: string;
  email: string | null;
}

/** The binary values in passkey requests and responses are base64url strings. */
export interface PasskeyDescriptor {
  type: 'public-key';
  id: string;
}

export interface PasskeyLoginChallenge {
  challenge_id: string;
  challenge: string;
  rp_id: string;
  allow_credentials: PasskeyDescriptor[];
  timeout_ms: number;
}

export interface PasskeyLoginRequest {
  challenge_id: string;
  credential_id: string;
  client_data_json: string;
  authenticator_data: string;
  signature: string;
  tenant_slug?: string;
}

export interface PasskeyRegistrationChallenge {
  challenge_id: string;
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pub_key_cred_params: { type: 'public-key'; alg: number }[];
  exclude_credentials: PasskeyDescriptor[];
  timeout_ms: number;
}

export interface PasskeyRegistrationRequest {
  challenge_id: string;
  client_data_json: string;
  attestation_object: string;
  label?: string;
  transports: string[];
}

export interface PasskeyItem {
  id: string;
  label: string;
  algorithm: number;
  sign_count: number;
  transports: string[];
  created_at: string;
  last_used_at: string | null;
}

export interface PasskeysResponse {
  passkeys: PasskeyItem[];
}

export interface OverviewSummary {
  certificates: number;
  services: number;
  average_risk: number;
  max_score: number;
  high_risk: number;
  policy_compliant: number;
  policy_violations: number;
  post_quantum_ready: number;
  open_alerts: number;
  active_schedules: number;
}

export interface BucketCount {
  bucket: string;
  count: number;
}

export interface NameCount {
  name: string;
  count: number;
}

export interface RecentEvent {
  id: string;
  kind: string;
  node_label: string;
  detail: string;
  observed_at: string;
}

export interface OverviewResponse {
  tenant_slug: string;
  is_demo_readonly: boolean;
  queue_backend: string;
  summary: OverviewSummary;
  risk_buckets: BucketCount[];
  key_algorithms: NameCount[];
  signature_algorithms: NameCount[];
  recent_events: RecentEvent[];
}

export interface Certificate {
  id: string;
  subject: string;
  issuer: string;
  key_algorithm: string | null;
  key_bits: number | null;
  signature_algorithm: string | null;
  not_before: string;
  not_after: string;
  risk_score: number | null;
  compliant: boolean;
  post_quantum: boolean;
  violations: string[];
  /** null for certificates that no known service serves, such as a CA's. */
  service_label: string | null;
  last_seen_at: string;
}

export interface CertificatesResponse {
  certificates: Certificate[];
}

export interface ServiceEndpoint {
  id: string;
  label: string;
  host: string;
  port: number;
  protocol: string;
  protocol_version: string;
  cipher_suite: string;
  /** 'trusted', 'untrusted: <reason>', or null when not checked. */
  certificate_validation?: string | null;
  risk_score: number;
  compliant: boolean;
  violations: string[];
  last_scanned_at: string;
}

export interface ServicesResponse {
  services: ServiceEndpoint[];
}

export interface AlertItem {
  id: string;
  severity: string;
  source: string;
  subject_label: string;
  message: string;
  status: string;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AlertsResponse {
  alerts: AlertItem[];
}

export interface AcknowledgeAlertResponse {
  acknowledged: boolean;
}

export interface AlertStreamEvent {
  id: string;
  tenant_id: string;
  severity: string;
  source: string;
  subject_label: string;
  message: string;
  /** Seconds since 1970, unlike the other times. */
  observed_at: number;
}

export interface TrustGraphEdge {
  id: string;
  from_subject: string;
  from_issuer: string;
  to_subject: string;
  to_issuer: string;
  kind: string;
}

export interface TrustGraphResponse {
  certificates: Certificate[];
  services: ServiceEndpoint[];
  edges: TrustGraphEdge[];
}

export interface BlastRadiusImpact {
  kind: string;
  id: string;
  label: string;
}

export interface BlastRadiusResponse {
  algorithm: string;
  impacts: BlastRadiusImpact[];
}

export interface ScanSchedule {
  id: string;
  name: string;
  target_host: string;
  target_port: number;
  interval_secs: number;
  enabled: boolean;
  next_run_at: string;
  last_run_at: string | null;
  last_status: string | null;
  last_error: string | null;
}

export interface SchedulesResponse {
  schedules: ScanSchedule[];
}

export interface CreateScheduleRequest {
  name: string;
  target_host: string;
  target_port: number;
  interval_secs: number;
}

export interface TriggerTlsScanRequest {
  targets: string[];
  async: boolean;
}

export interface TriggerTlsScanResponse {
  job_id: string | null;
  status: string;
  scanned: number;
}

export interface ScanJob {
  id: string;
  kind: string;
  status: string;
  attempts: number;
  scanned_count: number;
  error: string | null;
  traceparent: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanJobsResponse {
  jobs: ScanJob[];
}

export interface WebhookConfig {
  id: string;
  name: string;
  url: string;
  min_severity: string;
  created_at?: string;
}

export interface WebhooksResponse {
  webhooks: WebhookConfig[];
}

export interface CreateWebhookRequest {
  name: string;
  url: string;
  min_severity: string;
  secret_hmac: string;
}

export interface ApiKeyItem {
  id: string;
  name: string;
  role: UserRole;
  key_prefix: string;
  created_at?: string;
  last_used_at?: string | null;
  revoked_at: string | null;
}

export interface ApiKeysResponse {
  api_keys: ApiKeyItem[];
}

export interface CreateApiKeyRequest {
  name: string;
  role: UserRole;
}

export interface CreateApiKeyResponse {
  api_key?: ApiKeyItem;
  id?: string;
  name?: string;
  role?: UserRole;
  token?: string;
  secret?: string;
  key?: string;
}
