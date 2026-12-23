export type UserRole = 'viewer' | 'operator' | 'admin';

export interface AuthMeResponse {
  tenant_id: string;
  tenant_slug: string;
  email: string;
  role: UserRole;
  is_demo_readonly: boolean;
  public_demo_mode: boolean;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface RegisterRequest {
  tenant_name: string;
  tenant_slug: string;
  email: string;
  password: string;
  display_name: string;
}

export interface AuthResponse {
  token: string;
  tenant_id: string;
  tenant_slug: string;
  role: UserRole;
  email: string;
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
