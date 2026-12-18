use async_trait::async_trait;
use cip_core::DigitalTwin;
use thiserror::Error;
use uuid::Uuid;

use crate::models::{
    AlertWebhook, ApiKeyRecord, CertFilter, CreateScheduleInput, CreateWebhookInput, Role, ScanJob,
    ScanJobKind, ScanSchedule, StoredAlert, StoredCertificate, StoredChangeEvent,
    StoredRiskSummary, StoredService, StoredTrustEdge, Tenant, TenantMembership, UpsertTwinResult,
    User,
};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

#[async_trait]
pub trait TwinStore: Send + Sync {
    async fn health_check(&self) -> Result<(), StorageError>;

    async fn ensure_demo_tenant(&self) -> Result<Tenant, StorageError>;
    async fn get_tenant_by_id(&self, tenant_id: Uuid) -> Result<Option<Tenant>, StorageError>;
    async fn get_tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StorageError>;
    async fn create_tenant(
        &self,
        slug: &str,
        name: &str,
        is_demo: bool,
    ) -> Result<Tenant, StorageError>;

    async fn find_user_by_email(&self, email: &str) -> Result<Option<User>, StorageError>;
    async fn find_user_by_id(&self, user_id: Uuid) -> Result<Option<User>, StorageError>;
    async fn create_user(
        &self,
        email: &str,
        password_hash: &str,
        display_name: &str,
    ) -> Result<User, StorageError>;

    async fn upsert_membership(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role: Role,
    ) -> Result<(), StorageError>;
    async fn list_memberships_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<TenantMembership>, StorageError>;

    async fn create_api_key(
        &self,
        tenant_id: Uuid,
        name: &str,
        key_prefix: &str,
        key_hash: &str,
        role: Role,
    ) -> Result<ApiKeyRecord, StorageError>;
    async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<ApiKeyRecord>, StorageError>;
    async fn list_api_keys(&self, tenant_id: Uuid) -> Result<Vec<ApiKeyRecord>, StorageError>;
    async fn revoke_api_key(&self, tenant_id: Uuid, key_id: Uuid) -> Result<bool, StorageError>;
    async fn touch_api_key_last_used(&self, key_id: Uuid) -> Result<(), StorageError>;

    async fn upsert_twin_snapshot(
        &self,
        tenant_id: Uuid,
        twin: &DigitalTwin,
    ) -> Result<UpsertTwinResult, StorageError>;
    async fn load_twin(&self, tenant_id: Uuid) -> Result<DigitalTwin, StorageError>;

    async fn list_certificates(
        &self,
        tenant_id: Uuid,
        filter: &CertFilter,
    ) -> Result<Vec<StoredCertificate>, StorageError>;
    async fn list_services(&self, tenant_id: Uuid) -> Result<Vec<StoredService>, StorageError>;
    async fn list_trust_edges(&self, tenant_id: Uuid)
        -> Result<Vec<StoredTrustEdge>, StorageError>;
    async fn list_alerts(
        &self,
        tenant_id: Uuid,
        status_filter: Option<&str>,
    ) -> Result<Vec<StoredAlert>, StorageError>;
    async fn acknowledge_alert(
        &self,
        tenant_id: Uuid,
        alert_id: Uuid,
    ) -> Result<bool, StorageError>;
    async fn list_change_events(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<StoredChangeEvent>, StorageError>;
    async fn risk_summary(&self, tenant_id: Uuid) -> Result<StoredRiskSummary, StorageError>;

    async fn create_schedule(
        &self,
        tenant_id: Uuid,
        input: CreateScheduleInput,
    ) -> Result<ScanSchedule, StorageError>;
    async fn list_schedules(&self, tenant_id: Uuid) -> Result<Vec<ScanSchedule>, StorageError>;
    async fn delete_schedule(
        &self,
        tenant_id: Uuid,
        schedule_id: Uuid,
    ) -> Result<bool, StorageError>;
    async fn claim_due_schedules(&self, limit: usize) -> Result<Vec<ScanSchedule>, StorageError>;
    async fn record_schedule_result(
        &self,
        schedule_id: Uuid,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), StorageError>;

    async fn create_scan_job(
        &self,
        tenant_id: Uuid,
        schedule_id: Option<Uuid>,
        kind: ScanJobKind,
        targets: Vec<String>,
        traceparent: Option<String>,
    ) -> Result<ScanJob, StorageError>;
    async fn get_scan_job(
        &self,
        tenant_id: Uuid,
        job_id: Uuid,
    ) -> Result<Option<ScanJob>, StorageError>;
    async fn list_scan_jobs(
        &self,
        tenant_id: Uuid,
        limit: usize,
    ) -> Result<Vec<ScanJob>, StorageError>;
    async fn mark_job_running(&self, job_id: Uuid) -> Result<(), StorageError>;
    async fn mark_job_succeeded(
        &self,
        job_id: Uuid,
        scanned_count: i32,
    ) -> Result<(), StorageError>;
    async fn mark_job_failed(&self, job_id: Uuid, error: &str) -> Result<(), StorageError>;

    async fn create_webhook(
        &self,
        tenant_id: Uuid,
        input: CreateWebhookInput,
    ) -> Result<AlertWebhook, StorageError>;
    async fn list_webhooks(&self, tenant_id: Uuid) -> Result<Vec<AlertWebhook>, StorageError>;
    async fn delete_webhook(&self, tenant_id: Uuid, webhook_id: Uuid)
        -> Result<bool, StorageError>;
    async fn list_enabled_webhooks(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<AlertWebhook>, StorageError>;

    async fn seed_demo_data(&self, demo_tenant_id: Uuid) -> Result<(), StorageError>;
}
