//! GraphQL endpoint (`/graphql`) mounted inside `cip-api`.

use std::path::PathBuf;
use std::sync::Arc;

use async_graphql::{Context, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::extract::State;
use axum::http::HeaderMap;
use cip_auth::{authorize, Action, AuthContext, Resource};
use cip_queue::{AlertBroker, QueueHandle, ScanJobMessage, ScanQueue};
use cip_storage::{CertFilter, Page, ScanJobKind, TwinStore};
use cip_telemetry::{current_traceparent, CipMetrics};
use cip_worker::ScanPolicy;

use crate::{authenticate, AppState};

pub type CipSchema = Schema<QueryRoot, MutationRoot, EmptySubscription>;

pub fn build_schema(
    store: Arc<dyn TwinStore>,
    queue: QueueHandle,
    metrics: Arc<CipMetrics>,
    policy: Arc<ScanPolicy>,
) -> CipSchema {
    Schema::build(QueryRoot, MutationRoot, EmptySubscription)
        .data(store)
        .data(queue.scans)
        .data(queue.alerts)
        .data(metrics)
        .data(policy)
        .finish()
}

pub async fn graphql_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: GraphQLRequest,
) -> GraphQLResponse {
    let auth_ctx = authenticate(&state, &headers).await;
    let mut req = request.into_inner();
    if let Ok(ctx) = auth_ctx {
        req = req.data(ctx);
    }
    state.graphql_schema.execute(req).await.into()
}

#[derive(SimpleObject)]
struct ScannedCertificate {
    subject: String,
    issuer: String,
    risk_score: Option<f32>,
    findings: Vec<String>,
    warnings: Vec<String>,
}

#[derive(SimpleObject)]
struct CertificateSummary {
    subject: String,
    issuer: String,
    not_before: i64,
    not_after: i64,
    risk_score: Option<f32>,
}

#[derive(SimpleObject)]
struct ServiceSummary {
    label: String,
    protocol_version: Option<String>,
    cipher_suite: Option<String>,
    risk_score: Option<f32>,
    compliant: bool,
}

#[derive(SimpleObject)]
struct AlertSummary {
    severity: String,
    source: String,
    subject_label: String,
    message: String,
    status: String,
}

#[derive(SimpleObject)]
struct ScheduleSummary {
    id: String,
    name: String,
    target_host: String,
    target_port: i32,
    interval_secs: i32,
    enabled: bool,
}

#[derive(SimpleObject)]
struct ScanJobSummary {
    id: String,
    kind: String,
    status: String,
    scanned_count: i32,
}

#[derive(SimpleObject)]
struct RiskSummary {
    certificates_scored: i32,
    certificates_unscored: i32,
    average_score: f32,
    max_score: f32,
    high_risk_count: i32,
}

#[derive(SimpleObject)]
struct ScanResult {
    scanned: i32,
    certificates: Vec<ScannedCertificate>,
}

fn require<'a>(ctx: &'a Context<'_>, action: Action) -> async_graphql::Result<&'a AuthContext> {
    let auth = ctx
        .data::<AuthContext>()
        .map_err(|_| async_graphql::Error::new("unauthorized: provide Bearer JWT or X-API-Key"))?;
    authorize(auth, action, &Resource::own(auth, action))
        .map_err(|e| async_graphql::Error::new(e.to_string()))?;
    Ok(auth)
}

fn page(
    limit: Option<u32>,
    offset: Option<u32>,
    default_limit: Option<usize>,
) -> async_graphql::Result<Page> {
    let size = |n: Option<u32>| n.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    Page::request(size(limit), size(offset), default_limit).map_err(async_graphql::Error::new)
}

pub struct QueryRoot;

#[Object]
impl QueryRoot {
    async fn health(&self) -> &str {
        "ok"
    }

    async fn certificates(
        &self,
        ctx: &Context<'_>,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> async_graphql::Result<Vec<CertificateSummary>> {
        let auth = require(ctx, Action::ReadInventory)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let certs = store
            .page_certificates(
                auth.tenant_id,
                &CertFilter::default(),
                page(limit, offset, None)?,
            )
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(certs
            .items
            .into_iter()
            .map(|c| CertificateSummary {
                subject: c.subject,
                issuer: c.issuer,
                not_before: c.not_before.timestamp(),
                not_after: c.not_after.timestamp(),
                risk_score: c.risk_score,
            })
            .collect())
    }

    async fn services(
        &self,
        ctx: &Context<'_>,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> async_graphql::Result<Vec<ServiceSummary>> {
        let auth = require(ctx, Action::ReadInventory)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let svcs = store
            .page_services(auth.tenant_id, page(limit, offset, None)?)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(svcs
            .items
            .into_iter()
            .map(|s| ServiceSummary {
                label: s.label,
                protocol_version: s.protocol_version,
                cipher_suite: s.cipher_suite,
                risk_score: s.risk_score,
                compliant: s.compliant,
            })
            .collect())
    }

    async fn alerts(
        &self,
        ctx: &Context<'_>,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> async_graphql::Result<Vec<AlertSummary>> {
        let auth = require(ctx, Action::ReadAlerts)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let alerts = store
            .page_alerts(auth.tenant_id, None, page(limit, offset, None)?)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(alerts
            .items
            .into_iter()
            .map(|a| AlertSummary {
                severity: a.severity,
                source: a.source,
                subject_label: a.subject_label,
                message: a.message,
                status: a.status,
            })
            .collect())
    }

    async fn schedules(&self, ctx: &Context<'_>) -> async_graphql::Result<Vec<ScheduleSummary>> {
        let auth = require(ctx, Action::ReadSchedules)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let schedules = store
            .list_schedules(auth.tenant_id)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(schedules
            .into_iter()
            .map(|s| ScheduleSummary {
                id: s.id.to_string(),
                name: s.name,
                target_host: s.target_host,
                target_port: s.target_port,
                interval_secs: s.interval_secs,
                enabled: s.enabled,
            })
            .collect())
    }

    #[graphql(name = "scanJobs")]
    async fn scan_jobs(
        &self,
        ctx: &Context<'_>,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> async_graphql::Result<Vec<ScanJobSummary>> {
        let auth = require(ctx, Action::ReadScans)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let jobs = store
            .page_scan_jobs(auth.tenant_id, page(limit, offset, Some(50))?)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(jobs
            .items
            .into_iter()
            .map(|j| ScanJobSummary {
                id: j.id.to_string(),
                kind: j.kind,
                status: j.status,
                scanned_count: j.scanned_count,
            })
            .collect())
    }

    #[graphql(name = "riskSummary")]
    async fn risk_summary(&self, ctx: &Context<'_>) -> async_graphql::Result<RiskSummary> {
        let auth = require(ctx, Action::ReadInventory)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let summary = store
            .risk_summary(auth.tenant_id)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(RiskSummary {
            certificates_scored: summary.certificates_scored as i32,
            certificates_unscored: summary.certificates_unscored as i32,
            average_score: summary.average_score,
            max_score: summary.max_score,
            high_risk_count: summary.high_risk_count as i32,
        })
    }
}

pub struct MutationRoot;

#[Object]
impl MutationRoot {
    async fn scan(
        &self,
        ctx: &Context<'_>,
        paths: Vec<String>,
    ) -> async_graphql::Result<ScanResult> {
        let auth = require(ctx, Action::RunScan)?;
        if paths.is_empty() {
            return Err("expected at least one path".into());
        }
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let policy = Arc::clone(ctx.data_unchecked::<Arc<ScanPolicy>>());
        policy
            .check_paths(&paths)
            .map_err(async_graphql::Error::new)?;
        let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let twin = cip_worker::run_discovery_and_analysis(store, &policy, path_bufs, Vec::new())
            .await
            .map_err(async_graphql::Error::new)?;

        cip_worker::store_scan_and_publish(
            store,
            ctx.data_unchecked::<Arc<dyn AlertBroker>>(),
            ctx.data_unchecked::<Arc<CipMetrics>>(),
            auth.tenant_id,
            &twin,
        )
        .await
        .map_err(|e| async_graphql::Error::new(e.to_string()))?;

        let mut certs: Vec<_> = twin.certificates.values().collect();
        certs.sort_by(|a, b| a.subject.cmp(&b.subject));
        let certificates: Vec<ScannedCertificate> = certs
            .into_iter()
            .map(|c| {
                let warnings = match &c.meta.compliance {
                    cip_core::ComplianceStatus::NonCompliant(v) => v.clone(),
                    _ => Vec::new(),
                };
                ScannedCertificate {
                    subject: c.subject.clone(),
                    issuer: c.issuer.clone(),
                    risk_score: c.meta.risk_score.map(|s| s.0),
                    findings: Vec::new(),
                    warnings,
                }
            })
            .collect();

        Ok(ScanResult {
            scanned: certificates.len() as i32,
            certificates,
        })
    }

    #[graphql(name = "enqueueTlsScan")]
    async fn enqueue_tls_scan(
        &self,
        ctx: &Context<'_>,
        targets: Vec<String>,
    ) -> async_graphql::Result<ScanJobSummary> {
        let auth = require(ctx, Action::RunScan)?;
        if targets.is_empty() {
            return Err("expected at least one target".into());
        }
        ctx.data_unchecked::<Arc<ScanPolicy>>()
            .check_targets(&targets)
            .map_err(async_graphql::Error::new)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let queue = ctx.data_unchecked::<Arc<dyn ScanQueue>>();
        let tp = current_traceparent();
        let job = store
            .create_scan_job(
                auth.tenant_id,
                None,
                ScanJobKind::TlsTargets,
                targets.clone(),
                tp.clone(),
            )
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        let msg = ScanJobMessage {
            job_id: job.id,
            tenant_id: auth.tenant_id,
            schedule_id: None,
            kind: ScanJobKind::TlsTargets.as_str().to_string(),
            targets,
            paths: Vec::new(),
            traceparent: tp,
            attempt: 0,
        };
        if let Err(e) = queue.enqueue(&msg).await {
            let err_msg = format!("enqueue failed: {e}");
            if let Err(mark_err) = store.mark_job_failed(job.id, &err_msg).await {
                tracing::error!(
                    job_id = %job.id,
                    "failed to mark unqueued scan job as failed: {mark_err}"
                );
            }
            return Err(async_graphql::Error::new(err_msg));
        }
        Ok(ScanJobSummary {
            id: job.id.to_string(),
            kind: job.kind,
            status: job.status,
            scanned_count: job.scanned_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_graphql::Request;
    use cip_queue::connect_queue;
    use cip_storage::{MemoryStore, Role};
    use futures_util::StreamExt;
    use std::time::Duration;

    async fn test_schema() -> (CipSchema, AuthContext) {
        let queue = connect_queue(Some("memory://")).await.unwrap();
        schema_with(queue).await
    }

    fn metrics() -> Arc<CipMetrics> {
        Arc::new(CipMetrics::new("graphql-test").unwrap())
    }

    async fn schema_with(queue: QueueHandle) -> (CipSchema, AuthContext) {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let tenant = store.create_tenant("gql", "GQL", false).await.unwrap();
        let schema = build_schema(store, queue, metrics(), crate::tests::testdata_policy());
        let auth = AuthContext {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug,
            user_id: None,
            email: Some("gql@test".to_string()),
            role: Role::Admin,
            is_demo_readonly: false,
            credential: cip_auth::Credential::Anonymous,
        };
        (schema, auth)
    }

    #[tokio::test]
    async fn health_query_reports_ok() {
        let (schema, auth) = test_schema().await;
        let response = schema.execute(Request::new("{ health }").data(auth)).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert!(format!("{:?}", response.data).contains("ok"));
    }

    #[tokio::test]
    async fn scan_mutation_persists_certificates_and_publishes_alerts() {
        let queue = connect_queue(Some("memory://")).await.unwrap();
        let mut alerts = queue.alerts.subscribe(None).await.unwrap();
        let (schema, auth) = schema_with(queue).await;
        let query = r#"mutation {
            scan(paths: ["../../testdata/weak.pem", "../../testdata/strong.pem"]) {
                scanned
                certificates { subject riskScore warnings }
            }
        }"#;
        let response = schema.execute(Request::new(query).data(auth.clone())).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let rendered = format!("{:?}", response.data);
        assert!(rendered.contains("O=Legacy Corp"));
        let alert = tokio::time::timeout(Duration::from_secs(5), alerts.next()).await;
        let alert = alert.unwrap().unwrap().unwrap();
        assert_eq!(alert.tenant_id, auth.tenant_id);

        let list_resp = schema
            .execute(
                Request::new(
                    "{ certificates { subject } riskSummary { certificatesScored highRiskCount } }",
                )
                .data(auth),
            )
            .await;
        assert!(list_resp.errors.is_empty(), "{:?}", list_resp.errors);
        let list_str = format!("{:?}", list_resp.data);
        assert!(list_str.contains("O=Legacy Corp"));
    }

    #[tokio::test]
    async fn certificates_can_be_read_in_pages() {
        let (schema, auth) = test_schema().await;
        let scan = r#"mutation {
            scan(paths: ["../../testdata/weak.pem", "../../testdata/strong.pem"]) { scanned }
        }"#;
        schema.execute(Request::new(scan).data(auth.clone())).await;
        for (args, expected) in [("", 2), ("(limit: 1)", 1), ("(limit: 1, offset: 2)", 0)] {
            let query = format!("{{ certificates{args} {{ subject }} }}");
            let response = schema.execute(Request::new(query).data(auth.clone())).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            let certs = data["certificates"].as_array().unwrap();
            assert_eq!(certs.len(), expected, "{args}");
        }
        let query = "{ certificates(limit: 0) { subject } }";
        let response = schema.execute(Request::new(query).data(auth)).await;
        assert!(!response.errors.is_empty());
    }

    #[tokio::test]
    async fn scan_mutation_rejects_empty_paths() {
        let (schema, auth) = test_schema().await;
        let response = schema
            .execute(Request::new(r#"mutation { scan(paths: []) { scanned } }"#).data(auth))
            .await;
        assert!(!response.errors.is_empty());
    }

    #[tokio::test]
    async fn enqueue_tls_scan_marks_job_failed_when_queue_errors() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let tenant = store
            .create_tenant("gql-fail", "GQL Fail", false)
            .await
            .unwrap();
        let queue = QueueHandle {
            scans: Arc::new(crate::tests::FailingScanQueue),
            ..connect_queue(Some("memory://")).await.unwrap()
        };
        let policy = crate::tests::testdata_policy();
        let schema = build_schema(Arc::clone(&store), queue, metrics(), policy);
        let auth = AuthContext {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug,
            user_id: None,
            email: Some("gql@test".to_string()),
            role: Role::Operator,
            is_demo_readonly: false,
            credential: cip_auth::Credential::Anonymous,
        };

        let response = schema
            .execute(
                Request::new(
                    r#"mutation { enqueueTlsScan(targets: ["example.com:443"]) { id status } }"#,
                )
                .data(auth),
            )
            .await;
        assert!(!response.errors.is_empty());
        let jobs = store.list_scan_jobs(tenant.id, 10).await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].status, "failed");
        assert!(
            jobs[0]
                .error
                .as_deref()
                .is_some_and(|m| m.contains("enqueue failed")),
            "{:?}",
            jobs[0].error
        );
    }
}
