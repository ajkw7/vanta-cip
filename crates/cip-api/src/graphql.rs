//! GraphQL endpoint (`/graphql`) mounted inside `cip-api`.

use std::path::PathBuf;
use std::sync::Arc;

use async_graphql::{Context, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::extract::State;
use axum::http::HeaderMap;
use cip_auth::AuthContext;
use cip_queue::{ScanJobMessage, ScanQueue};
use cip_storage::{CertFilter, Role, ScanJobKind, TwinStore};
use cip_telemetry::current_traceparent;

use crate::{authenticate, AppState};

pub type CipSchema = Schema<QueryRoot, MutationRoot, EmptySubscription>;

pub fn build_schema(store: Arc<dyn TwinStore>, queue: Arc<dyn ScanQueue>) -> CipSchema {
    Schema::build(QueryRoot, MutationRoot, EmptySubscription)
        .data(store)
        .data(queue)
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

fn require_auth<'a>(ctx: &'a Context<'_>) -> async_graphql::Result<&'a AuthContext> {
    ctx.data::<AuthContext>()
        .map_err(|_| async_graphql::Error::new("unauthorized: provide Bearer JWT or X-API-Key"))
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
    ) -> async_graphql::Result<Vec<CertificateSummary>> {
        let auth = require_auth(ctx)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let certs = store
            .list_certificates(auth.tenant_id, &CertFilter::default())
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(certs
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

    async fn services(&self, ctx: &Context<'_>) -> async_graphql::Result<Vec<ServiceSummary>> {
        let auth = require_auth(ctx)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let svcs = store
            .list_services(auth.tenant_id)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(svcs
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

    async fn alerts(&self, ctx: &Context<'_>) -> async_graphql::Result<Vec<AlertSummary>> {
        let auth = require_auth(ctx)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let alerts = store
            .list_alerts(auth.tenant_id, None)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(alerts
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
        let auth = require_auth(ctx)?;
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
    async fn scan_jobs(&self, ctx: &Context<'_>) -> async_graphql::Result<Vec<ScanJobSummary>> {
        let auth = require_auth(ctx)?;
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let jobs = store
            .list_scan_jobs(auth.tenant_id, 50)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        Ok(jobs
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
        let auth = require_auth(ctx)?;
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
        let auth = require_auth(ctx)?;
        auth.require_write(Role::Operator)
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        if paths.is_empty() {
            return Err("expected at least one path".into());
        }
        let store = ctx.data_unchecked::<Arc<dyn TwinStore>>();
        let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let twin = tokio::task::spawn_blocking(move || {
            cip_worker::run_discovery_and_analysis(path_bufs, Vec::new())
        })
        .await
        .map_err(|e| async_graphql::Error::new(e.to_string()))?
        .map_err(async_graphql::Error::new)?;

        store
            .upsert_twin_snapshot(auth.tenant_id, &twin)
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
        let auth = require_auth(ctx)?;
        auth.require_write(Role::Operator)
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
        if targets.is_empty() {
            return Err("expected at least one target".into());
        }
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
        queue
            .enqueue(&msg)
            .await
            .map_err(|e| async_graphql::Error::new(e.to_string()))?;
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
    use cip_storage::MemoryStore;

    async fn test_schema() -> (CipSchema, AuthContext) {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let tenant = store.create_tenant("gql", "GQL", false).await.unwrap();
        let queue = connect_queue(Some("memory://")).await.unwrap();
        let schema = build_schema(store, queue.scans);
        let auth = AuthContext {
            tenant_id: tenant.id,
            tenant_slug: tenant.slug,
            user_id: None,
            email: Some("gql@test".to_string()),
            role: Role::Admin,
            is_demo_readonly: false,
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
    async fn scan_mutation_discovers_and_persists_certificates() {
        let (schema, auth) = test_schema().await;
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
    async fn scan_mutation_rejects_empty_paths() {
        let (schema, auth) = test_schema().await;
        let response = schema
            .execute(Request::new(r#"mutation { scan(paths: []) { scanned } }"#).data(auth))
            .await;
        assert!(!response.errors.is_empty());
    }
}
