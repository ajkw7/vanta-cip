#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! GraphQL server mirroring `cip-api`'s REST surface.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use async_graphql::{Context, EmptySubscription, Object, Schema, SimpleObject};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::extract::State;
use axum::routing::post;
use axum::Router;
use cip_analysis::AnalysisEngine;
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_core::DigitalTwin;
use cip_discovery::DiscoveryEngine;
use cip_discovery_x509::X509PathDiscovery;
use cip_risk::{organization_summary, RiskEngine};

type SharedTwin = Arc<Mutex<DigitalTwin>>;
pub type CipSchema = Schema<QueryRoot, MutationRoot, EmptySubscription>;

const DEFAULT_PORT: u16 = 8081;

/// Defaults to loopback-only; containerized/multi-host deployment (see
/// `docker-compose.yml`) sets `CIP_BIND_ADDR=0.0.0.0` explicitly.
fn bind_address() -> String {
    std::env::var("CIP_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1".to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let bind_addr = bind_address();
    let twin: SharedTwin = Arc::new(Mutex::new(DigitalTwin::new()));
    let schema = build_schema(twin);

    let app = Router::new()
        .route("/graphql", post(graphql_handler))
        .with_state(schema);
    let listener = tokio::net::TcpListener::bind((bind_addr.as_str(), port)).await?;
    println!("cip-graphql listening on http://{bind_addr}:{port}/graphql");
    axum::serve(listener, app).await?;
    Ok(())
}

fn build_schema(twin: SharedTwin) -> CipSchema {
    Schema::build(QueryRoot, MutationRoot, EmptySubscription)
        .data(twin)
        .finish()
}

async fn graphql_handler(
    State(schema): State<CipSchema>,
    request: GraphQLRequest,
) -> GraphQLResponse {
    schema.execute(request.into_inner()).await.into()
}

fn lock_twin(twin: &SharedTwin) -> MutexGuard<'_, DigitalTwin> {
    twin.lock().unwrap_or_else(PoisonError::into_inner)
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

pub struct QueryRoot;

#[Object]
impl QueryRoot {
    async fn health(&self) -> &str {
        "ok"
    }

    async fn certificates(&self, ctx: &Context<'_>) -> Vec<CertificateSummary> {
        let twin = lock_twin(ctx.data_unchecked::<SharedTwin>());
        let mut certs: Vec<_> = twin.certificates.values().collect();
        certs.sort_by(|a, b| a.subject.cmp(&b.subject).then_with(|| a.issuer.cmp(&b.issuer)));
        certs
            .into_iter()
            .map(|cert| CertificateSummary {
                subject: cert.subject.clone(),
                issuer: cert.issuer.clone(),
                not_before: to_unix(cert.not_before),
                not_after: to_unix(cert.not_after),
                risk_score: cert.meta.risk_score.map(|s| s.0),
            })
            .collect()
    }

    #[graphql(name = "riskSummary")]
    async fn risk_summary(&self, ctx: &Context<'_>) -> RiskSummary {
        let twin = lock_twin(ctx.data_unchecked::<SharedTwin>());
        let summary = organization_summary(&twin);
        RiskSummary {
            certificates_scored: summary.certificates_scored as i32,
            certificates_unscored: summary.certificates_unscored as i32,
            average_score: summary.average_score,
            max_score: summary.max_score,
            high_risk_count: summary.high_risk_count as i32,
        }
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
        if paths.is_empty() {
            return Err("expected at least one path".into());
        }
        let mut twin = lock_twin(ctx.data_unchecked::<SharedTwin>());
        let discovered = discover_paths(&mut twin, paths).map_err(async_graphql::Error::new)?;
        // Re-scanning the same certificate(s) over this long-lived twin
        // would otherwise duplicate them under a fresh NodeId every time.
        cip_monitor::dedupe_certificates_by_identity(&mut twin);
        let certificates = analyze_and_score(&mut twin, &discovered);
        Ok(ScanResult {
            scanned: certificates.len() as i32,
            certificates,
        })
    }
}

fn discover_paths(
    twin: &mut DigitalTwin,
    paths: Vec<String>,
) -> Result<Vec<cip_core::NodeId>, String> {
    let mut discovery = DiscoveryEngine::new();
    discovery.register(Box::new(X509PathDiscovery::new(
        paths.into_iter().map(Into::into).collect(),
    )));
    discovery.run_all(twin).map_err(|e| e.0)
}

fn analyze_and_score(twin: &mut DigitalTwin, ids: &[cip_core::NodeId]) -> Vec<ScannedCertificate> {
    let mut analysis = AnalysisEngine::new();
    analysis.register(Box::new(CertPostureAnalyzer));
    let mut risk = RiskEngine::new();
    risk.register(Box::new(CertRiskModel));

    let mut results = Vec::new();
    for &id in ids {
        let report = analysis.analyze(twin, id).ok();
        let assessment = risk.assess(twin, id).ok();
        if let Some(assessment) = &assessment {
            if let Some(cert) = twin.certificates.get_mut(&id) {
                cert.meta.risk_score = Some(assessment.score);
            }
        }
        let Some(cert) = twin.certificates.get(&id) else {
            continue;
        };
        results.push(ScannedCertificate {
            subject: cert.subject.clone(),
            issuer: cert.issuer.clone(),
            risk_score: assessment.as_ref().map(|a| a.score.0),
            findings: report
                .as_ref()
                .map(|r| r.findings.clone())
                .unwrap_or_default(),
            warnings: report
                .as_ref()
                .map(|r| r.warnings.clone())
                .unwrap_or_default(),
        });
    }
    results
}

fn to_unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> CipSchema {
        build_schema(Arc::new(Mutex::new(DigitalTwin::new())))
    }

    #[tokio::test]
    async fn rescanning_the_same_certificate_does_not_accumulate_duplicates() {
        let twin: SharedTwin = Arc::new(Mutex::new(DigitalTwin::new()));
        let schema = build_schema(twin.clone());
        let query = r#"mutation { scan(paths: ["../../testdata/weak.pem"]) { scanned } }"#;
        for _ in 0..5 {
            let response = schema.execute(query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
        }
        assert_eq!(lock_twin(&twin).certificates.len(), 1);
    }

    #[tokio::test]
    async fn health_query_reports_ok() {
        let response = schema().execute("{ health }").await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert!(format!("{:?}", response.data).contains("ok"));
    }

    #[tokio::test]
    async fn scan_mutation_discovers_and_scores_certificates() {
        let query = r#"mutation {
            scan(paths: ["../../testdata/weak.pem", "../../testdata/strong.pem"]) {
                scanned
                certificates { subject riskScore warnings }
            }
        }"#;
        let response = schema().execute(query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let rendered = format!("{:?}", response.data);
        assert!(rendered.contains("O=Legacy Corp"));
        assert!(rendered.contains("100.0") || rendered.contains("100"));
    }

    #[tokio::test]
    async fn scan_mutation_rejects_empty_paths() {
        let response = schema()
            .execute(r#"mutation { scan(paths: []) { scanned } }"#)
            .await;
        assert!(!response.errors.is_empty());
    }

    #[tokio::test]
    async fn certificates_and_risk_summary_reflect_scanned_state() {
        let schema = schema();
        schema
            .execute(r#"mutation { scan(paths: ["../../testdata/weak.pem"]) { scanned } }"#)
            .await;

        let response = schema
            .execute(
                "{ certificates { subject } riskSummary { certificatesScored highRiskCount } }",
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let rendered = format!("{:?}", response.data);
        assert!(rendered.contains("O=Legacy Corp"));
        assert!(rendered.contains(r#"Name("certificatesScored"): Number(Number(1))"#));
        assert!(rendered.contains(r#"Name("highRiskCount"): Number(Number(1))"#));
    }
}
