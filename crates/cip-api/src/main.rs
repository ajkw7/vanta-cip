#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! REST API server over the platform engines.
//!
//! - `GET  /health`
//! - `POST /scan`         body `{"paths": ["a.pem", ...]}`
//! - `GET  /certificates`
//! - `GET  /risk`
//! - `GET  /alerts`

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cip_alert::{alerts_from_compliance, alerts_from_forecasts, alerts_from_risk, AlertEngine};
use cip_analysis::AnalysisEngine;
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_core::DigitalTwin;
use cip_discovery::DiscoveryEngine;
use cip_discovery_x509::X509PathDiscovery;
use cip_policy::{Policy, PolicyEngine};
use cip_predict::{CertExpiryPredictor, Predictor};
use cip_risk::{organization_summary, RiskEngine};
use serde::Deserialize;
use serde_json::{json, Value};

type SharedTwin = Arc<Mutex<DigitalTwin>>;

const DEFAULT_PORT: u16 = 8080;
const MAX_SCAN_BODY_BYTES: usize = 1024 * 1024;
const EXPIRY_LOOKAHEAD: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const HIGH_RISK_THRESHOLD: f32 = 50.0;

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
    let app = build_router(twin);
    let listener = tokio::net::TcpListener::bind((bind_addr.as_str(), port)).await?;
    println!("cip-api listening on http://{bind_addr}:{port}");
    axum::serve(listener, app).await?;
    Ok(())
}

fn build_router(twin: SharedTwin) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/certificates", get(certificates_handler))
        .route("/risk", get(risk_handler))
        .route("/alerts", get(alerts_handler))
        .route(
            "/scan",
            post(scan_handler).layer(DefaultBodyLimit::max(MAX_SCAN_BODY_BYTES)),
        )
        .fallback(not_found_handler)
        .with_state(twin)
}

async fn health_handler() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({"status": "ok"})))
}

async fn certificates_handler(State(twin): State<SharedTwin>) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(list_certificates(&twin)))
}

async fn risk_handler(State(twin): State<SharedTwin>) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(risk_summary(&twin)))
}

async fn alerts_handler(State(twin): State<SharedTwin>) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(list_alerts(&twin)))
}

async fn scan_handler(
    State(twin): State<SharedTwin>,
    body: String,
) -> (StatusCode, Json<Value>) {
    let (status, value) = handle_scan(&twin, &body);
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (code, Json(value))
}

async fn not_found_handler() -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
}

/// Recovers the mutex guard if a previous request panicked while holding it.
fn lock_twin(twin: &SharedTwin) -> MutexGuard<'_, DigitalTwin> {
    twin.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Deserialize)]
struct ScanRequest {
    paths: Vec<String>,
}

fn handle_scan(twin: &SharedTwin, body: &str) -> (u16, Value) {
    let req: ScanRequest = match serde_json::from_str(body) {
        Ok(req) => req,
        Err(e) => return (400, json!({"error": format!("invalid request body: {e}")})),
    };
    if req.paths.is_empty() {
        return (400, json!({"error": "expected at least one path"}));
    }

    let mut twin = lock_twin(twin);
    let discovered = match discover_paths(&mut twin, req.paths) {
        Ok(ids) => ids,
        Err(e) => return (500, json!({"error": format!("discovery failed: {e}")})),
    };
    cip_monitor::dedupe_certificates_by_identity(&mut twin);
    let results = analyze_and_score(&mut twin, &discovered);
    let _ = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
    (
        200,
        json!({"scanned": results.len(), "certificates": results}),
    )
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

fn analyze_and_score(twin: &mut DigitalTwin, ids: &[cip_core::NodeId]) -> Vec<Value> {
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
        results.push(json!({
            "subject": cert.subject,
            "issuer": cert.issuer,
            "risk_score": assessment.as_ref().map(|a| a.score.0),
            "findings": report.as_ref().map(|r| r.findings.clone()).unwrap_or_default(),
            "warnings": report.as_ref().map(|r| r.warnings.clone()).unwrap_or_default(),
        }));
    }
    results
}

fn list_certificates(twin: &SharedTwin) -> Value {
    let twin = lock_twin(twin);
    let mut certs: Vec<_> = twin.certificates.values().collect();
    certs.sort_by(|a, b| a.subject.cmp(&b.subject).then_with(|| a.issuer.cmp(&b.issuer)));
    let serialized: Vec<_> = certs
        .into_iter()
        .map(|cert| {
            json!({
                "subject": cert.subject,
                "issuer": cert.issuer,
                "not_before": to_unix(cert.not_before),
                "not_after": to_unix(cert.not_after),
                "risk_score": cert.meta.risk_score.map(|s| s.0),
            })
        })
        .collect();
    json!({ "certificates": serialized })
}

fn risk_summary(twin: &SharedTwin) -> Value {
    let twin = lock_twin(twin);
    let summary = organization_summary(&twin);
    json!({
        "certificates_scored": summary.certificates_scored,
        "certificates_unscored": summary.certificates_unscored,
        "average_score": summary.average_score,
        "max_score": summary.max_score,
        "high_risk_count": summary.high_risk_count,
    })
}

fn list_alerts(twin: &SharedTwin) -> Value {
    let twin = lock_twin(twin);
    let forecasts = CertExpiryPredictor::new(EXPIRY_LOOKAHEAD).predict(&twin);
    let mut engine = AlertEngine::new();
    engine.ingest(alerts_from_forecasts(&forecasts));
    engine.ingest(alerts_from_risk(&twin, HIGH_RISK_THRESHOLD));
    engine.ingest(alerts_from_compliance(&twin));
    let alerts: Vec<_> = engine
        .into_sorted()
        .into_iter()
        .map(|a| {
            json!({
                "severity": format!("{:?}", a.severity),
                "source": a.source,
                "message": a.message,
            })
        })
        .collect();
    json!({ "alerts": alerts })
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn scan_endpoint_discovers_analyzes_and_writes_back_risk_scores() {
        let twin: SharedTwin = Arc::new(Mutex::new(DigitalTwin::new()));
        let body = serde_json::json!({ "paths": ["../../testdata/weak.pem", "../../testdata/strong.pem"] }).to_string();

        let (status, response) = handle_scan(&twin, &body);
        assert_eq!(status, 200);
        assert_eq!(response["scanned"], 2);

        let certs = response["certificates"].as_array().unwrap();
        let weak = certs
            .iter()
            .find(|c| c["subject"] == "O=Legacy Corp")
            .unwrap();
        assert_eq!(weak["risk_score"], 100.0);
        assert!(!weak["warnings"].as_array().unwrap().is_empty());

        let locked = twin.lock().unwrap();
        assert!(locked
            .certificates
            .values()
            .any(|c| c.meta.risk_score.is_some()));
    }

    #[test]
    fn rescanning_the_same_certificate_does_not_accumulate_duplicates() {
        let twin: SharedTwin = Arc::new(Mutex::new(DigitalTwin::new()));
        let body = serde_json::json!({ "paths": ["../../testdata/weak.pem"] }).to_string();

        for _ in 0..5 {
            let (status, _) = handle_scan(&twin, &body);
            assert_eq!(status, 200);
        }

        let locked = twin.lock().unwrap();
        assert_eq!(locked.certificates.len(), 1);
    }

    #[test]
    fn scan_endpoint_rejects_empty_paths() {
        let twin: SharedTwin = Arc::new(Mutex::new(DigitalTwin::new()));
        let (status, _) = handle_scan(&twin, r#"{"paths": []}"#);
        assert_eq!(status, 400);
    }

    #[test]
    fn certificates_risk_and_alerts_endpoints_reflect_scanned_state() {
        let twin: SharedTwin = Arc::new(Mutex::new(DigitalTwin::new()));
        handle_scan(
            &twin,
            &serde_json::json!({ "paths": ["../../testdata/weak.pem"] }).to_string(),
        );

        let listed = list_certificates(&twin);
        assert_eq!(listed["certificates"].as_array().unwrap().len(), 1);

        let risk = risk_summary(&twin);
        assert_eq!(risk["certificates_scored"], 1);
        assert_eq!(risk["high_risk_count"], 1);

        let alerts = list_alerts(&twin);
        assert!(!alerts["alerts"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn health_endpoint_serves_over_loopback_socket() {
        let twin: SharedTwin = Arc::new(Mutex::new(DigitalTwin::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(twin);

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains(r#""status":"ok""#));
    }
}
