#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! gRPC server mirroring `cip-api`'s REST surface.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use cip_analysis::AnalysisEngine;
use cip_analysis_x509::{CertPostureAnalyzer, CertRiskModel};
use cip_core::DigitalTwin;
use cip_discovery::DiscoveryEngine;
use cip_discovery_x509::X509PathDiscovery;
use cip_risk::{organization_summary, RiskEngine};
use tonic::{Request, Response, Status};

#[allow(clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("cip");
}

use proto::cip_server::{Cip, CipServer};
use proto::{
    CertificateSummary, HealthRequest, HealthResponse, ListCertificatesRequest,
    ListCertificatesResponse, RiskSummaryRequest, RiskSummaryResponse, ScanRequest, ScanResponse,
    ScannedCertificate,
};

type SharedTwin = Arc<Mutex<DigitalTwin>>;

const DEFAULT_PORT: u16 = 50051;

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
    let addr = format!("{}:{port}", bind_address()).parse()?;
    let service = CipService {
        twin: Arc::new(Mutex::new(DigitalTwin::new())),
    };

    println!("cip-grpc listening on {addr}");
    tonic::transport::Server::builder()
        .add_service(CipServer::new(service))
        .serve(addr)
        .await?;
    Ok(())
}

pub struct CipService {
    twin: SharedTwin,
}

/// Recovers the mutex guard if a previous request panicked while holding it.
fn lock_twin(twin: &SharedTwin) -> MutexGuard<'_, DigitalTwin> {
    twin.lock().unwrap_or_else(PoisonError::into_inner)
}

#[tonic::async_trait]
impl Cip for CipService {
    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            status: "ok".to_string(),
        }))
    }

    async fn scan(&self, request: Request<ScanRequest>) -> Result<Response<ScanResponse>, Status> {
        let paths = request.into_inner().paths;
        if paths.is_empty() {
            return Err(Status::invalid_argument("expected at least one path"));
        }
        let mut twin = lock_twin(&self.twin);
        let discovered = discover_paths(&mut twin, paths).map_err(Status::internal)?;
        // Re-scanning the same certificate(s) over this long-lived twin
        // would otherwise duplicate them under a fresh NodeId every time.
        cip_monitor::dedupe_certificates_by_identity(&mut twin);
        let certificates = analyze_and_score(&mut twin, &discovered);
        Ok(Response::new(ScanResponse {
            scanned: certificates.len() as u32,
            certificates,
        }))
    }

    async fn list_certificates(
        &self,
        _request: Request<ListCertificatesRequest>,
    ) -> Result<Response<ListCertificatesResponse>, Status> {
        let twin = lock_twin(&self.twin);
        let mut certs: Vec<_> = twin.certificates.values().collect();
        certs.sort_by(|a, b| a.subject.cmp(&b.subject).then_with(|| a.issuer.cmp(&b.issuer)));
        let certificates = certs
            .into_iter()
            .map(|cert| CertificateSummary {
                subject: cert.subject.clone(),
                issuer: cert.issuer.clone(),
                not_before: to_unix(cert.not_before),
                not_after: to_unix(cert.not_after),
                risk_score: cert.meta.risk_score.map(|s| s.0),
            })
            .collect();
        Ok(Response::new(ListCertificatesResponse { certificates }))
    }

    async fn risk_summary(
        &self,
        _request: Request<RiskSummaryRequest>,
    ) -> Result<Response<RiskSummaryResponse>, Status> {
        let twin = lock_twin(&self.twin);
        let summary = organization_summary(&twin);
        Ok(Response::new(RiskSummaryResponse {
            certificates_scored: summary.certificates_scored as u32,
            certificates_unscored: summary.certificates_unscored as u32,
            average_score: summary.average_score,
            max_score: summary.max_score,
            high_risk_count: summary.high_risk_count as u32,
        }))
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

    fn service() -> CipService {
        CipService {
            twin: Arc::new(Mutex::new(DigitalTwin::new())),
        }
    }

    #[tokio::test]
    async fn health_reports_ok() {
        let response = service()
            .health(Request::new(HealthRequest {}))
            .await
            .unwrap();
        assert_eq!(response.into_inner().status, "ok");
    }

    #[tokio::test]
    async fn rescanning_the_same_certificate_does_not_accumulate_duplicates() {
        let svc = service();
        for _ in 0..5 {
            svc.scan(Request::new(ScanRequest {
                paths: vec!["../../testdata/weak.pem".to_string()],
            }))
            .await
            .unwrap();
        }
        let twin = svc
            .twin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(twin.certificates.len(), 1);
    }

    #[tokio::test]
    async fn full_round_trip_over_a_real_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CipServer::new(service()))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let mut client = loop {
            match proto::cip_client::CipClient::connect(format!("http://{addr}")).await {
                Ok(client) => break client,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            }
        };
        let response = client.health(HealthRequest {}).await.unwrap();
        assert_eq!(response.into_inner().status, "ok");
    }

    #[tokio::test]
    async fn scan_discovers_analyzes_and_scores_certificates() {
        let request = Request::new(ScanRequest {
            paths: vec![
                "../../testdata/weak.pem".to_string(),
                "../../testdata/strong.pem".to_string(),
            ],
        });
        let response = service().scan(request).await.unwrap().into_inner();
        assert_eq!(response.scanned, 2);
        let weak = response
            .certificates
            .iter()
            .find(|c| c.subject == "O=Legacy Corp")
            .unwrap();
        assert_eq!(weak.risk_score, Some(100.0));
        assert!(!weak.warnings.is_empty());
    }

    #[tokio::test]
    async fn scan_rejects_empty_paths() {
        let result = service()
            .scan(Request::new(ScanRequest { paths: vec![] }))
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn certificates_and_risk_reflect_scanned_state() {
        let svc = service();
        svc.scan(Request::new(ScanRequest {
            paths: vec!["../../testdata/weak.pem".to_string()],
        }))
        .await
        .unwrap();

        let certs = svc
            .list_certificates(Request::new(ListCertificatesRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(certs.certificates.len(), 1);

        let risk = svc
            .risk_summary(Request::new(RiskSummaryRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(risk.certificates_scored, 1);
        assert_eq!(risk.high_risk_count, 1);
    }
}
