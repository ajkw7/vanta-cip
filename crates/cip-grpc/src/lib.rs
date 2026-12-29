#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! gRPC service backed by [`cip_storage::TwinStore`] and [`cip_auth::AuthService`].

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use cip_auth::{Action, AuthContext, AuthError, AuthService, Resource};
use cip_queue::AlertBroker;
use cip_storage::{CertFilter, Page, TwinStore};
use cip_telemetry::CipMetrics;
use cip_worker::ScanPolicy;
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

pub struct CipService {
    store: Arc<dyn TwinStore>,
    auth: Arc<AuthService>,
    policy: Arc<ScanPolicy>,
    alerts: Arc<dyn AlertBroker>,
    metrics: Arc<CipMetrics>,
}

pub fn build_service(
    store: Arc<dyn TwinStore>,
    auth: Arc<AuthService>,
    policy: Arc<ScanPolicy>,
    alerts: Arc<dyn AlertBroker>,
    metrics: Arc<CipMetrics>,
) -> CipServer<CipService> {
    CipServer::new(CipService {
        store,
        auth,
        policy,
        alerts,
        metrics,
    })
}

pub async fn serve(
    addr: SocketAddr,
    service: CipServer<CipService>,
) -> Result<(), tonic::transport::Error> {
    tracing::info!("cip-grpc listening on {addr}");
    tonic::transport::Server::builder()
        .add_service(service)
        .serve(addr)
        .await
}

fn map_auth_err(err: AuthError) -> Status {
    match err {
        AuthError::Unauthorized(m) => Status::unauthenticated(m),
        AuthError::Forbidden(m) => Status::permission_denied(m),
        AuthError::DemoReadOnly | AuthError::StepUpRequired => {
            Status::permission_denied(err.to_string())
        }
        AuthError::Internal(m) => Status::internal(m),
    }
}

/// Authenticates the caller and asks the policies whether they may do `action`.
async fn authorize_metadata<T>(
    svc: &CipService,
    req: &Request<T>,
    action: Action,
) -> Result<AuthContext, AuthError> {
    let meta = req.metadata();
    let auth_header = meta.get("authorization").and_then(|v| v.to_str().ok());
    let api_key = meta.get("x-api-key").and_then(|v| v.to_str().ok());
    let store = svc.store.as_ref();
    let ctx = svc
        .auth
        .authenticate_headers(store, auth_header, api_key, true)
        .await?;
    let resource = Resource::own(&ctx, action);
    svc.auth.authorize(store, &ctx, action, &resource).await?;
    Ok(ctx)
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
        let ctx = authorize_metadata(self, &request, Action::RunScan)
            .await
            .map_err(map_auth_err)?;

        let paths = request.into_inner().paths;
        if paths.is_empty() {
            return Err(Status::invalid_argument("expected at least one path"));
        }

        self.policy
            .check_paths(&paths)
            .map_err(Status::invalid_argument)?;

        let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let twin = cip_worker::run_discovery_and_analysis(
            &self.store,
            &self.policy,
            path_bufs,
            Vec::new(),
        )
        .await
        .map_err(Status::internal)?;

        cip_worker::store_scan_and_publish(
            &self.store,
            &self.alerts,
            &self.metrics,
            ctx.tenant_id,
            &twin,
        )
        .await
        .map_err(|e| Status::internal(e.to_string()))?;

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

        Ok(Response::new(ScanResponse {
            scanned: certificates.len() as u32,
            certificates,
        }))
    }

    async fn list_certificates(
        &self,
        request: Request<ListCertificatesRequest>,
    ) -> Result<Response<ListCertificatesResponse>, Status> {
        let ctx = authorize_metadata(self, &request, Action::ReadInventory)
            .await
            .map_err(map_auth_err)?;
        let paging = request.into_inner();
        let size = |n: Option<u32>| n.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        let page = Page::request(size(paging.limit), size(paging.offset), None)
            .map_err(Status::invalid_argument)?;
        let certs = self
            .store
            .page_certificates(ctx.tenant_id, &CertFilter::default(), page)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let certificates = certs
            .items
            .into_iter()
            .map(|c| CertificateSummary {
                subject: c.subject,
                issuer: c.issuer,
                not_before: c.not_before.timestamp(),
                not_after: c.not_after.timestamp(),
                risk_score: c.risk_score,
            })
            .collect();

        Ok(Response::new(ListCertificatesResponse {
            certificates,
            total: u32::try_from(certs.total).unwrap_or(u32::MAX),
        }))
    }

    async fn risk_summary(
        &self,
        request: Request<RiskSummaryRequest>,
    ) -> Result<Response<RiskSummaryResponse>, Status> {
        let ctx = authorize_metadata(self, &request, Action::ReadInventory)
            .await
            .map_err(map_auth_err)?;
        let summary = self
            .store
            .risk_summary(ctx.tenant_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(RiskSummaryResponse {
            certificates_scored: summary.certificates_scored as u32,
            certificates_unscored: summary.certificates_unscored as u32,
            average_score: summary.average_score,
            max_score: summary.max_score,
            high_risk_count: summary.high_risk_count as u32,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_auth::AuthConfig;
    use cip_queue::connect_queue;
    use cip_storage::{MemoryStore, Role};
    use tonic::Code;

    #[tokio::test]
    async fn scans_need_an_operator_and_reads_do_not() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let tenant = store.create_tenant("a", "A", false).await.unwrap();
        let config = AuthConfig::with_ed25519(3600, true, false).unwrap();
        let service = CipService {
            store: Arc::clone(&store),
            auth: Arc::new(AuthService::new(config)),
            policy: Arc::new(ScanPolicy::default()),
            alerts: connect_queue(Some("memory://")).await.unwrap().alerts,
            metrics: Arc::new(CipMetrics::new("cip-grpc-test").unwrap()),
        };
        // An operator gets as far as the missing path; the last is the demo.
        for (role, code) in [
            (Some(Role::Viewer), Code::PermissionDenied),
            (Some(Role::Operator), Code::InvalidArgument),
            (Some(Role::Admin), Code::InvalidArgument),
            (None, Code::PermissionDenied),
        ] {
            let mut scan = Request::new(ScanRequest { paths: Vec::new() });
            let mut read = Request::new(RiskSummaryRequest {});
            if let Some(role) = role {
                let (key, prefix, hash) = AuthService::generate_api_key();
                store
                    .create_api_key(tenant.id, "k", &prefix, &hash, role)
                    .await
                    .unwrap();
                scan.metadata_mut()
                    .insert("x-api-key", key.parse().unwrap());
                read.metadata_mut()
                    .insert("x-api-key", key.parse().unwrap());
            }
            assert_eq!(service.scan(scan).await.unwrap_err().code(), code);
            assert!(service.risk_summary(read).await.is_ok(), "{role:?}");
        }
    }
}
