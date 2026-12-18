#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Synchronous Rust client for `cip-api`'s REST endpoints.

use serde::de::DeserializeOwned;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct HealthStatus {
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScannedCertificate {
    pub subject: String,
    pub issuer: String,
    pub risk_score: Option<f32>,
    pub findings: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScanResponse {
    pub scanned: usize,
    pub certificates: Vec<ScannedCertificate>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CertificateSummary {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub risk_score: Option<f32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CertificatesResponse {
    pub certificates: Vec<CertificateSummary>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RiskSummary {
    pub certificates_scored: usize,
    pub certificates_unscored: usize,
    pub average_score: f32,
    pub max_score: f32,
    pub high_risk_count: usize,
}

#[derive(Debug)]
pub enum SdkError {
    /// The request never got a response: DNS, connect, or I/O failure.
    Transport(String),
    /// A response came back but with a non-2xx status.
    UnexpectedStatus(u16, String),
    /// The response body wasn't valid JSON, or didn't match the expected shape.
    Decode(String),
}

impl std::fmt::Display for SdkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::UnexpectedStatus(code, body) => write!(f, "unexpected status {code}: {body}"),
            Self::Decode(e) => write!(f, "failed to decode response: {e}"),
        }
    }
}

impl std::error::Error for SdkError {}

/// A `cip-api` client bound to one server's base URL, e.g. `http://127.0.0.1:8080`.
pub struct Client {
    base_url: String,
    bearer_token: Option<String>,
    api_key: Option<String>,
}

impl Client {
    pub fn new(base_url: impl Into<String>) -> Self {
        let mut base_url = base_url.into();
        while base_url.ends_with('/') {
            base_url.pop();
        }
        Self {
            base_url,
            bearer_token: None,
            api_key: None,
        }
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    pub fn health(&self) -> Result<HealthStatus, SdkError> {
        self.get("/health")
    }

    pub fn scan(&self, paths: Vec<String>) -> Result<ScanResponse, SdkError> {
        self.post("/scan", &serde_json::json!({ "paths": paths }))
    }

    pub fn certificates(&self) -> Result<CertificatesResponse, SdkError> {
        self.get("/certificates")
    }

    pub fn risk(&self) -> Result<RiskSummary, SdkError> {
        self.get("/risk")
    }

    fn apply_auth(&self, mut req: ureq::Request) -> ureq::Request {
        if let Some(token) = &self.bearer_token {
            req = req.set("Authorization", &format!("Bearer {token}"));
        }
        if let Some(key) = &self.api_key {
            req = req.set("X-API-Key", key);
        }
        req
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, SdkError> {
        let url = format!("{}{path}", self.base_url);
        match self.apply_auth(ureq::get(&url)).call() {
            Ok(response) => decode(response),
            Err(ureq::Error::Status(code, response)) => Err(SdkError::UnexpectedStatus(
                code,
                response.into_string().unwrap_or_default(),
            )),
            Err(e) => Err(SdkError::Transport(e.to_string())),
        }
    }

    fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T, SdkError> {
        let url = format!("{}{path}", self.base_url);
        match self.apply_auth(ureq::post(&url)).send_json(body.clone()) {
            Ok(response) => decode(response),
            Err(ureq::Error::Status(code, response)) => Err(SdkError::UnexpectedStatus(
                code,
                response.into_string().unwrap_or_default(),
            )),
            Err(e) => Err(SdkError::Transport(e.to_string())),
        }
    }
}

fn decode<T: DeserializeOwned>(response: ureq::Response) -> Result<T, SdkError> {
    let text = response
        .into_string()
        .map_err(|e| SdkError::Decode(e.to_string()))?;
    serde_json::from_str(&text).map_err(|e| SdkError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_trailing_slashes_are_trimmed() {
        let client = Client::new("http://127.0.0.1:8080///");
        assert_eq!(client.base_url, "http://127.0.0.1:8080");
    }

    #[test]
    fn decodes_a_scan_response_shaped_like_cip_apis_output() {
        let body = r#"{
            "scanned": 1,
            "certificates": [
                {"subject": "O=Legacy Corp", "issuer": "O=Legacy Corp", "risk_score": 100.0, "findings": [], "warnings": ["certificate for O=Legacy Corp expired"]}
            ]
        }"#;
        let parsed: ScanResponse = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.scanned, 1);
        assert_eq!(parsed.certificates[0].risk_score, Some(100.0));
        assert_eq!(parsed.certificates[0].warnings.len(), 1);
    }

    #[test]
    fn decodes_a_risk_summary() {
        let body = r#"{"certificates_scored": 2, "certificates_unscored": 0, "average_score": 50.0, "max_score": 100.0, "high_risk_count": 1}"#;
        let parsed: RiskSummary = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.certificates_scored, 2);
        assert_eq!(parsed.high_risk_count, 1);
    }

    #[test]
    fn decodes_a_certificates_list_with_null_risk_score() {
        let body = r#"{"certificates": [{"subject": "CN=x", "issuer": "CN=ca", "not_before": 0, "not_after": 100, "risk_score": null}]}"#;
        let parsed: CertificatesResponse = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.certificates.len(), 1);
        assert!(parsed.certificates[0].risk_score.is_none());
    }

    #[test]
    fn malformed_json_is_a_decode_error_not_a_panic() {
        let result: Result<HealthStatus, _> =
            serde_json::from_str("not json").map_err(|e| SdkError::Decode(e.to_string()));
        assert!(result.is_err());
    }
}
