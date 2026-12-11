#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! WebSocket streaming server: accepts `{"paths": [...]}` JSON text frames,
//! streams one JSON frame per computed `Alert` in severity order, and ends
//! each batch with `{"done": true}`.

use std::time::Duration;

use cip_alert::{alerts_from_compliance, alerts_from_forecasts, alerts_from_risk, AlertEngine};
use cip_analysis_x509::CertRiskModel;
use cip_core::{DigitalTwin, NodeId};
use cip_discovery::DiscoveryEngine;
use cip_discovery_x509::X509PathDiscovery;
use cip_policy::{Policy, PolicyEngine};
use cip_predict::{CertExpiryPredictor, Predictor};
use cip_risk::RiskEngine;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

const DEFAULT_PORT: u16 = 9001;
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
    let listener = TcpListener::bind((bind_addr.as_str(), port)).await?;
    println!("cip-ws listening on ws://{bind_addr}:{port}");

    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(handle_connection(stream));
    }
}

#[derive(Deserialize)]
struct ScanRequest {
    paths: Vec<String>,
}

async fn handle_connection(stream: TcpStream) {
    let ws = match tokio_tungstenite::accept_async(stream).await {
        Ok(ws) => ws,
        Err(e) => {
            eprintln!("cip-ws: handshake failed: {e}");
            return;
        }
    };
    let (mut write, mut read) = ws.split();
    while let Some(Ok(message)) = read.next().await {
        match message {
            Message::Close(_) => break,
            Message::Text(text) => {
                let alerts = match serde_json::from_str::<ScanRequest>(&text) {
                    Ok(request) => {
                        let paths = request.paths;
                        tokio::task::spawn_blocking(move || compute_alerts(paths))
                            .await
                            .unwrap_or_else(|e| {
                                vec![serde_json::json!({"error": format!("scan task failed: {e}")})]
                            })
                    }
                    Err(e) => vec![serde_json::json!({"error": format!("invalid request: {e}")})],
                };
                for alert in alerts {
                    if write.send(Message::Text(alert.to_string())).await.is_err() {
                        return;
                    }
                }
                if write
                    .send(Message::Text(serde_json::json!({"done": true}).to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            _ => {}
        }
    }
}

fn compute_alerts(paths: Vec<String>) -> Vec<serde_json::Value> {
    if paths.is_empty() {
        return vec![serde_json::json!({"error": "expected at least one path"})];
    }
    let mut twin = DigitalTwin::new();
    if let Err(e) = discover(&mut twin, paths) {
        return vec![serde_json::json!({"error": format!("discovery failed: {e}")})];
    }
    score_every_certificate(&mut twin);
    let _ = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
    let forecasts = CertExpiryPredictor::new(EXPIRY_LOOKAHEAD).predict(&twin);

    let mut engine = AlertEngine::new();
    engine.ingest(alerts_from_forecasts(&forecasts));
    engine.ingest(alerts_from_risk(&twin, HIGH_RISK_THRESHOLD));
    engine.ingest(alerts_from_compliance(&twin));

    engine
        .into_sorted()
        .into_iter()
        .map(|alert| {
            serde_json::json!({
                "severity": format!("{:?}", alert.severity),
                "source": alert.source,
                "message": alert.message,
            })
        })
        .collect()
}

fn discover(twin: &mut DigitalTwin, paths: Vec<String>) -> Result<(), String> {
    let mut discovery = DiscoveryEngine::new();
    discovery.register(Box::new(X509PathDiscovery::new(
        paths.into_iter().map(Into::into).collect(),
    )));
    discovery.run_all(twin).map(|_| ()).map_err(|e| e.0)
}

fn score_every_certificate(twin: &mut DigitalTwin) {
    let mut risk = RiskEngine::new();
    risk.register(Box::new(CertRiskModel));
    let ids: Vec<NodeId> = twin.certificates.keys().copied().collect();
    for id in ids {
        let Ok(assessment) = risk.assess(twin, id) else {
            continue;
        };
        if let Some(cert) = twin.certificates.get_mut(&id) {
            cert.meta.risk_score = Some(assessment.score);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streams_one_alert_message_per_alert_over_a_real_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(handle_connection(stream));
            }
        });

        let (ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let (mut write, mut read) = ws_stream.split();
        let request = serde_json::json!({"paths": ["../../testdata/weak.pem"]}).to_string();
        write.send(Message::Text(request)).await.unwrap();

        let mut messages = Vec::new();
        while let Some(Ok(message)) = read.next().await {
            let Message::Text(text) = message else {
                continue;
            };
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            if value.get("done").is_some() {
                break;
            }
            messages.push(value);
        }
        assert!(
            !messages.is_empty(),
            "expected at least one alert for the expired weak cert"
        );
        assert!(messages.iter().any(|m| m["source"] == "predict"));
    }

    #[test]
    fn compute_alerts_rejects_empty_paths() {
        let alerts = compute_alerts(Vec::new());
        assert!(alerts.iter().any(|a| a.get("error").is_some()));
    }

    #[test]
    fn compute_alerts_returns_an_error_payload_for_bad_discovery() {
        let alerts = compute_alerts(vec!["/nonexistent/path/does-not-exist.pem".to_string()]);
        assert!(alerts.iter().any(|a| a.get("error").is_some()));
    }
}
