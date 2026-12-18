//! WebSocket endpoint (`/ws`) mounted inside `cip-api`.
//!
//! - `{"subscribe": true, "token": "...", "api_key": "..."}` streams live [`cip_queue::AlertEvent`] frames.
//! - `{"paths": [...]}` runs an ad-hoc X.509 scan and streams sorted alert frames ending with `{"done": true}`.

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use cip_alert::{alerts_from_compliance, alerts_from_forecasts, alerts_from_risk, AlertEngine};
use cip_analysis_x509::CertRiskModel;
use cip_core::{DigitalTwin, NodeId};
use cip_discovery::DiscoveryEngine;
use cip_discovery_x509::X509PathDiscovery;
use cip_policy::{Policy, PolicyEngine};
use cip_predict::{CertExpiryPredictor, Predictor};
use cip_risk::RiskEngine;
use futures_util::StreamExt;
use serde::Deserialize;

use crate::AppState;

const EXPIRY_LOOKAHEAD: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const HIGH_RISK_THRESHOLD: f32 = 50.0;

pub async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WsRequest {
    Subscribe {
        subscribe: bool,
        token: Option<String>,
        api_key: Option<String>,
    },
    Scan {
        paths: Vec<String>,
    },
}

async fn handle_socket(mut socket: WebSocket, state: AppState) {
    while let Some(Ok(message)) = socket.recv().await {
        match message {
            Message::Close(_) => break,
            Message::Text(text) => match serde_json::from_str::<WsRequest>(text.as_str()) {
                Ok(WsRequest::Subscribe {
                    subscribe: true,
                    token,
                    api_key,
                }) => {
                    let bearer = token.map(|t| format!("Bearer {t}"));
                    let ctx = match state
                        .auth
                        .authenticate_headers(
                            state.store.as_ref(),
                            bearer.as_deref(),
                            api_key.as_deref(),
                            true,
                        )
                        .await
                    {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = socket
                                .send(Message::Text(
                                    serde_json::json!({"error": e.to_string()})
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                            continue;
                        }
                    };
                    let Ok(mut sub) = state.alerts.subscribe(Some(ctx.tenant_id)).await else {
                        let _ = socket
                            .send(Message::Text(
                                serde_json::json!({"error": "failed to subscribe to alert broker"})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                        continue;
                    };
                    while let Some(Ok(ev)) = sub.next().await {
                        let json = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                        if socket.send(Message::Text(json.into())).await.is_err() {
                            return;
                        }
                    }
                }
                Ok(WsRequest::Subscribe {
                    subscribe: false, ..
                }) => {
                    let _ = socket
                        .send(Message::Text(
                            serde_json::json!({"done": true}).to_string().into(),
                        ))
                        .await;
                }
                Ok(WsRequest::Scan { paths }) => {
                    let alerts = tokio::task::spawn_blocking(move || compute_alerts(paths))
                        .await
                        .unwrap_or_else(|e| {
                            vec![serde_json::json!({"error": format!("scan task failed: {e}")})]
                        });
                    for alert in alerts {
                        if socket
                            .send(Message::Text(alert.to_string().into()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    if socket
                        .send(Message::Text(
                            serde_json::json!({"done": true}).to_string().into(),
                        ))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(e) => {
                    let _ = socket
                        .send(Message::Text(
                            serde_json::json!({"error": format!("invalid request: {e}")})
                                .to_string()
                                .into(),
                        ))
                        .await;
                    let _ = socket
                        .send(Message::Text(
                            serde_json::json!({"done": true}).to_string().into(),
                        ))
                        .await;
                }
            },
            _ => {}
        }
    }
}

pub(crate) fn compute_alerts(paths: Vec<String>) -> Vec<serde_json::Value> {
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
    use crate::{build_router, tests::test_state};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as TMessage;

    #[tokio::test]
    async fn ws_route_streams_alerts_for_scan_request() {
        let app = build_router(test_state(true, false).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        let (mut write, mut read) = ws_stream.split();
        let request = serde_json::json!({"paths": ["../../testdata/weak.pem"]}).to_string();
        write.send(TMessage::Text(request)).await.unwrap();

        let mut messages = Vec::new();
        while let Some(Ok(message)) = read.next().await {
            let TMessage::Text(text) = message else {
                continue;
            };
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            if value.get("done").is_some() {
                break;
            }
            messages.push(value);
        }
        assert!(!messages.is_empty());
        assert!(messages.iter().any(|m| m["source"] == "predict"));
    }

    #[test]
    fn compute_alerts_rejects_empty_paths() {
        let alerts = compute_alerts(Vec::new());
        assert!(alerts.iter().any(|a| a.get("error").is_some()));
    }
}
