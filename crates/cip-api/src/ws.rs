//! WebSocket endpoint (`/ws`) mounted inside `cip-api`.
//!
//! - `{"subscribe": true, "token": "...", "api_key": "..."}` streams live [`cip_queue::AlertEvent`] frames
//!   until the credentials stop being valid, then sends an `error` frame and closes.
//! - `{"paths": [...], "token": "...", "api_key": "..."}` runs an ad-hoc X.509 scan (Operator role or
//!   higher, as on the REST scan routes) and streams sorted alert frames ending with `{"done": true}`.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use cip_alert::{
    alerts_from_compliance, alerts_from_forecasts, alerts_from_risk, alerts_from_trust, AlertEngine,
};
use cip_analysis_x509::CertRiskModel;
use cip_auth::Action;
use cip_core::{DigitalTwin, NodeId};
use cip_discovery::DiscoveryEngine;
use cip_discovery_x509::X509PathDiscovery;
use cip_policy::{Policy, PolicyEngine};
use cip_predict::{CertExpiryPredictor, Predictor};
use cip_risk::RiskEngine;
use cip_worker::ScanPolicy;
use futures_util::StreamExt;
use serde::Deserialize;

use crate::alert_feed::{self, Credentials, FeedError};
use crate::AppState;

const EXPIRY_LOOKAHEAD: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const HIGH_RISK_THRESHOLD: f32 = 50.0;

pub async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.max_message_size(crate::MAX_SCAN_BODY_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state))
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
        token: Option<String>,
        api_key: Option<String>,
    },
}

fn credentials(token: Option<String>, api_key: Option<String>) -> Credentials {
    Credentials {
        authorization: token.map(|t| format!("Bearer {t}")),
        api_key,
        session: None,
        demo_fallback: true,
    }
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
                    let credentials = credentials(token, api_key);
                    let ctx = match credentials.authorize(&state, Action::ReadAlerts).await {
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
                    let Ok(feed) =
                        alert_feed::subscribe(state.clone(), credentials, ctx.tenant_id).await
                    else {
                        let _ = socket
                            .send(Message::Text(
                                serde_json::json!({"error": "failed to subscribe to alert broker"})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                        continue;
                    };
                    tokio::pin!(feed);
                    loop {
                        tokio::select! {
                            item = feed.next() => match item {
                                Some(Ok(ev)) => {
                                    let json = serde_json::to_string(&ev)
                                        .unwrap_or_else(|_| "{}".to_string());
                                    if socket.send(Message::Text(json.into())).await.is_err() {
                                        return;
                                    }
                                }
                                Some(Err(FeedError::Access(e))) => {
                                    let error = serde_json::json!({"error": e.to_string()});
                                    let _ = socket
                                        .send(Message::Text(error.to_string().into()))
                                        .await;
                                    let _ = socket.send(Message::Close(None)).await;
                                    return;
                                }
                                Some(Err(FeedError::Broker)) => {
                                    tracing::warn!(
                                        "websocket alert feed lost an alert; continuing subscription"
                                    );
                                    let warning = serde_json::json!({
                                        "warning": "alert feed lagged; some alerts may have been missed"
                                    });
                                    if socket
                                        .send(Message::Text(warning.to_string().into()))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                                None => break,
                            },
                            // Notices a client that left, so its checks stop too.
                            incoming = socket.recv() => {
                                if matches!(incoming, None | Some(Err(_) | Ok(Message::Close(_)))) {
                                    return;
                                }
                            }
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
                Ok(WsRequest::Scan {
                    paths,
                    token,
                    api_key,
                }) => {
                    let authorized = credentials(token, api_key)
                        .authorize(&state, Action::RunScan)
                        .await;
                    let policy = Arc::clone(&state.policy);
                    let alerts = match authorized {
                        Ok(_) => tokio::task::spawn_blocking(move || {
                            compute_alerts(&policy, paths)
                        })
                        .await
                        .unwrap_or_else(|e| {
                            vec![serde_json::json!({"error": format!("scan task failed: {e}")})]
                        }),
                        Err(e) => vec![serde_json::json!({"error": e.to_string()})],
                    };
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

pub(crate) fn compute_alerts(policy: &ScanPolicy, paths: Vec<String>) -> Vec<serde_json::Value> {
    if paths.is_empty() {
        return vec![serde_json::json!({"error": "expected at least one path"})];
    }
    let mut twin = DigitalTwin::new();
    if let Err(e) = discover(policy, &mut twin, paths) {
        return vec![serde_json::json!({"error": format!("discovery failed: {e}")})];
    }
    score_every_certificate(&mut twin);
    let _ = PolicyEngine::new(Policy::baseline()).evaluate(&mut twin);
    let forecasts = CertExpiryPredictor::new(EXPIRY_LOOKAHEAD).predict(&twin);

    let mut engine = AlertEngine::new();
    engine.ingest(alerts_from_forecasts(&forecasts));
    engine.ingest(alerts_from_risk(&twin, HIGH_RISK_THRESHOLD));
    engine.ingest(alerts_from_compliance(&twin));
    engine.ingest(alerts_from_trust(&twin));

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

fn discover(policy: &ScanPolicy, twin: &mut DigitalTwin, paths: Vec<String>) -> Result<(), String> {
    policy.check_paths(&paths)?;
    let mut discovery = DiscoveryEngine::new();
    discovery.register(Box::new(
        X509PathDiscovery::new(paths.into_iter().map(Into::into).collect())
            .within(policy.scan_roots.clone()),
    ));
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
    use cip_auth::AuthService;
    use cip_storage::Role;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as TMessage;

    /// Sends one request over a real socket and collects frames up to `done`.
    async fn exchange(state: AppState, request: serde_json::Value) -> Vec<serde_json::Value> {
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        let (mut write, mut read) = ws_stream.split();
        write
            .send(TMessage::Text(request.to_string()))
            .await
            .unwrap();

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
        messages
    }

    async fn api_key(state: &AppState, role: Role) -> String {
        let tenant = state.store.create_tenant("ws", "WS", false).await.unwrap();
        let (plaintext, prefix, hash) = AuthService::generate_api_key();
        state
            .store
            .create_api_key(tenant.id, "ws", &prefix, &hash, role)
            .await
            .unwrap();
        plaintext
    }

    #[tokio::test]
    async fn ws_route_streams_alerts_for_operator_scan_request() {
        let state = test_state(true, false).await;
        let key = api_key(&state, Role::Operator).await;
        let messages = exchange(
            state,
            serde_json::json!({"paths": ["../../testdata/weak.pem"], "api_key": key}),
        )
        .await;
        assert!(messages.iter().any(|m| m["source"] == "predict"));
    }

    #[tokio::test]
    async fn ws_scan_requires_operator_credentials() {
        let paths = serde_json::json!(["../../testdata/weak.pem"]);

        // Anonymous, with and without the public demo's read-only fallback.
        for demo in [false, true] {
            let state = test_state(demo, false).await;
            let messages = exchange(state, serde_json::json!({"paths": paths})).await;
            assert_eq!(messages.len(), 1, "{messages:?}");
            assert!(messages[0].get("error").is_some());
        }

        let state = test_state(false, false).await;
        let key = api_key(&state, Role::Viewer).await;
        let messages = exchange(state, serde_json::json!({"paths": paths, "api_key": key})).await;
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0]["error"]
            .as_str()
            .unwrap()
            .contains("insufficient permissions"));
    }

    #[tokio::test]
    async fn revoked_key_closes_an_open_subscription() {
        let state = test_state(false, false).await;
        let key = api_key(&state, Role::Viewer).await;
        let record = state
            .store
            .find_api_key_by_hash(&cip_auth::hash_api_key(&key))
            .await
            .unwrap()
            .unwrap();
        let alert = crate::tests::alert_for(record.tenant_id);

        let request = serde_json::json!({"subscribe": true, "api_key": key});
        let messages = tokio::spawn(exchange(state.clone(), request));
        // Publishing needs a subscriber, so repeat until the socket has one.
        let publisher = async {
            for _ in 0..30 {
                state.alerts.publish(&alert).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            state
                .store
                .revoke_api_key(record.tenant_id, record.id)
                .await
                .unwrap();
            loop {
                state.alerts.publish(&alert).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let messages = tokio::select! {
            messages = messages => messages.unwrap(),
            _ = publisher => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(20)) => panic!("still subscribed"),
        };
        assert_eq!(messages[0]["message"], "test alert");
        assert!(messages.last().unwrap().get("error").is_some());
    }

    #[test]
    fn compute_alerts_rejects_empty_paths() {
        let alerts = compute_alerts(&ScanPolicy::default(), Vec::new());
        assert!(alerts.iter().any(|a| a.get("error").is_some()));
    }

    struct LagOnceBroker {
        alert: cip_queue::AlertEvent,
    }

    impl cip_queue::AlertBroker for LagOnceBroker {
        fn backend_name(&self) -> &'static str {
            "lag-once-test"
        }

        fn publish<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _event: &'life1 cip_queue::AlertEvent,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), cip_queue::QueueError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn subscribe<'life0, 'async_trait>(
            &'life0 self,
            _tenant_id: Option<uuid::Uuid>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<cip_queue::AlertStream, cip_queue::QueueError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let alert = self.alert.clone();
            Box::pin(async move {
                let items = vec![
                    Err(cip_queue::QueueError::Subscribe("lagged".to_string())),
                    Ok(alert),
                ];
                Ok(Box::pin(futures_util::stream::iter(items)) as cip_queue::AlertStream)
            })
        }
    }

    #[tokio::test]
    async fn broker_error_warns_and_keeps_subscription_open() {
        let mut state = test_state(false, false).await;
        let tenant = state
            .store
            .create_tenant("lag", "Lag", false)
            .await
            .unwrap();
        let (key, prefix, hash) = AuthService::generate_api_key();
        state
            .store
            .create_api_key(tenant.id, "lag", &prefix, &hash, Role::Viewer)
            .await
            .unwrap();
        state.alerts = Arc::new(LagOnceBroker {
            alert: crate::tests::alert_for(tenant.id),
        });

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        let (mut write, mut read) = ws_stream.split();
        write
            .send(TMessage::Text(
                serde_json::json!({"subscribe": true, "api_key": key}).to_string(),
            ))
            .await
            .unwrap();

        let mut received = Vec::new();
        for _ in 0..2 {
            let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
                .await
                .expect("timed out waiting for ws frame")
                .unwrap()
                .unwrap();
            if let TMessage::Text(text) = msg {
                received.push(serde_json::from_str::<serde_json::Value>(&text).unwrap());
            }
        }
        assert_eq!(received.len(), 2);
        assert!(received[0].get("warning").is_some(), "{received:?}");
        assert_eq!(received[1]["message"], "test alert", "{received:?}");
    }
}
