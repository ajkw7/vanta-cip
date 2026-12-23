use std::sync::Arc;
use std::time::Duration;

use async_nats::jetstream;
use async_nats::jetstream::consumer::PullConsumer;
use async_nats::jetstream::stream::{Config as StreamConfig, RetentionPolicy};
use async_nats::jetstream::AckKind;
use async_nats::HeaderMap;
use async_trait::async_trait;
use futures_util::StreamExt;
use uuid::Uuid;

use crate::types::{
    AlertEvent, AlertStream, DeliveryStream, QueueDelivery, QueueError, ScanJobMessage,
};
use crate::{AlertBroker, ScanQueue};

const DEFAULT_STREAM_NAME: &str = "CIP_SCANS";
const DEFAULT_SUBJECT_PREFIX: &str = "cip.scans";
const MAX_DELIVERIES: i64 = 5;
const ACK_WAIT: Duration = Duration::from_secs(60);
/// How long one request for a message waits on the server before asking again.
const PULL_EXPIRY: Duration = Duration::from_secs(30);

/// NATS JetStream-backed [`ScanQueue`] + NATS Core pub/sub [`AlertBroker`].
pub struct NatsQueue {
    client: async_nats::Client,
    js: jetstream::Context,
    stream_name: String,
    subject_prefix: String,
    ack_wait: Duration,
}

impl NatsQueue {
    pub async fn connect(url: &str) -> Result<Self, QueueError> {
        Self::connect_with_stream(url, DEFAULT_STREAM_NAME, DEFAULT_SUBJECT_PREFIX).await
    }

    pub async fn connect_with_stream(
        url: &str,
        stream_name: &str,
        subject_prefix: &str,
    ) -> Result<Self, QueueError> {
        let client = async_nats::connect(url)
            .await
            .map_err(|e| QueueError::Connection(e.to_string()))?;
        let js = jetstream::new(client.clone());

        let wildcard = format!("{subject_prefix}.>");
        let _stream = js
            .get_or_create_stream(StreamConfig {
                name: stream_name.to_string(),
                subjects: vec![wildcard],
                retention: RetentionPolicy::WorkQueue,
                max_messages: 100_000,
                max_bytes: 256 * 1024 * 1024,
                max_age: Duration::from_secs(24 * 60 * 60),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                QueueError::Connection(format!("failed to ensure JetStream stream: {e}"))
            })?;

        Ok(Self {
            client,
            js,
            stream_name: stream_name.to_string(),
            subject_prefix: subject_prefix.to_string(),
            ack_wait: ACK_WAIT,
        })
    }

    /// How long a worker may be silent before its job goes to another. One minute by default.
    #[must_use]
    pub fn with_ack_wait(mut self, ack_wait: Duration) -> Self {
        self.ack_wait = ack_wait;
        self
    }
}

#[async_trait]
impl ScanQueue for NatsQueue {
    fn backend_name(&self) -> &'static str {
        "nats"
    }

    async fn enqueue(&self, job: &ScanJobMessage) -> Result<(), QueueError> {
        let subject = format!("{}.{}", self.subject_prefix, job.tenant_id);
        let payload = serde_json::to_vec(job)?;
        let mut headers = HeaderMap::new();
        if let Some(tp) = &job.traceparent {
            headers.insert("traceparent", tp.as_str());
        }
        let ack = self
            .js
            .publish_with_headers(subject, headers, payload.into())
            .await
            .map_err(|e| QueueError::Publish(e.to_string()))?;
        ack.await.map_err(|e| QueueError::Publish(e.to_string()))?;
        Ok(())
    }

    async fn subscribe(&self, group: &str, _consumer: &str) -> Result<DeliveryStream, QueueError> {
        let stream = self
            .js
            .get_stream(&self.stream_name)
            .await
            .map_err(|e| QueueError::Subscribe(e.to_string()))?;

        let consumer: PullConsumer = stream
            // This also updates a consumer that an older version created.
            .create_consumer(jetstream::consumer::pull::Config {
                durable_name: Some(group.to_string()),
                ack_wait: self.ack_wait,
                // The last one runs no job. It tells us that the others all failed.
                max_deliver: MAX_DELIVERIES + 1,
                ..Default::default()
            })
            .await
            .map_err(|e| QueueError::Subscribe(e.to_string()))?;

        // Asks for one message each time the caller wants one. `ack_wait` starts
        // when the server sends a message, so one buffered here could expire and
        // be redelivered before its job starts.
        let messages = futures_util::stream::unfold(consumer, |consumer| async move {
            loop {
                let pull = consumer
                    .batch()
                    .max_messages(1)
                    .expires(PULL_EXPIRY)
                    .messages()
                    .await;
                let next = match pull {
                    Ok(mut batch) => batch.next().await,
                    Err(e) => Some(Err(e.into())),
                };
                if let Some(res) = next {
                    return Some((res, consumer));
                }
            }
        });

        let mapped = messages.filter_map(|res: Result<_, async_nats::Error>| async move {
            match res {
                Ok(msg) => {
                    let mut job: ScanJobMessage = match serde_json::from_slice(&msg.payload) {
                        Ok(j) => j,
                        Err(e) => {
                            let _ = msg.ack().await;
                            return Some(Err(QueueError::Serde(e)));
                        }
                    };
                    let delivered = msg.info().ok().map_or(1, |info| info.delivered);
                    if delivered > MAX_DELIVERIES {
                        let _ = msg.ack().await;
                        return Some(Err(QueueError::Exhausted {
                            job_id: job.job_id,
                            reason: format!(
                                "exceeded max attempts ({MAX_DELIVERIES}) after {delivered} deliveries"
                            ),
                        }));
                    }
                    job.attempt = u32::try_from(delivered.saturating_sub(1)).unwrap_or(0);
                    if job.traceparent.is_none() {
                        if let Some(headers) = &msg.headers {
                            if let Some(tp) = headers.get("traceparent") {
                                job.traceparent = Some(tp.to_string());
                            }
                        }
                    }
                    let ack_msg = msg.clone();
                    let progress_msg = msg.clone();
                    let nack_msg = msg;
                    let delivery = QueueDelivery::new(
                        job,
                        Box::new(move || {
                            Box::pin(async move {
                                ack_msg
                                    .ack()
                                    .await
                                    .map_err(|e| QueueError::Publish(e.to_string()))
                            })
                        }),
                        Box::new(move |delay: Option<Duration>| {
                            Box::pin(async move {
                                nack_msg
                                    .ack_with(AckKind::Nak(delay))
                                    .await
                                    .map_err(|e| QueueError::Publish(e.to_string()))
                            })
                        }),
                    )
                    .with_keepalive(Arc::new(move || {
                        let msg = progress_msg.clone();
                        Box::pin(async move {
                            msg.ack_with(AckKind::Progress)
                                .await
                                .map_err(|e| QueueError::Publish(e.to_string()))
                        })
                    }));
                    Some(Ok(delivery))
                }
                Err(e) => Some(Err(QueueError::Subscribe(e.to_string()))),
            }
        });

        Ok(Box::pin(mapped))
    }

    async fn health_check(&self) -> Result<(), QueueError> {
        self.client
            .flush()
            .await
            .map_err(|e| QueueError::Connection(e.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl AlertBroker for NatsQueue {
    fn backend_name(&self) -> &'static str {
        "nats"
    }

    async fn publish(&self, event: &AlertEvent) -> Result<(), QueueError> {
        let subject = format!("cip.alerts.{}", event.tenant_id);
        let payload = serde_json::to_vec(event)?;
        self.client
            .publish(subject, payload.into())
            .await
            .map_err(|e| QueueError::Publish(e.to_string()))?;
        self.client
            .flush()
            .await
            .map_err(|e| QueueError::Publish(e.to_string()))?;
        Ok(())
    }

    async fn subscribe(&self, tenant_id: Option<Uuid>) -> Result<AlertStream, QueueError> {
        let subject = match tenant_id {
            Some(id) => format!("cip.alerts.{id}"),
            None => "cip.alerts.*".to_string(),
        };
        let sub = self
            .client
            .subscribe(subject)
            .await
            .map_err(|e| QueueError::Subscribe(e.to_string()))?;

        let stream = sub.map(|msg| {
            let ev: AlertEvent = serde_json::from_slice(&msg.payload)?;
            Ok(ev)
        });
        Ok(Box::pin(stream))
    }
}
