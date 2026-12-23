use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::Stream;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum QueueError {
    #[error("queue connection error: {0}")]
    Connection(String),
    #[error("queue publish/enqueue error: {0}")]
    Publish(String),
    #[error("queue subscribe error: {0}")]
    Subscribe(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("unsupported queue backend URL: {0}")]
    UnsupportedBackend(String),
    #[error("scan job {job_id} exhausted max attempts: {reason}")]
    Exhausted { job_id: Uuid, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanJobMessage {
    pub job_id: Uuid,
    pub tenant_id: Uuid,
    pub schedule_id: Option<Uuid>,
    pub kind: String,
    pub targets: Vec<String>,
    pub paths: Vec<String>,
    pub traceparent: Option<String>,
    pub attempt: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub severity: String,
    pub source: String,
    pub subject_label: String,
    pub message: String,
    pub observed_at: i64,
    pub traceparent: Option<String>,
}

pub type AckFn =
    Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = Result<(), QueueError>> + Send>> + Send>;
pub type NackFn = Box<
    dyn FnOnce(Option<Duration>) -> Pin<Box<dyn Future<Output = Result<(), QueueError>> + Send>>
        + Send,
>;

/// Extends the time the broker waits for an ack before redelivering.
pub type KeepaliveFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), QueueError>> + Send>> + Send + Sync>;

pub struct QueueDelivery {
    pub job: ScanJobMessage,
    /// Set by brokers that redeliver after a timeout. Call it regularly while
    /// working on the job.
    pub keepalive: Option<KeepaliveFn>,
    ack_fn: Option<AckFn>,
    nack_fn: Option<NackFn>,
}

impl QueueDelivery {
    pub fn new(job: ScanJobMessage, ack_fn: AckFn, nack_fn: NackFn) -> Self {
        Self {
            job,
            keepalive: None,
            ack_fn: Some(ack_fn),
            nack_fn: Some(nack_fn),
        }
    }

    pub fn with_keepalive(mut self, keepalive: KeepaliveFn) -> Self {
        self.keepalive = Some(keepalive);
        self
    }

    pub async fn ack(mut self) -> Result<(), QueueError> {
        if let Some(f) = self.ack_fn.take() {
            f().await
        } else {
            Ok(())
        }
    }

    pub async fn nack(mut self, delay: Option<Duration>) -> Result<(), QueueError> {
        if let Some(f) = self.nack_fn.take() {
            f(delay).await
        } else {
            Ok(())
        }
    }
}

pub type DeliveryStream = Pin<Box<dyn Stream<Item = Result<QueueDelivery, QueueError>> + Send>>;
pub type AlertStream = Pin<Box<dyn Stream<Item = Result<AlertEvent, QueueError>> + Send>>;
