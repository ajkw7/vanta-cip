use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use redis::aio::MultiplexedConnection;
use redis::streams::{
    StreamAutoClaimOptions, StreamAutoClaimReply, StreamReadOptions, StreamReadReply,
};
use redis::AsyncCommands;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::types::{
    AlertEvent, AlertStream, DeliveryStream, QueueDelivery, QueueError, ScanJobMessage,
};
use crate::{AlertBroker, ScanQueue};

const STREAM_KEY: &str = "cip:scans";
const DLQ_KEY: &str = "cip:scans:dlq";
const MAX_ATTEMPTS: u32 = 5;

/// Valkey / Redis-compatible [`ScanQueue`] (Streams + `XAUTOCLAIM` recovery + DLQ)
/// and [`AlertBroker`] (Pub/Sub).
pub struct ValkeyQueue {
    client: redis::Client,
    conn: MultiplexedConnection,
}

impl ValkeyQueue {
    pub async fn connect(url: &str) -> Result<Self, QueueError> {
        let normalized = if let Some(rest) = url.strip_prefix("valkey://") {
            format!("redis://{rest}")
        } else if let Some(rest) = url.strip_prefix("valkeys://") {
            format!("rediss://{rest}")
        } else {
            url.to_string()
        };

        let client =
            redis::Client::open(normalized).map_err(|e| QueueError::Connection(e.to_string()))?;
        let conn = client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| QueueError::Connection(e.to_string()))?;
        Ok(Self { client, conn })
    }
}

#[async_trait]
impl ScanQueue for ValkeyQueue {
    fn backend_name(&self) -> &'static str {
        "valkey"
    }

    async fn enqueue(&self, job: &ScanJobMessage) -> Result<(), QueueError> {
        let mut conn = self.conn.clone();
        let payload = serde_json::to_string(job)?;
        redis::cmd("XADD")
            .arg(STREAM_KEY)
            .arg("MAXLEN")
            .arg("~")
            .arg(100_000)
            .arg("*")
            .arg("payload")
            .arg(payload)
            .query_async::<String>(&mut conn)
            .await
            .map_err(|e| QueueError::Publish(e.to_string()))?;
        Ok(())
    }

    async fn subscribe(&self, group: &str, consumer: &str) -> Result<DeliveryStream, QueueError> {
        let mut setup_conn = self.conn.clone();
        let create_res: redis::RedisResult<()> = redis::cmd("XGROUP")
            .arg("CREATE")
            .arg(STREAM_KEY)
            .arg(group)
            .arg("0")
            .arg("MKSTREAM")
            .query_async(&mut setup_conn)
            .await;
        if let Err(err) = create_res {
            if !err.to_string().contains("BUSYGROUP") {
                return Err(QueueError::Subscribe(err.to_string()));
            }
        }

        let (tx, rx) = mpsc::channel::<Result<QueueDelivery, QueueError>>(64);
        let mut poll_conn = self.conn.clone();
        let group_owned = group.to_string();
        let consumer_owned = consumer.to_string();

        tokio::spawn(async move {
            loop {
                if tx.is_closed() {
                    break;
                }

                // 1. Reclaim stale unacked deliveries (>60s idle) from crashed workers.
                let autoclaim_opts = StreamAutoClaimOptions::default().count(10);
                let reclaimed: redis::RedisResult<StreamAutoClaimReply> = redis::cmd("XAUTOCLAIM")
                    .arg(STREAM_KEY)
                    .arg(&group_owned)
                    .arg(&consumer_owned)
                    .arg(60_000)
                    .arg("0-0")
                    .arg("COUNT")
                    .arg(10)
                    .query_async(&mut poll_conn)
                    .await;
                let _ = autoclaim_opts;

                if let Ok(reply) = reclaimed {
                    for entry in reply.claimed {
                        if let Some(delivery) =
                            build_valkey_delivery(&poll_conn, &group_owned, entry.id, &entry.map)
                        {
                            if tx.send(delivery).await.is_err() {
                                return;
                            }
                        }
                    }
                }

                // 2. Read new entries for this consumer group.
                let opts = StreamReadOptions::default()
                    .group(&group_owned, &consumer_owned)
                    .count(10)
                    .block(2000);
                let read_res: redis::RedisResult<StreamReadReply> =
                    poll_conn.xread_options(&[STREAM_KEY], &[">"], &opts).await;

                match read_res {
                    Ok(reply) => {
                        for key in reply.keys {
                            for entry in key.ids {
                                if let Some(delivery) = build_valkey_delivery(
                                    &poll_conn,
                                    &group_owned,
                                    entry.id,
                                    &entry.map,
                                ) {
                                    if tx.send(delivery).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(QueueError::Subscribe(e.to_string()))).await;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        Ok(Box::pin(stream))
    }

    async fn health_check(&self) -> Result<(), QueueError> {
        let mut conn = self.conn.clone();
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| QueueError::Connection(e.to_string()))?;
        if pong.eq_ignore_ascii_case("PONG") {
            Ok(())
        } else {
            Err(QueueError::Connection(format!(
                "unexpected PING reply: {pong}"
            )))
        }
    }
}

fn build_valkey_delivery(
    conn: &MultiplexedConnection,
    group: &str,
    entry_id: String,
    fields: &std::collections::HashMap<String, redis::Value>,
) -> Option<Result<QueueDelivery, QueueError>> {
    let raw_payload = match fields.get("payload") {
        Some(redis::Value::BulkString(bytes)) => String::from_utf8_lossy(bytes).to_string(),
        Some(redis::Value::SimpleString(s)) => s.clone(),
        _ => return None,
    };
    let job: ScanJobMessage = match serde_json::from_str(&raw_payload) {
        Ok(j) => j,
        Err(e) => return Some(Err(QueueError::Serde(e))),
    };

    let mut ack_conn = conn.clone();
    let ack_group = group.to_string();
    let ack_id = entry_id.clone();

    let mut nack_conn = conn.clone();
    let nack_group = group.to_string();
    let nack_id = entry_id;
    let job_retry = job.clone();

    let delivery = QueueDelivery::new(
        job,
        Box::new(move || {
            Box::pin(async move {
                redis::cmd("XACK")
                    .arg(STREAM_KEY)
                    .arg(&ack_group)
                    .arg(&ack_id)
                    .query_async::<i64>(&mut ack_conn)
                    .await
                    .map_err(|e| QueueError::Publish(e.to_string()))?;
                let _: redis::RedisResult<i64> = redis::cmd("XDEL")
                    .arg(STREAM_KEY)
                    .arg(&ack_id)
                    .query_async(&mut ack_conn)
                    .await;
                Ok(())
            })
        }),
        Box::new(move |delay: Option<Duration>| {
            Box::pin(async move {
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                let _: redis::RedisResult<i64> = redis::cmd("XACK")
                    .arg(STREAM_KEY)
                    .arg(&nack_group)
                    .arg(&nack_id)
                    .query_async(&mut nack_conn)
                    .await;
                let mut next = job_retry;
                next.attempt += 1;
                let target_stream = if next.attempt >= MAX_ATTEMPTS {
                    DLQ_KEY
                } else {
                    STREAM_KEY
                };
                let payload = serde_json::to_string(&next)?;
                redis::cmd("XADD")
                    .arg(target_stream)
                    .arg("MAXLEN")
                    .arg("~")
                    .arg(100_000)
                    .arg("*")
                    .arg("payload")
                    .arg(payload)
                    .query_async::<String>(&mut nack_conn)
                    .await
                    .map_err(|e| QueueError::Publish(e.to_string()))?;
                Ok(())
            })
        }),
    );

    Some(Ok(delivery))
}

#[async_trait]
impl AlertBroker for ValkeyQueue {
    fn backend_name(&self) -> &'static str {
        "valkey"
    }

    async fn publish(&self, event: &AlertEvent) -> Result<(), QueueError> {
        let mut conn = self.conn.clone();
        let channel = format!("cip:alerts:{}", event.tenant_id);
        let payload = serde_json::to_string(event)?;
        redis::cmd("PUBLISH")
            .arg(channel)
            .arg(payload)
            .query_async::<i64>(&mut conn)
            .await
            .map_err(|e| QueueError::Publish(e.to_string()))?;
        Ok(())
    }

    async fn subscribe(&self, tenant_id: Option<Uuid>) -> Result<AlertStream, QueueError> {
        let mut pubsub = self
            .client
            .get_async_pubsub()
            .await
            .map_err(|e| QueueError::Subscribe(e.to_string()))?;
        match tenant_id {
            Some(id) => {
                pubsub
                    .subscribe(format!("cip:alerts:{id}"))
                    .await
                    .map_err(|e| QueueError::Subscribe(e.to_string()))?;
            }
            None => {
                pubsub
                    .psubscribe("cip:alerts:*")
                    .await
                    .map_err(|e| QueueError::Subscribe(e.to_string()))?;
            }
        }
        let stream = pubsub.into_on_message().map(|msg| {
            let payload: String = msg
                .get_payload()
                .map_err(|e| QueueError::Subscribe(e.to_string()))?;
            let ev: AlertEvent = serde_json::from_str(&payload)?;
            Ok(ev)
        });
        Ok(Box::pin(stream))
    }
}
