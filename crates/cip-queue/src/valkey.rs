use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::BoxStream;
use futures_util::StreamExt;
use redis::aio::MultiplexedConnection;
use redis::streams::{StreamAutoClaimReply, StreamId, StreamReadReply};
use redis::{FromRedisValue, RedisResult};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::types::{
    AlertEvent, AlertStream, DeliveryStream, QueueDelivery, QueueError, ScanJobMessage,
};
use crate::{AlertBroker, ScanQueue};

const STREAM_KEY: &str = "cip:scans";
const DLQ_KEY: &str = "cip:scans:dlq";
const MAX_ATTEMPTS: u32 = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the server holds a read that finds nothing.
const READ_BLOCK: Duration = Duration::from_secs(2);
const RESUBSCRIBE_MAX_DELAY: Duration = Duration::from_secs(10);

/// A connection that is replaced after it breaks. A `MultiplexedConnection` alone fails
/// for ever once the server has closed it.
struct Link {
    client: redis::Client,
    response_timeout: Duration,
    /// The connection in use, and how many there were before.
    current: Mutex<(u64, Option<MultiplexedConnection>)>,
}

impl Link {
    fn new(client: redis::Client, response_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            client,
            response_timeout,
            current: Mutex::new((0, None)),
        })
    }

    async fn connection(&self) -> RedisResult<(u64, MultiplexedConnection)> {
        // Held while connecting, so that all callers wait for one attempt.
        let mut current = self.current.lock().await;
        if let (number, Some(conn)) = &*current {
            return Ok((*number, conn.clone()));
        }
        let config = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(CONNECT_TIMEOUT)
            .set_response_timeout(self.response_timeout);
        let conn = self
            .client
            .get_multiplexed_async_connection_with_config(&config)
            .await?;
        current.1 = Some(conn.clone());
        Ok((current.0, conn))
    }

    /// Forgets a broken connection, unless another caller has done so already.
    async fn forget(&self, number: u64) {
        let mut current = self.current.lock().await;
        if current.0 == number {
            *current = (number.wrapping_add(1), None);
        }
    }

    /// Sends a command, and once more over a new connection if the old one was closed, which
    /// is only noticed here if it was idle. In the rare case that the server closed it
    /// between acting and answering, the command takes effect twice. For a job this is no
    /// different from a redelivery, which workers have to expect anyway.
    async fn query<T: FromRedisValue>(&self, cmd: &redis::Cmd) -> RedisResult<T> {
        let mut is_retry = false;
        loop {
            let (number, mut conn) = self.connection().await?;
            let err = match cmd.query_async(&mut conn).await {
                Ok(reply) => return Ok(reply),
                Err(err) => err,
            };
            if err.is_io_error() {
                self.forget(number).await;
            }
            if is_retry || !err.is_connection_dropped() {
                return Err(err);
            }
            is_retry = true;
        }
    }
}

/// Valkey / Redis-compatible [`ScanQueue`] (Streams + `XAUTOCLAIM` recovery + DLQ)
/// and [`AlertBroker`] (Pub/Sub).
pub struct ValkeyQueue {
    client: redis::Client,
    link: Arc<Link>,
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
        let link = Link::new(client.clone(), RESPONSE_TIMEOUT);
        link.connection()
            .await
            .map_err(|e| QueueError::Connection(e.to_string()))?;
        Ok(Self { client, link })
    }
}

#[async_trait]
impl ScanQueue for ValkeyQueue {
    fn backend_name(&self) -> &'static str {
        "valkey"
    }

    async fn enqueue(&self, job: &ScanJobMessage) -> Result<(), QueueError> {
        let payload = serde_json::to_string(job)?;
        self.link
            .query::<String>(&add_job(STREAM_KEY, &payload))
            .await
            .map_err(|e| QueueError::Publish(e.to_string()))?;
        Ok(())
    }

    async fn subscribe(&self, group: &str, consumer: &str) -> Result<DeliveryStream, QueueError> {
        create_group(&self.link, group).await?;
        let reader = ValkeyReader {
            link: Arc::clone(&self.link),
            // The server answers nothing else on a connection while a read blocks.
            blocking: Link::new(self.client.clone(), READ_BLOCK + RESPONSE_TIMEOUT),
            group: group.to_string(),
            consumer: consumer.to_string(),
            claim_cursor: "0-0".to_string(),
        };
        let stream = futures_util::stream::unfold(reader, |mut reader| async move {
            Some((reader.next_delivery().await, reader))
        });
        Ok(Box::pin(stream))
    }

    async fn health_check(&self) -> Result<(), QueueError> {
        let pong: String = self
            .link
            .query(&redis::cmd("PING"))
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

fn add_job(stream: &str, payload: &str) -> redis::Cmd {
    let mut add = redis::cmd("XADD");
    add.arg(stream)
        .arg("MAXLEN")
        .arg("~")
        .arg(100_000)
        .arg("*")
        .arg("payload")
        .arg(payload);
    add
}

async fn create_group(link: &Link, group: &str) -> Result<(), QueueError> {
    let mut create = redis::cmd("XGROUP");
    create
        .arg("CREATE")
        .arg(STREAM_KEY)
        .arg(group)
        .arg("0")
        .arg("MKSTREAM");
    match link.query::<()>(&create).await {
        Err(err) if !err.to_string().contains("BUSYGROUP") => {
            Err(QueueError::Subscribe(err.to_string()))
        }
        _ => Ok(()),
    }
}

/// Reads one entry each time the caller wants one. An entry's idle time starts
/// when it is read, so one buffered here could be reclaimed by another worker
/// before its job starts.
struct ValkeyReader {
    link: Arc<Link>,
    /// Only for reads that wait.
    blocking: Arc<Link>,
    group: String,
    consumer: String,
    /// Where the next `XAUTOCLAIM` continues. Each call looks at a few pending
    /// entries only, so always starting over could miss the later ones.
    claim_cursor: String,
}

impl ValkeyReader {
    async fn next_delivery(&mut self) -> Result<QueueDelivery, QueueError> {
        loop {
            let (entry, reclaimed) = match self.claim_stale().await {
                Some(entry) => (entry, true),
                None => match self.read_new().await? {
                    Some(entry) => (entry, false),
                    None => continue,
                },
            };
            if reclaimed {
                if let Some(count) = self.delivery_count(&entry.id).await {
                    if count > MAX_ATTEMPTS {
                        let reason = format!(
                            "exceeded max attempts ({MAX_ATTEMPTS}) after {count} deliveries"
                        );
                        let job_id = extract_job_id(&entry.map);
                        self.dead_letter(&entry, &reason).await?;
                        return match job_id {
                            Some(job_id) => Err(QueueError::Exhausted { job_id, reason }),
                            None => Err(QueueError::Subscribe(reason)),
                        };
                    }
                }
            }
            let delivery = build_valkey_delivery(
                &self.link,
                &self.group,
                &self.consumer,
                entry.id.clone(),
                &entry.map,
            );
            if let Err(e) = &delivery {
                self.dead_letter(&entry, &e.to_string()).await?;
            }
            return delivery;
        }
    }

    /// Reads the delivery count of a pending entry via `XPENDING`.
    async fn delivery_count(&mut self, id: &str) -> Option<u32> {
        let mut pending = redis::cmd("XPENDING");
        pending
            .arg(STREAM_KEY)
            .arg(&self.group)
            .arg(id)
            .arg(id)
            .arg(1);
        let reply: redis::Value = self.link.query(&pending).await.ok()?;
        let redis::Value::Array(entries) = reply else {
            return None;
        };
        let redis::Value::Array(fields) = entries.first()? else {
            return None;
        };
        match fields.get(3)? {
            redis::Value::Int(n) => u32::try_from(*n).ok(),
            _ => None,
        }
    }

    /// Moves an entry that can never be decoded to the dead-letter stream. Left
    /// pending, it would be reclaimed again and again.
    async fn dead_letter(&mut self, entry: &StreamId, error: &str) -> Result<(), QueueError> {
        let mut add = redis::cmd("XADD");
        add.arg(DLQ_KEY)
            .arg("MAXLEN")
            .arg("~")
            .arg(100_000)
            .arg("*");
        for (field, value) in &entry.map {
            if let redis::Value::BulkString(bytes) = value {
                add.arg(field).arg(bytes);
            }
        }
        add.arg("decode_error").arg(error);
        match self.link.query::<String>(&add).await {
            Ok(_) => tracing::warn!(entry_id = %entry.id, "scan job moved to {DLQ_KEY}: {error}"),
            // The server refused the entry itself, so trying again cannot help.
            Err(e) if e.kind() == redis::ErrorKind::ResponseError => {
                tracing::error!(
                    entry_id = %entry.id,
                    "dropping undecodable scan job ({error}); {DLQ_KEY} refused it: {e}"
                );
            }
            Err(e) => return Err(QueueError::Publish(e.to_string())),
        }
        ack_entry(&self.link, &self.group, &entry.id).await
    }

    /// Reclaims a delivery left unacked (>60s idle) by a crashed worker.
    async fn claim_stale(&mut self) -> Option<StreamId> {
        let mut claim = redis::cmd("XAUTOCLAIM");
        claim
            .arg(STREAM_KEY)
            .arg(&self.group)
            .arg(&self.consumer)
            .arg(60_000)
            .arg(&self.claim_cursor)
            .arg("COUNT")
            .arg(1);
        let reply: StreamAutoClaimReply = self.link.query(&claim).await.ok()?;
        self.claim_cursor = reply.next_stream_id;
        reply.claimed.into_iter().next()
    }

    /// Waits up to [`READ_BLOCK`] for a new entry for this consumer group. An entry whose
    /// reply is lost stays pending, and `claim_stale` finds it later.
    async fn read_new(&mut self) -> Result<Option<StreamId>, QueueError> {
        let mut read = redis::cmd("XREADGROUP");
        read.arg("GROUP")
            .arg(&self.group)
            .arg(&self.consumer)
            .arg("BLOCK")
            .arg(u64::try_from(READ_BLOCK.as_millis()).unwrap_or(u64::MAX))
            .arg("COUNT")
            .arg(1)
            .arg("STREAMS")
            .arg(STREAM_KEY)
            .arg(">");
        match self.blocking.query::<StreamReadReply>(&read).await {
            Ok(reply) => Ok(reply.keys.into_iter().flat_map(|key| key.ids).next()),
            // A server that restarted without its data has lost the group too.
            Err(e) if e.code() == Some("NOGROUP") => {
                tracing::warn!("the consumer group is gone, creating it again");
                create_group(&self.link, &self.group).await?;
                Ok(None)
            }
            Err(e) => Err(QueueError::Subscribe(e.to_string())),
        }
    }
}

fn extract_job_id(fields: &std::collections::HashMap<String, redis::Value>) -> Option<Uuid> {
    let raw_payload = match fields.get("payload") {
        Some(redis::Value::BulkString(bytes)) => String::from_utf8_lossy(bytes).to_string(),
        Some(redis::Value::SimpleString(s)) => s.clone(),
        _ => return None,
    };
    let job: ScanJobMessage = serde_json::from_str(&raw_payload).ok()?;
    Some(job.job_id)
}

async fn ack_entry(link: &Link, group: &str, id: &str) -> Result<(), QueueError> {
    let mut ack = redis::cmd("XACK");
    ack.arg(STREAM_KEY).arg(group).arg(id);
    link.query::<i64>(&ack)
        .await
        .map_err(|e| QueueError::Publish(e.to_string()))?;
    let mut delete = redis::cmd("XDEL");
    delete.arg(STREAM_KEY).arg(id);
    let _: RedisResult<i64> = link.query(&delete).await;
    Ok(())
}

fn build_valkey_delivery(
    link: &Arc<Link>,
    group: &str,
    consumer: &str,
    entry_id: String,
    fields: &std::collections::HashMap<String, redis::Value>,
) -> Result<QueueDelivery, QueueError> {
    let raw_payload = match fields.get("payload") {
        Some(redis::Value::BulkString(bytes)) => String::from_utf8_lossy(bytes).to_string(),
        Some(redis::Value::SimpleString(s)) => s.clone(),
        _ => {
            return Err(QueueError::Subscribe(format!(
                "stream entry {entry_id} has no payload"
            )))
        }
    };
    let job: ScanJobMessage = serde_json::from_str(&raw_payload)?;

    let ack_link = Arc::clone(link);
    let ack_group = group.to_string();
    let ack_id = entry_id.clone();

    let keep_link = Arc::clone(link);
    let keep_group = group.to_string();
    let keep_consumer = consumer.to_string();
    let keep_id = entry_id.clone();

    let nack_link = Arc::clone(link);
    let nack_group = group.to_string();
    let nack_id = entry_id;
    let job_retry = job.clone();

    let delivery = QueueDelivery::new(
        job,
        Box::new(move || Box::pin(async move { ack_entry(&ack_link, &ack_group, &ack_id).await })),
        Box::new(move |delay: Option<Duration>| {
            Box::pin(async move {
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                let mut next = job_retry;
                next.attempt += 1;
                let target_stream = if next.attempt >= MAX_ATTEMPTS {
                    DLQ_KEY
                } else {
                    STREAM_KEY
                };
                let payload = serde_json::to_string(&next)?;
                // Add the replacement entry BEFORE acknowledging/removing the old one
                // so a transient XADD failure cannot lose the job.
                nack_link
                    .query::<String>(&add_job(target_stream, &payload))
                    .await
                    .map_err(|e| QueueError::Publish(e.to_string()))?;
                ack_entry(&nack_link, &nack_group, &nack_id).await?;
                Ok(())
            })
        }),
    )
    .with_keepalive(Arc::new(move || {
        // Claiming our own entry again resets its idle time, so XAUTOCLAIM leaves
        // it alone. JUSTID keeps the delivery count unchanged.
        let link = Arc::clone(&keep_link);
        let mut claim = redis::cmd("XCLAIM");
        claim
            .arg(STREAM_KEY)
            .arg(&keep_group)
            .arg(&keep_consumer)
            .arg(0)
            .arg(&keep_id)
            .arg("JUSTID");
        Box::pin(async move {
            link.query::<Vec<String>>(&claim)
                .await
                .map(|_| ())
                .map_err(|e| QueueError::Publish(e.to_string()))
        })
    }));

    Ok(delivery)
}

#[async_trait]
impl AlertBroker for ValkeyQueue {
    fn backend_name(&self) -> &'static str {
        "valkey"
    }

    async fn publish(&self, event: &AlertEvent) -> Result<(), QueueError> {
        let channel = format!("cip:alerts:{}", event.tenant_id);
        let payload = serde_json::to_string(event)?;
        let mut publish = redis::cmd("PUBLISH");
        publish.arg(channel).arg(payload);
        self.link
            .query::<i64>(&publish)
            .await
            .map_err(|e| QueueError::Publish(e.to_string()))?;
        Ok(())
    }

    async fn subscribe(&self, tenant_id: Option<Uuid>) -> Result<AlertStream, QueueError> {
        let client = self.client.clone();
        let messages = open_alerts(&client, tenant_id).await?;
        let stream = futures_util::stream::unfold(messages, move |mut messages| {
            let client = client.clone();
            async move {
                loop {
                    if let Some(msg) = messages.next().await {
                        return Some((decode_alert(&msg), messages));
                    }
                    messages = reopen_alerts(&client, tenant_id).await;
                }
            }
        });
        Ok(Box::pin(stream))
    }
}

fn decode_alert(msg: &redis::Msg) -> Result<AlertEvent, QueueError> {
    let payload: String = msg
        .get_payload()
        .map_err(|e| QueueError::Subscribe(e.to_string()))?;
    Ok(serde_json::from_str(&payload)?)
}

/// The stream ends when the connection does.
async fn open_alerts(
    client: &redis::Client,
    tenant_id: Option<Uuid>,
) -> Result<BoxStream<'static, redis::Msg>, QueueError> {
    let open = async {
        let mut pubsub = client.get_async_pubsub().await?;
        match tenant_id {
            Some(id) => pubsub.subscribe(format!("cip:alerts:{id}")).await?,
            None => pubsub.psubscribe("cip:alerts:*").await?,
        }
        Ok(pubsub.into_on_message().boxed())
    };
    tokio::time::timeout(CONNECT_TIMEOUT, open)
        .await
        .map_err(|_| QueueError::Subscribe("connecting took too long".to_string()))?
        .map_err(|e: redis::RedisError| QueueError::Subscribe(e.to_string()))
}

/// What is published meanwhile does not arrive here: Pub/Sub keeps nothing.
async fn reopen_alerts(
    client: &redis::Client,
    tenant_id: Option<Uuid>,
) -> BoxStream<'static, redis::Msg> {
    tracing::warn!("lost the alert subscription, connecting again");
    let mut delay = Duration::from_millis(250);
    loop {
        tokio::time::sleep(delay).await;
        match open_alerts(client, tenant_id).await {
            Ok(messages) => return messages,
            Err(err) => tracing::warn!("could not subscribe to alerts: {err}"),
        }
        delay = (delay * 2).min(RESUBSCRIBE_MAX_DELAY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    type CommandLog = Arc<Mutex<Vec<Vec<String>>>>;

    fn entry(id: &str, field: &str, value: &str) -> String {
        format!(
            "*1\r\n*2\r\n$9\r\n{STREAM_KEY}\r\n*1\r\n*2\r\n${}\r\n{id}\r\n*2\r\n${}\r\n{field}\r\n${}\r\n{value}\r\n",
            id.len(),
            field.len(),
            value.len()
        )
    }

    /// Stands in for a Valkey server: hands out `entries` in order, answers
    /// writes to the dead-letter stream with `xadd`, and logs every command.
    async fn fake_server(entries: Vec<String>, xadd: &'static str) -> (String, CommandLog) {
        let entries = Mutex::new(entries);
        fake_server_with_handler(move |cmd| match cmd[0].as_str() {
            "XAUTOCLAIM" => NOTHING_TO_CLAIM.to_string(),
            "XREADGROUP" => {
                let mut entries = entries.lock().unwrap();
                if entries.is_empty() {
                    "*-1\r\n".to_string()
                } else {
                    entries.remove(0)
                }
            }
            "XADD" => xadd.to_string(),
            "XACK" | "XDEL" => ":1\r\n".to_string(),
            _ => "+OK\r\n".to_string(),
        })
        .await
    }

    #[tokio::test]
    async fn undecodable_entries_are_dead_lettered_and_acknowledged() {
        let job = ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            schedule_id: None,
            kind: "tls_targets".to_string(),
            targets: vec!["example.com:443".to_string()],
            paths: Vec::new(),
            traceparent: None,
            attempt: 0,
        };
        // The second server refuses to store the dead letters.
        for xadd in ["$3\r\n9-9\r\n", "-ERR too large\r\n"] {
            let entries = vec![
                entry("1-1", "payload", "not json"),
                entry("2-2", "other", "x"),
                entry("3-3", "payload", &serde_json::to_string(&job).unwrap()),
            ];
            let (url, log) = fake_server(entries, xadd).await;
            let queue = ValkeyQueue::connect(&url).await.unwrap();
            let mut stream = ScanQueue::subscribe(&queue, "g", "c").await.unwrap();

            assert!(stream.next().await.unwrap().is_err());
            assert!(stream.next().await.unwrap().is_err());
            let delivery = stream.next().await.unwrap().unwrap();
            assert_eq!(delivery.job.job_id, job.job_id);

            let sent = |name: &str| -> Vec<Vec<String>> {
                let log = log.lock().unwrap();
                log.iter().filter(|c| c[0] == name).cloned().collect()
            };
            let acked: Vec<String> = sent("XACK").iter().map(|c| c[3].clone()).collect();
            assert_eq!(acked, ["1-1", "2-2"], "{xadd}");
            let moved = sent("XADD");
            assert_eq!(moved.len(), 2);
            assert!(moved.iter().all(|c| c[1] == DLQ_KEY));
            assert!(moved[0].contains(&"not json".to_string()));
            assert!(moved[1].contains(&"other".to_string()));
        }
    }

    const NOTHING_TO_CLAIM: &str = "*3\r\n$3\r\n0-0\r\n*0\r\n*0\r\n";
    /// As a reply, makes the server close the connection.
    const HANG_UP: &str = "";

    async fn read_command(socket: &mut BufReader<TcpStream>) -> Option<Vec<String>> {
        let mut line = String::new();
        if socket.read_line(&mut line).await.unwrap_or(0) == 0 {
            return None;
        }
        let count: usize = line.trim().trim_start_matches('*').parse().unwrap();
        let mut command = Vec::new();
        for _ in 0..count {
            line.clear();
            socket.read_line(&mut line).await.unwrap();
            let len: usize = line.trim().trim_start_matches('$').parse().unwrap();
            let mut arg = vec![0; len + 2];
            socket.read_exact(&mut arg).await.unwrap();
            arg.truncate(len);
            command.push(String::from_utf8(arg).unwrap());
        }
        Some(command)
    }

    async fn fake_server_with_handler<F>(handler: F) -> (String, CommandLog)
    where
        F: Fn(&[String]) -> String + Send + Sync + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("valkey://{}", listener.local_addr().unwrap());
        let log = CommandLog::default();
        let commands = Arc::clone(&log);
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let (commands, handler) = (Arc::clone(&commands), Arc::clone(&handler));
                tokio::spawn(async move {
                    let mut socket = BufReader::new(socket);
                    while let Some(command) = read_command(&mut socket).await {
                        let reply = handler(&command);
                        commands.lock().unwrap().push(command);
                        if reply == HANG_UP {
                            break;
                        }
                        if socket.write_all(reply.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (url, log)
    }

    #[tokio::test]
    async fn claim_stale_dead_letters_and_marks_exhausted_after_max_attempts() {
        let job = ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            schedule_id: None,
            kind: "tls_targets".to_string(),
            targets: vec!["example.com:443".to_string()],
            paths: Vec::new(),
            traceparent: None,
            attempt: 0,
        };
        let payload = serde_json::to_string(&job).unwrap();
        let claimed_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let claimed_flag = Arc::clone(&claimed_once);
        let (url, log) = fake_server_with_handler(move |cmd| match cmd[0].as_str() {
            "XAUTOCLAIM" if !claimed_flag.swap(true, std::sync::atomic::Ordering::SeqCst) => {
                format!(
                    "*3\r\n$3\r\n0-0\r\n*1\r\n*2\r\n$3\r\n1-1\r\n*2\r\n$7\r\npayload\r\n${}\r\n{payload}\r\n*0\r\n",
                    payload.len()
                )
            }
            "XAUTOCLAIM" => "*3\r\n$3\r\n0-0\r\n*0\r\n*0\r\n".to_string(),
            "XPENDING" => {
                "*1\r\n*4\r\n$3\r\n1-1\r\n$1\r\nc\r\n:70000\r\n:6\r\n".to_string()
            }
            "XADD" => "$3\r\n9-9\r\n".to_string(),
            "XACK" | "XDEL" => ":1\r\n".to_string(),
            _ => "+OK\r\n".to_string(),
        })
        .await;

        let queue = ValkeyQueue::connect(&url).await.unwrap();
        let mut stream = ScanQueue::subscribe(&queue, "g", "c").await.unwrap();
        let err = stream.next().await.unwrap().err().unwrap();
        assert!(
            matches!(err, QueueError::Exhausted { job_id, .. } if job_id == job.job_id),
            "expected Exhausted error for {}, got {err:?}",
            job.job_id
        );

        let log = log.lock().unwrap();
        assert!(log.iter().any(|c| c[0] == "XADD" && c[1] == DLQ_KEY));
        assert!(log.iter().any(|c| c[0] == "XACK" && c[3] == "1-1"));
    }

    #[tokio::test]
    async fn nack_adds_replacement_before_acking_and_preserves_entry_on_failure() {
        let job = ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            schedule_id: None,
            kind: "tls_targets".to_string(),
            targets: vec!["example.com:443".to_string()],
            paths: Vec::new(),
            traceparent: None,
            attempt: 0,
        };
        let payload = serde_json::to_string(&job).unwrap();

        // Case 1: XADD succeeds -> XADD must occur strictly before XACK.
        let entries = vec![entry("1-1", "payload", &payload)];
        let (url, log) = fake_server(entries, "$3\r\n2-2\r\n").await;
        let queue = ValkeyQueue::connect(&url).await.unwrap();
        let mut stream = ScanQueue::subscribe(&queue, "g", "c").await.unwrap();
        let delivery = stream.next().await.unwrap().unwrap();
        delivery.nack(None).await.unwrap();
        {
            let log = log.lock().unwrap();
            let xadd_pos = log.iter().position(|c| c[0] == "XADD").unwrap();
            let xack_pos = log.iter().position(|c| c[0] == "XACK").unwrap();
            assert!(
                xadd_pos < xack_pos,
                "XADD ({xadd_pos}) must happen before XACK ({xack_pos})"
            );
        }

        // Case 2: XADD fails -> original entry must NOT be XACKed or XDELed.
        let entries = vec![entry("1-1", "payload", &payload)];
        let (url, log) = fake_server(entries, "-ERR oom\r\n").await;
        let queue = ValkeyQueue::connect(&url).await.unwrap();
        let mut stream = ScanQueue::subscribe(&queue, "g", "c").await.unwrap();
        let delivery = stream.next().await.unwrap().unwrap();
        assert!(delivery.nack(None).await.is_err());
        {
            let log = log.lock().unwrap();
            assert!(
                !log.iter().any(|c| c[0] == "XACK"),
                "failed XADD must not XACK original entry"
            );
            assert!(
                !log.iter().any(|c| c[0] == "XDEL"),
                "failed XADD must not XDEL original entry"
            );
        }
    }

    fn scan_job() -> ScanJobMessage {
        ScanJobMessage {
            job_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            schedule_id: None,
            kind: "tls_targets".to_string(),
            targets: Vec::new(),
            paths: Vec::new(),
            traceparent: None,
            attempt: 0,
        }
    }

    #[tokio::test]
    async fn the_queue_connects_again_after_the_server_went_away() {
        let job = scan_job();
        let payload = serde_json::to_string(&job).unwrap();
        let reads = AtomicUsize::new(0);
        let adds = AtomicUsize::new(0);
        let (url, log) = fake_server_with_handler(move |cmd| match cmd[0].as_str() {
            "XAUTOCLAIM" => NOTHING_TO_CLAIM.to_string(),
            // Closes the connection twice, comes back without its data, and has a job then.
            "XREADGROUP" => match reads.fetch_add(1, Ordering::SeqCst) {
                0 | 1 => HANG_UP.to_string(),
                2 => "-NOGROUP No such key or consumer group\r\n".to_string(),
                _ => entry("1-1", "payload", &payload),
            },
            "XADD" if adds.fetch_add(1, Ordering::SeqCst) == 0 => HANG_UP.to_string(),
            "XADD" => "$3\r\n1-1\r\n".to_string(),
            "XACK" | "XDEL" => ":1\r\n".to_string(),
            "PING" => "+PONG\r\n".to_string(),
            _ => "+OK\r\n".to_string(),
        })
        .await;
        let queue = ValkeyQueue::connect(&url).await.unwrap();
        let mut stream = ScanQueue::subscribe(&queue, "g", "c").await.unwrap();
        queue.enqueue(&job).await.unwrap();
        queue.health_check().await.unwrap();

        // One error at most is seen, and the stream goes on after it.
        assert!(stream.next().await.unwrap().is_err());
        let delivery = stream.next().await.unwrap().unwrap();
        assert_eq!(delivery.job.job_id, job.job_id);
        delivery.ack().await.unwrap();
        let log = log.lock().unwrap();
        let groups = log.iter().filter(|c| c[0] == "XGROUP").count();
        assert_eq!(groups, 2, "the group was not created again");
    }

    #[tokio::test]
    async fn a_waiting_read_does_not_hold_other_commands() {
        let (url, log) = fake_server_with_handler(|cmd| match cmd[0].as_str() {
            "XAUTOCLAIM" => NOTHING_TO_CLAIM.to_string(),
            "PING" => "+PONG\r\n".to_string(),
            _ => "+OK\r\n".to_string(),
        })
        .await;
        let queue = ValkeyQueue::connect(&url).await.unwrap();
        // This one accepts connections and answers no command, like a read that waits.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = redis::Client::open(format!("redis://{}", silent.local_addr().unwrap()));
        let mut reader = ValkeyReader {
            link: Arc::clone(&queue.link),
            blocking: Link::new(client.unwrap(), Duration::from_secs(60)),
            group: "g".to_string(),
            consumer: "c".to_string(),
            claim_cursor: "0-0".to_string(),
        };
        let read = tokio::spawn(async move { reader.next_delivery().await });
        while !log.lock().unwrap().iter().any(|c| c[0] == "XAUTOCLAIM") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let ping = tokio::time::timeout(Duration::from_secs(5), queue.health_check());
        ping.await.unwrap().unwrap();
        assert!(!log.lock().unwrap().iter().any(|c| c[0] == "XREADGROUP"));
        read.abort();
    }

    #[tokio::test]
    async fn alerts_are_subscribed_to_again() {
        let alert = AlertEvent {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            severity: "Critical".to_string(),
            source: "risk".to_string(),
            subject_label: "CN=a".to_string(),
            message: "m".to_string(),
            observed_at: 1,
            traceparent: None,
        };
        let channel = format!("cip:alerts:{}", alert.tenant_id);
        let payload = serde_json::to_string(&alert).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("valkey://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            // Every subscription delivers one alert and ends.
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let (at, len) = (channel.len(), payload.len());
                let reply = format!(
                    "*3\r\n$9\r\nsubscribe\r\n${at}\r\n{channel}\r\n:1\r\n\
                     *3\r\n$7\r\nmessage\r\n${at}\r\n{channel}\r\n${len}\r\n{payload}\r\n"
                );
                tokio::spawn(async move {
                    while let Some(command) = read_command(&mut socket).await {
                        if command[0] == "SUBSCRIBE" {
                            socket.write_all(reply.as_bytes()).await.unwrap();
                            break;
                        }
                        socket.write_all(b"+OK\r\n").await.unwrap();
                    }
                });
            }
        });
        let queue = ValkeyQueue::connect(&url).await.unwrap();
        let mut alerts = AlertBroker::subscribe(&queue, Some(alert.tenant_id))
            .await
            .unwrap();
        for _ in 0..3 {
            let next = tokio::time::timeout(Duration::from_secs(20), alerts.next());
            assert_eq!(next.await.unwrap().unwrap().unwrap().id, alert.id);
        }
    }
}
