//! Delivers webhook outbox entries apart from scans and the scheduler, so that slow
//! receivers hold up neither of them, nor the receivers of other tenants.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cip_storage::{OutboxWebhook, StorageError, TwinStore, OUTBOX_LEASE_SECS};
use tokio::sync::{watch, Notify};
use tokio::task::{Id, JoinError, JoinSet};
use uuid::Uuid;

use crate::{deliver_webhook, outbox_backoff_secs, sign_webhook_payload, ScanPolicy};

/// How often entries are looked for that nobody in this process announced: retries, and
/// those of other processes.
const POLL_PERIOD: Duration = Duration::from_secs(10);
/// More than all attempts of `deliver_webhook` take.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(20);
/// An entry that waited longer since it was reserved is left alone. It is due again soon,
/// and another worker might deliver it at the same time.
const MAX_WAIT: Duration = Duration::from_secs(OUTBOX_LEASE_SECS.unsigned_abs() - 90);
const RECORD_ATTEMPTS: u32 = 5;
/// For the deliveries that have begun, and for recording them.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(40);
const CLAIM_BATCH: usize = 20;

static ENTRIES_ADDED: Notify = Notify::const_new();

/// Says that a scan may have added entries.
pub(crate) fn entries_added() {
    ENTRIES_ADDED.notify_one();
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Deliveries at once, and those of one tenant.
    pub total: usize,
    pub per_tenant: usize,
    /// Entries that are reserved but cannot start yet.
    pub waiting: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 16,
            per_tenant: 4,
            waiting: 64,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Sender {
    pub store: Arc<dyn TwinStore>,
    pub http: reqwest::Client,
    pub policy: Arc<ScanPolicy>,
}

/// Reserved entries of all tenants, given out in turns.
#[derive(Default)]
struct Waiting {
    by_tenant: HashMap<Uuid, VecDeque<(Instant, OutboxWebhook)>>,
    /// Every tenant that has entries, the next one first.
    turns: VecDeque<Uuid>,
}

impl Waiting {
    fn len(&self) -> usize {
        self.by_tenant.values().map(VecDeque::len).sum()
    }

    fn add(&mut self, reserved_at: Instant, entry: OutboxWebhook) {
        let tenant = entry.tenant_id;
        let entries = self.by_tenant.entry(tenant).or_default();
        if entries.is_empty() {
            self.turns.push_back(tenant);
        }
        entries.push_back((reserved_at, entry));
    }

    /// The next entry of a tenant that `may_start`.
    fn take(&mut self, may_start: impl Fn(Uuid) -> bool) -> Option<OutboxWebhook> {
        let at = self.turns.iter().position(|tenant| may_start(*tenant))?;
        let tenant = self.turns.remove(at)?;
        let entries = self.by_tenant.get_mut(&tenant)?;
        let (_, entry) = entries.pop_front()?;
        if entries.is_empty() {
            self.by_tenant.remove(&tenant);
        } else {
            self.turns.push_back(tenant);
        }
        Some(entry)
    }

    /// Forgets entries, which are due again when their reservation ends: those that waited
    /// too long, and the newest ones of the tenants with the most if there are too many.
    fn trim(&mut self, max_wait: Duration, limit: usize) {
        for entries in self.by_tenant.values_mut() {
            entries.retain(|(reserved_at, _)| reserved_at.elapsed() < max_wait);
        }
        while self.len() > limit {
            let longest = self.by_tenant.values_mut().max_by_key(|e| e.len());
            if longest.and_then(VecDeque::pop_back).is_none() {
                break;
            }
        }
        self.by_tenant.retain(|_, entries| !entries.is_empty());
        let by_tenant = &self.by_tenant;
        self.turns.retain(|tenant| by_tenant.contains_key(tenant));
    }
}

/// The deliveries that have begun, and for which tenant.
#[derive(Default)]
struct Running {
    tasks: JoinSet<()>,
    tenants: HashMap<Id, Uuid>,
}

impl Running {
    fn start(&mut self, sender: &Sender, entry: OutboxWebhook) {
        let tenant = entry.tenant_id;
        let task = self.tasks.spawn(deliver(sender.clone(), entry));
        self.tenants.insert(task.id(), tenant);
    }

    fn count(&self, tenant: Uuid) -> usize {
        self.tenants.values().filter(|t| **t == tenant).count()
    }

    fn ended(&mut self, result: Result<(Id, ()), JoinError>) {
        let id = match result {
            Ok((id, ())) => id,
            Err(err) => {
                tracing::error!("a webhook delivery ended early: {err}");
                err.id()
            }
        };
        self.tenants.remove(&id);
    }
}

/// Runs until `stop` says so, then finishes the deliveries that have begun.
pub(crate) async fn run(sender: Sender, limits: Limits, mut stop: watch::Receiver<bool>) {
    let mut waiting = Waiting::default();
    let mut running = Running::default();
    let mut poll = tokio::time::interval(POLL_PERIOD);
    let mut may_have_more = true;
    while !*stop.borrow() {
        while let Some(result) = running.tasks.try_join_next_with_id() {
            running.ended(result);
        }
        waiting.trim(MAX_WAIT, limits.waiting);
        while running.tasks.len() < limits.total {
            let may_start = |tenant| running.count(tenant) < limits.per_tenant;
            let Some(entry) = waiting.take(may_start) else {
                break;
            };
            running.start(&sender, entry);
        }
        // Whatever still waits belongs to tenants at their limit. If there is room, look for
        // entries of others behind it.
        if may_have_more && running.tasks.len() < limits.total {
            let reserved_at = Instant::now();
            let batch = sender.store.claim_pending_webhook_outbox(CLAIM_BATCH).await;
            let batch = batch.unwrap_or_else(|err| {
                tracing::warn!("cannot read the webhook outbox: {err}");
                Vec::new()
            });
            may_have_more = batch.len() >= CLAIM_BATCH;
            let is_empty = batch.is_empty();
            for entry in batch {
                waiting.add(reserved_at, entry);
            }
            if !is_empty {
                continue;
            }
        }
        tokio::select! {
            Some(result) = running.tasks.join_next_with_id() => running.ended(result),
            _ = poll.tick() => may_have_more = true,
            () = ENTRIES_ADDED.notified() => may_have_more = true,
            changed = stop.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
    // Entries that still wait are due again when their reservation ends.
    let finish = async { while running.tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, finish)
        .await
        .is_err()
    {
        tracing::warn!("gave up on webhook deliveries that did not end");
    }
}

async fn deliver(sender: Sender, entry: OutboxWebhook) {
    let result = match prepare(&sender, &entry) {
        Ok(body) => {
            let signature = sign_webhook_payload(&entry.secret_hmac, &body);
            let work = deliver_webhook(&sender.http, &entry.webhook_url, &signature, body);
            tokio::time::timeout(DELIVERY_TIMEOUT, work)
                .await
                .unwrap_or_else(|_| Err("delivery took too long".to_string()))
                .map_err(|err| (err, outbox_backoff_secs(entry.attempts)))
        }
        Err(err) => Err((err, 3600)),
    };
    if let Err((err, backoff)) = &result {
        tracing::warn!(
            webhook_id = %entry.webhook_id,
            url = %entry.webhook_url,
            "webhook delivery failed, scheduling retry in {backoff}s: {err}"
        );
    }
    // If this is lost, the entry is delivered again.
    let mut delay = Duration::from_millis(500);
    for attempt in 1..=RECORD_ATTEMPTS {
        let recorded: Result<(), StorageError> = match &result {
            Ok(()) => sender.store.mark_webhook_outbox_delivered(entry.id).await,
            Err((err, backoff)) => {
                let store = &sender.store;
                store
                    .mark_webhook_outbox_retry(entry.id, err, *backoff)
                    .await
            }
        };
        let Err(err) = recorded else {
            return;
        };
        tracing::warn!(webhook_id = %entry.webhook_id, "cannot record a delivery: {err}");
        if attempt < RECORD_ATTEMPTS {
            tokio::time::sleep(delay).await;
            delay *= 2;
        }
    }
}

fn prepare(sender: &Sender, entry: &OutboxWebhook) -> Result<Vec<u8>, String> {
    sender.policy.check_webhook_url(&entry.webhook_url)?;
    serde_json::to_vec(&entry.payload).map_err(|_| "invalid payload json".to_string())
}

/// Delivers what is due, one after another, and returns how many entries that were.
#[cfg(test)]
pub(crate) async fn deliver_due(sender: &Sender) -> usize {
    let mut count = 0;
    loop {
        let batch = sender.store.claim_pending_webhook_outbox(1).await.unwrap();
        let Some(entry) = batch.into_iter().next() else {
            return count;
        };
        deliver(sender.clone(), entry).await;
        count += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::Path;
    use axum::routing::post;
    use axum::Router;
    use cip_storage::{CreateWebhookInput, MemoryStore};
    use tokio::net::TcpListener;

    use super::*;

    fn entry(tenant_id: Uuid) -> OutboxWebhook {
        OutboxWebhook {
            id: Uuid::new_v4(),
            tenant_id,
            webhook_id: Uuid::new_v4(),
            webhook_url: String::new(),
            secret_hmac: String::new(),
            payload: serde_json::Value::Null,
            attempts: 0,
            max_attempts: 5,
        }
    }

    #[test]
    fn tenants_take_turns_and_the_one_with_the_most_waits_longest() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut waiting = Waiting::default();
        let now = Instant::now();
        for tenant in [a, a, a, a, a, b, b, c] {
            waiting.add(now, entry(tenant));
        }
        waiting.trim(Duration::from_secs(60), 6);
        assert_eq!(waiting.by_tenant[&a].len(), 3);
        let mut order = Vec::new();
        while let Some(entry) = waiting.take(|tenant| tenant != c) {
            order.push(entry.tenant_id);
        }
        assert_eq!(order, [a, b, a, b, a]);
        assert_eq!(waiting.len(), 1);
        waiting.trim(Duration::ZERO, 6);
        assert_eq!((waiting.len(), waiting.turns.len()), (0, 0));
    }

    struct Receiver {
        url: String,
        fast: Arc<AtomicUsize>,
        slow: Arc<AtomicUsize>,
    }

    /// Answers at `/fast` at once, and at `/slow` after `delay`.
    async fn receiver(delay: Duration) -> Receiver {
        let (fast, slow) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let counters = (Arc::clone(&fast), Arc::clone(&slow));
        let app = Router::new().route(
            "/{kind}",
            post(move |Path(kind): Path<String>| {
                let (fast, slow) = counters.clone();
                async move {
                    if kind == "slow" {
                        slow.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(delay).await;
                    } else {
                        fast.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Receiver { url, fast, slow }
    }

    /// Stores what a scan of a weak certificate has to say to `count` webhooks.
    async fn add_entries(store: &Arc<dyn TwinStore>, name: &str, url: String, count: usize) {
        let tenant = store.create_tenant(name, name, false).await.unwrap();
        for i in 0..count {
            let webhook = CreateWebhookInput {
                name: i.to_string(),
                url: url.clone(),
                min_severity: "Info".to_string(),
                secret_hmac: "s".to_string(),
            };
            store.create_webhook(tenant.id, webhook).await.unwrap();
        }
        let policy = crate::tests::testdata_policy(true);
        let paths = vec!["../../testdata/weak.pem".into()];
        let twin = crate::run_discovery_and_analysis(store, &policy, paths, Vec::new())
            .await
            .unwrap();
        store.upsert_twin_snapshot(tenant.id, &twin).await.unwrap();
    }

    fn sender(store: &Arc<dyn TwinStore>) -> Sender {
        let policy = crate::tests::testdata_policy(true);
        Sender {
            store: Arc::clone(store),
            http: policy.http_client().unwrap(),
            policy: Arc::new(policy),
        }
    }

    async fn wait_until(what: &str, is_done: impl Fn() -> bool) {
        let start = Instant::now();
        while !is_done() {
            assert!(start.elapsed() < Duration::from_secs(20), "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_slow_receiver_does_not_hold_up_other_tenants() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        // Longer than this test may take.
        let to = receiver(Duration::from_secs(100)).await;
        add_entries(&store, "slow", format!("{}/slow", to.url), 60).await;
        add_entries(&store, "fast", format!("{}/fast", to.url), 3).await;
        let limits = Limits {
            total: 4,
            per_tenant: 2,
            waiting: 8,
        };
        let (_stop, stopped) = watch::channel(false);
        let start = Instant::now();
        let task = tokio::spawn(run(sender(&store), limits, stopped));
        wait_until("the other tenant waits", || {
            to.fast.load(Ordering::SeqCst) == 3
        })
        .await;
        // Sooner than any delivery to the slow one could have ended.
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(to.slow.load(Ordering::SeqCst) <= 2);
        task.abort();
    }

    #[tokio::test]
    async fn stopping_finishes_what_has_begun_and_nothing_is_sent_twice() {
        let store: Arc<dyn TwinStore> = Arc::new(MemoryStore::new());
        let to = receiver(Duration::from_millis(500)).await;
        add_entries(&store, "a", format!("{}/slow", to.url), 6).await;
        let (stop, stopped) = watch::channel(false);
        // Two workers with the same outbox.
        let tasks = [(); 2].map(|()| {
            let limits = Limits {
                total: 2,
                ..Limits::default()
            };
            tokio::spawn(run(sender(&store), limits, stopped.clone()))
        });
        wait_until("no delivery began", || to.slow.load(Ordering::SeqCst) >= 2).await;
        stop.send(true).unwrap();
        for task in tasks {
            task.await.unwrap();
        }
        let begun = to.slow.load(Ordering::SeqCst);
        assert!((2..=6).contains(&begun), "{begun}");
        // Neither what was delivered nor what is still reserved is due.
        assert_eq!(deliver_due(&sender(&store)).await, 0);

        // The same again without a stop: every entry arrives once.
        add_entries(&store, "b", format!("{}/fast", to.url), 30).await;
        let (_stop, stopped) = watch::channel(false);
        let tasks =
            [(); 2].map(|()| tokio::spawn(run(sender(&store), Limits::default(), stopped.clone())));
        wait_until("not everything arrived", || {
            to.fast.load(Ordering::SeqCst) >= 30
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(to.fast.load(Ordering::SeqCst), 30);
        for task in tasks {
            task.abort();
        }
    }
}
