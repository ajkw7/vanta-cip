#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Cluster-aware client with leader discovery, bounded retries, and
//! idempotent `(client_id, request_id)` sequence numbers.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cip_core::DigitalTwin;
use cip_monitor::ChangeEvent;
use cip_observatory::StatSnapshot;

use crate::error::ClusterError;
use crate::raft::NodeStatus;
use crate::state_machine::{
    ClientRequest, ClusterCommand, ClusterStateMachine, CommandOutcome, ScanJob,
};
use crate::transport::{connect, exchange, send_tcp_rpc, RpcRequest, RpcResponse};

static CLIENT_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Client for proposing commands and executing linearizable reads against
/// a `cip-cluster` Raft group over TCP.
#[derive(Debug, Clone)]
pub struct ClusterClient {
    peers: Vec<String>,
    known_leader_idx: Arc<Mutex<usize>>,
    client_id: String,
    next_request_id: Arc<AtomicU64>,
    rpc_timeout: Duration,
    max_attempts: usize,
}

impl ClusterClient {
    pub fn new(peers: Vec<String>) -> Result<Self, ClusterError> {
        if peers.is_empty() {
            return Err(ClusterError::Config(
                "ClusterClient requires at least one peer address".to_string(),
            ));
        }
        let cid = CLIENT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Ok(Self {
            peers,
            known_leader_idx: Arc::new(Mutex::new(0)),
            client_id: format!("client-{cid}-{ts}"),
            next_request_id: Arc::new(AtomicU64::new(1)),
            rpc_timeout: Duration::from_millis(1200),
            max_attempts: 12,
        })
    }

    pub fn from_peers_env(raw: &str) -> Result<Self, ClusterError> {
        let peers: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|entry| {
                entry
                    .split_once('=')
                    .map(|(_, addr)| addr.trim().to_string())
                    .unwrap_or_else(|| entry.to_string())
            })
            .collect();
        Self::new(peers)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    /// Gives a command the IDs by which the cluster recognizes it if it is sent again.
    pub fn request(&self, command: ClusterCommand) -> ClientRequest {
        ClientRequest {
            client_id: self.client_id.clone(),
            request_id: self.next_request_id.fetch_add(1, Ordering::Relaxed),
            command,
        }
    }

    /// See [`Self::propose_request`], which can also repeat the command.
    pub async fn propose(&self, command: ClusterCommand) -> Result<CommandOutcome, ClusterError> {
        self.propose_request(self.request(command)).await
    }

    /// Sends a request until a leader answers. After `OutcomeUnknown` it may have been
    /// applied or may still be. Sending the same request again is safe and tells, but only
    /// until this client sends another one: the cluster remembers the last outcome of each
    /// client, and answers older requests with `StaleDuplicate`.
    pub async fn propose_request(
        &self,
        request: ClientRequest,
    ) -> Result<CommandOutcome, ClusterError> {
        let resp = self
            .call_leader_with_retry(&RpcRequest::ClientPropose(request))
            .await?;
        match resp {
            RpcResponse::ClientPropose(res) => res,
            _ => Err(ClusterError::Transport(
                "unexpected RPC response".to_string(),
            )),
        }
    }

    pub async fn read_twin(&self) -> Result<DigitalTwin, ClusterError> {
        match self
            .call_leader_with_retry(&RpcRequest::ClientReadTwin)
            .await?
        {
            RpcResponse::ClientReadTwin(res) => res.map(|twin| *twin),
            _ => Err(ClusterError::Transport(
                "unexpected RPC response".to_string(),
            )),
        }
    }

    pub async fn read_state_machine(&self) -> Result<ClusterStateMachine, ClusterError> {
        match self
            .call_leader_with_retry(&RpcRequest::ClientReadStateMachine)
            .await?
        {
            RpcResponse::ClientReadStateMachine(res) => res.map(|state| *state),
            _ => Err(ClusterError::Transport(
                "unexpected RPC response".to_string(),
            )),
        }
    }

    pub async fn read_jobs(&self) -> Result<BTreeMap<u64, ScanJob>, ClusterError> {
        match self
            .call_leader_with_retry(&RpcRequest::ClientReadJobs)
            .await?
        {
            RpcResponse::ClientReadJobs(res) => res,
            _ => Err(ClusterError::Transport(
                "unexpected RPC response".to_string(),
            )),
        }
    }

    pub async fn status(&self) -> Result<NodeStatus, ClusterError> {
        let idx = self.current_leader_idx();
        let addr = self
            .peers
            .get(idx)
            .ok_or_else(|| ClusterError::Config("no peers configured".to_string()))?;
        match send_tcp_rpc(addr, &RpcRequest::ClientStatus, self.rpc_timeout).await? {
            RpcResponse::ClientStatus(res) => res,
            _ => Err(ClusterError::Transport(
                "unexpected RPC response".to_string(),
            )),
        }
    }

    pub async fn merge_twin(
        &self,
        delta: DigitalTwin,
        events: Vec<ChangeEvent>,
        snapshot: Option<StatSnapshot>,
    ) -> Result<CommandOutcome, ClusterError> {
        self.propose(ClusterCommand::MergeTwin {
            delta,
            events,
            snapshot,
        })
        .await
    }

    pub async fn submit_scan_job(
        &self,
        paths: Vec<String>,
        max_attempts: u32,
    ) -> Result<u64, ClusterError> {
        match self
            .propose(ClusterCommand::SubmitScanJob {
                paths,
                max_attempts,
            })
            .await?
        {
            CommandOutcome::JobSubmitted { job_id } => Ok(job_id),
            other => Err(ClusterError::Transport(format!(
                "unexpected submit outcome: {other:?}"
            ))),
        }
    }

    pub async fn acquire_scan_job(
        &self,
        worker_id: String,
        now_ms: u64,
        lease_ttl_ms: u64,
    ) -> Result<Option<ScanJob>, ClusterError> {
        match self
            .propose(ClusterCommand::AcquireScanJob {
                worker_id,
                now_ms,
                lease_ttl_ms,
            })
            .await?
        {
            CommandOutcome::JobAcquired { job } => Ok(job),
            other => Err(ClusterError::Transport(format!(
                "unexpected acquire outcome: {other:?}"
            ))),
        }
    }

    pub async fn renew_lease(
        &self,
        job_id: u64,
        worker_id: String,
        fencing_token: u64,
        now_ms: u64,
        lease_ttl_ms: u64,
    ) -> Result<bool, ClusterError> {
        match self
            .propose(ClusterCommand::RenewLease {
                job_id,
                worker_id,
                fencing_token,
                now_ms,
                lease_ttl_ms,
            })
            .await?
        {
            CommandOutcome::LeaseRenewed { renewed } => Ok(renewed),
            _ => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_scan_job(
        &self,
        job_id: u64,
        worker_id: String,
        fencing_token: u64,
        delta: Option<DigitalTwin>,
        events: Vec<ChangeEvent>,
        snapshot: Option<StatSnapshot>,
        error: Option<String>,
    ) -> Result<CommandOutcome, ClusterError> {
        self.propose(ClusterCommand::CompleteScanJob {
            job_id,
            worker_id,
            fencing_token,
            delta,
            events,
            snapshot,
            error,
        })
        .await
    }

    fn current_leader_idx(&self) -> usize {
        self.known_leader_idx
            .lock()
            .map(|g| *g % self.peers.len())
            .unwrap_or(0)
    }

    fn advance_leader_idx(&self, current: usize) {
        if let Ok(mut g) = self.known_leader_idx.lock() {
            *g = (current + 1) % self.peers.len();
        }
    }

    async fn call_leader_with_retry(&self, req: &RpcRequest) -> Result<RpcResponse, ClusterError> {
        let mut last_err = ClusterError::QuorumUnavailable;
        // Whether a node may have accepted a proposal without saying what became of it.
        // A later refusal by another node does not change that.
        let mut unknown = false;
        let is_proposal = matches!(req, RpcRequest::ClientPropose(_));
        let settle = |err: ClusterError, unknown: bool| match err {
            ClusterError::OutcomeUnknown(_) => err,
            _ if unknown => ClusterError::OutcomeUnknown(err.to_string()),
            _ => err,
        };
        for attempt in 0..self.max_attempts {
            let idx = self.current_leader_idx();
            let Some(addr) = self.peers.get(idx) else {
                return Err(ClusterError::Config("no peers configured".to_string()));
            };

            let answer = match connect(addr, self.rpc_timeout).await {
                Ok(stream) => {
                    let answer = exchange(stream, req, self.rpc_timeout).await;
                    unknown |= is_proposal && answer.is_err();
                    answer
                }
                Err(err) => Err(err),
            };
            match answer {
                // These nodes gave up leadership, so another one can answer. The request
                // has an ID, so it is not applied twice.
                Ok(RpcResponse::ClientPropose(Err(
                    err @ (ClusterError::OutcomeUnknown(_) | ClusterError::Io(_)),
                ))) => {
                    unknown |= matches!(err, ClusterError::OutcomeUnknown(_));
                    self.advance_leader_idx(idx);
                    last_err = err;
                }
                Ok(RpcResponse::ClientPropose(Err(err)))
                    if !matches!(err, ClusterError::NotLeader { .. }) =>
                {
                    return Err(settle(err, unknown));
                }
                Ok(resp) => {
                    let not_leader = matches!(
                        &resp,
                        RpcResponse::ClientPropose(Err(ClusterError::NotLeader { .. }))
                            | RpcResponse::ClientReadTwin(Err(ClusterError::NotLeader { .. }))
                            | RpcResponse::ClientReadStateMachine(Err(
                                ClusterError::NotLeader { .. }
                            ))
                            | RpcResponse::ClientReadJobs(Err(ClusterError::NotLeader { .. }))
                    );
                    if not_leader {
                        self.advance_leader_idx(idx);
                        last_err = ClusterError::NotLeader { leader_hint: None };
                    } else {
                        return Ok(resp);
                    }
                }
                Err(err) => {
                    self.advance_leader_idx(idx);
                    last_err = err;
                }
            }

            let backoff_ms = 25u64.saturating_mul(1u64 << attempt.min(4));
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
        Err(settle(last_err, unknown))
    }
}
