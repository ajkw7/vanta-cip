#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Deterministic replicated state machine for Vanta CIP:
//! merges `DigitalTwin` deltas, appends `MonitoringEngine` & `Observatory`
//! records, manages leased + fenced scan jobs, and enforces client idempotency.

use std::collections::{BTreeMap, HashMap};

use cip_core::DigitalTwin;
use cip_monitor::{ChangeEvent, MonitoringEngine};
use cip_observatory::{Observatory, StatSnapshot};
use serde::{Deserialize, Serialize};

/// A client-submitted command wrapped with an idempotency key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRequest {
    pub client_id: String,
    pub request_id: u64,
    pub command: ClusterCommand,
}

/// Deterministic commands replicated via the Raft log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClusterCommand {
    NoOp,
    MergeTwin {
        delta: DigitalTwin,
        events: Vec<ChangeEvent>,
        snapshot: Option<StatSnapshot>,
    },
    SubmitScanJob {
        paths: Vec<String>,
        max_attempts: u32,
    },
    AcquireScanJob {
        worker_id: String,
        now_ms: u64,
        lease_ttl_ms: u64,
    },
    RenewLease {
        job_id: u64,
        worker_id: String,
        fencing_token: u64,
        now_ms: u64,
        lease_ttl_ms: u64,
    },
    CompleteScanJob {
        job_id: u64,
        worker_id: String,
        fencing_token: u64,
        delta: Option<DigitalTwin>,
        events: Vec<ChangeEvent>,
        snapshot: Option<StatSnapshot>,
        error: Option<String>,
    },
}

/// Lifecycle state of a distributed scan job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobStatus {
    Pending,
    Leased {
        worker_id: String,
        fencing_token: u64,
        lease_expires_at_ms: u64,
    },
    Completed,
    DeadLetter {
        last_error: String,
    },
}

/// A scan job tracked in the replicated state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanJob {
    pub id: u64,
    pub paths: Vec<String>,
    pub status: JobStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    pub fencing_token: u64,
}

/// Deterministic result of applying a `ClusterCommand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandOutcome {
    Applied,
    StaleDuplicate,
    JobSubmitted { job_id: u64 },
    JobAcquired { job: Option<ScanJob> },
    LeaseRenewed { renewed: bool },
    JobCompleted,
    JobRequeued { attempts: u32 },
    JobDeadLettered,
    StaleFencingToken,
    JobNotFound,
}

/// Replicated state machine held in memory and snapshotted to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStateMachine {
    pub twin: DigitalTwin,
    pub monitor: MonitoringEngine,
    pub observatory: Observatory,
    pub jobs: BTreeMap<u64, ScanJob>,
    pub next_job_id: u64,
    pub next_fencing_token: u64,
    pub dedup_table: HashMap<String, (u64, CommandOutcome)>,
    pub jobs_requeued_total: u64,
}

impl Default for ClusterStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterStateMachine {
    pub fn new() -> Self {
        Self {
            twin: DigitalTwin::new(),
            monitor: MonitoringEngine::new(),
            observatory: Observatory::new(),
            jobs: BTreeMap::new(),
            next_job_id: 1,
            next_fencing_token: 1,
            dedup_table: HashMap::new(),
            jobs_requeued_total: 0,
        }
    }

    /// Applies a `ClientRequest` with exact-once idempotency per `client_id`.
    pub fn apply_client_request(&mut self, req: ClientRequest) -> CommandOutcome {
        if !req.client_id.is_empty() && req.request_id > 0 {
            if let Some((last_seq, cached)) = self.dedup_table.get(&req.client_id) {
                if req.request_id == *last_seq {
                    return cached.clone();
                }
                if req.request_id < *last_seq {
                    return CommandOutcome::StaleDuplicate;
                }
            }
        }

        let outcome = self.apply_command(req.command);

        if !req.client_id.is_empty() && req.request_id > 0 {
            self.dedup_table
                .insert(req.client_id, (req.request_id, outcome.clone()));
        }
        outcome
    }

    fn apply_command(&mut self, command: ClusterCommand) -> CommandOutcome {
        match command {
            ClusterCommand::NoOp => CommandOutcome::Applied,
            ClusterCommand::MergeTwin {
                delta,
                events,
                snapshot,
            } => {
                self.merge_twin_delta(delta, events, snapshot);
                CommandOutcome::Applied
            }
            ClusterCommand::SubmitScanJob {
                paths,
                max_attempts,
            } => {
                let job_id = self.next_job_id;
                self.next_job_id = self.next_job_id.saturating_add(1);
                let job = ScanJob {
                    id: job_id,
                    paths,
                    status: JobStatus::Pending,
                    attempts: 0,
                    max_attempts: max_attempts.max(1),
                    fencing_token: 0,
                };
                self.jobs.insert(job_id, job);
                CommandOutcome::JobSubmitted { job_id }
            }
            ClusterCommand::AcquireScanJob {
                worker_id,
                now_ms,
                lease_ttl_ms,
            } => self.acquire_scan_job(worker_id, now_ms, lease_ttl_ms),
            ClusterCommand::RenewLease {
                job_id,
                worker_id,
                fencing_token,
                now_ms,
                lease_ttl_ms,
            } => self.renew_lease(job_id, &worker_id, fencing_token, now_ms, lease_ttl_ms),
            ClusterCommand::CompleteScanJob {
                job_id,
                worker_id,
                fencing_token,
                delta,
                events,
                snapshot,
                error,
            } => self.complete_scan_job(
                job_id,
                &worker_id,
                fencing_token,
                delta,
                events,
                snapshot,
                error,
            ),
        }
    }

    fn merge_twin_delta(
        &mut self,
        delta: DigitalTwin,
        events: Vec<ChangeEvent>,
        snapshot: Option<StatSnapshot>,
    ) {
        for (id, org) in delta.organizations {
            self.twin.organizations.insert(id, org);
        }
        for (id, net) in delta.networks {
            self.twin.networks.insert(id, net);
        }
        for (id, sys) in delta.systems {
            self.twin.systems.insert(id, sys);
        }
        for (id, app) in delta.applications {
            self.twin.applications.insert(id, app);
        }
        for (id, svc) in delta.services {
            self.twin.services.insert(id, svc);
        }
        for (id, cert) in delta.certificates {
            self.twin.certificates.insert(id, cert);
        }
        for (id, key) in delta.keys {
            self.twin.keys.insert(id, key);
        }
        for (id, algo) in delta.algorithms {
            self.twin.algorithms.insert(id, algo);
        }
        self.twin
            .trust_relationships
            .extend(delta.trust_relationships);

        cip_monitor::dedupe_certificates_by_identity(&mut self.twin);
        self.twin.advance_id_counter();

        for event in events {
            self.monitor.record(event);
        }
        if let Some(snap) = snapshot {
            self.observatory.record(snap);
        }
    }

    fn acquire_scan_job(
        &mut self,
        worker_id: String,
        now_ms: u64,
        lease_ttl_ms: u64,
    ) -> CommandOutcome {
        let mut target_id = None;
        let mut was_expired_lease = false;

        for (id, job) in &self.jobs {
            match &job.status {
                JobStatus::Pending => {
                    target_id = Some(*id);
                    break;
                }
                JobStatus::Leased {
                    lease_expires_at_ms,
                    ..
                } if *lease_expires_at_ms <= now_ms => {
                    target_id = Some(*id);
                    was_expired_lease = true;
                    break;
                }
                _ => {}
            }
        }

        let Some(job_id) = target_id else {
            return CommandOutcome::JobAcquired { job: None };
        };

        let Some(job) = self.jobs.get_mut(&job_id) else {
            return CommandOutcome::JobAcquired { job: None };
        };

        if was_expired_lease {
            self.jobs_requeued_total = self.jobs_requeued_total.saturating_add(1);
        }

        let token = self.next_fencing_token;
        self.next_fencing_token = self.next_fencing_token.saturating_add(1);
        job.attempts = job.attempts.saturating_add(1);
        job.fencing_token = token;
        job.status = JobStatus::Leased {
            worker_id,
            fencing_token: token,
            lease_expires_at_ms: now_ms.saturating_add(lease_ttl_ms),
        };

        CommandOutcome::JobAcquired {
            job: Some(job.clone()),
        }
    }

    fn renew_lease(
        &mut self,
        job_id: u64,
        worker_id: &str,
        fencing_token: u64,
        now_ms: u64,
        lease_ttl_ms: u64,
    ) -> CommandOutcome {
        let Some(job) = self.jobs.get_mut(&job_id) else {
            return CommandOutcome::JobNotFound;
        };

        match &mut job.status {
            JobStatus::Leased {
                worker_id: holder,
                fencing_token: active_token,
                lease_expires_at_ms,
            } if holder == worker_id && *active_token == fencing_token => {
                *lease_expires_at_ms = now_ms.saturating_add(lease_ttl_ms);
                CommandOutcome::LeaseRenewed { renewed: true }
            }
            _ => CommandOutcome::LeaseRenewed { renewed: false },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_scan_job(
        &mut self,
        job_id: u64,
        worker_id: &str,
        fencing_token: u64,
        delta: Option<DigitalTwin>,
        events: Vec<ChangeEvent>,
        snapshot: Option<StatSnapshot>,
        error: Option<String>,
    ) -> CommandOutcome {
        let Some(job) = self.jobs.get(&job_id) else {
            return CommandOutcome::JobNotFound;
        };

        let is_valid_holder = matches!(
            &job.status,
            JobStatus::Leased {
                worker_id: holder,
                fencing_token: active_token,
                ..
            } if holder == worker_id && *active_token == fencing_token
        );

        if !is_valid_holder {
            return CommandOutcome::StaleFencingToken;
        }

        if let Some(err_msg) = error {
            let Some(job_mut) = self.jobs.get_mut(&job_id) else {
                return CommandOutcome::JobNotFound;
            };
            if job_mut.attempts < job_mut.max_attempts {
                job_mut.status = JobStatus::Pending;
                self.jobs_requeued_total = self.jobs_requeued_total.saturating_add(1);
                CommandOutcome::JobRequeued {
                    attempts: job_mut.attempts,
                }
            } else {
                job_mut.status = JobStatus::DeadLetter {
                    last_error: err_msg,
                };
                CommandOutcome::JobDeadLettered
            }
        } else {
            if let Some(twin_delta) = delta {
                self.merge_twin_delta(twin_delta, events, snapshot);
            }
            if let Some(job_mut) = self.jobs.get_mut(&job_id) {
                job_mut.status = JobStatus::Completed;
            }
            CommandOutcome::JobCompleted
        }
    }
}
