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

use std::collections::{BTreeMap, HashMap, HashSet};

use cip_core::{DigitalTwin, NodeId};
use cip_monitor::{ChangeEvent, MonitoringEngine};
use cip_observatory::{Observatory, StatSnapshot};
use serde::{Deserialize, Serialize};

use crate::feature_level::FeatureLevel;
use crate::renumber::{first_free_id, renumber};

/// How many finished jobs, change events and statistics the state keeps from level 3 on. Every
/// replica must agree on these numbers, so changing one takes a new level. They count instead of
/// looking at the age, because that bounds the size of the state whatever the load.
pub const MAX_FINISHED_JOBS: usize = 10_000;
pub const MAX_EVENTS: usize = 50_000;
pub const MAX_STAT_SNAPSHOTS: usize = 1_000;
/// How many clients the state remembers the last request of from level 4 on, and how many are
/// left when there are more. Forgetting several at once saves sorting them for every new client.
pub const MAX_CLIENTS: usize = 20_000;
pub const CLIENTS_KEPT: usize = 18_000;

/// Retention limits applied by `ClusterStateMachine`. Production uses the module constants;
/// deterministic replay tests override them with smaller bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateMachineLimits {
    pub max_finished_jobs: usize,
    pub max_events: usize,
    pub max_stat_snapshots: usize,
    pub max_clients: usize,
    pub clients_kept: usize,
}

impl Default for StateMachineLimits {
    fn default() -> Self {
        Self {
            max_finished_jobs: MAX_FINISHED_JOBS,
            max_events: MAX_EVENTS,
            max_stat_snapshots: MAX_STAT_SNAPSHOTS,
            max_clients: MAX_CLIENTS,
            clients_kept: CLIENTS_KEPT,
        }
    }
}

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
    /// The delta must hold everything it refers to: from level 2 on, its IDs and those of
    /// the events are only names within this command, and applying it assigns new ones.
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
        /// From level 2 on, the leader replaces this by its own time.
        now_ms: u64,
        lease_ttl_ms: u64,
    },
    RenewLease {
        job_id: u64,
        worker_id: String,
        fencing_token: u64,
        /// See `AcquireScanJob`.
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
    /// Only the leader itself appends this, never for a client.
    SetFeatureLevel(FeatureLevel),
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
    /// `None` in states of versions that had no levels, and in a node that has neither
    /// data nor heard yet what the rest of its cluster uses.
    #[serde(default)]
    pub feature_level: Option<FeatureLevel>,
    /// The next node ID from level 2 on. 0 until it is first needed.
    #[serde(default, skip_serializing_if = "is_zero")]
    next_node_id: u64,
    /// When each client in `dedup_table` last sent a new request, by `client_clock`. From level
    /// 4 on; clients that are missing here were last active before.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    client_last_active: HashMap<String, u64>,
    /// Counts the new requests of clients from level 4 on.
    #[serde(default, skip_serializing_if = "is_zero")]
    client_clock: u64,
    #[serde(skip)]
    pub(crate) limits: StateMachineLimits,
}

fn is_zero(number: &u64) -> bool {
    *number == 0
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
            feature_level: None,
            next_node_id: 0,
            client_last_active: HashMap::new(),
            client_clock: 0,
            limits: StateMachineLimits::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_limits(&mut self, limits: StateMachineLimits) {
        self.limits = limits;
    }

    #[cfg(test)]
    pub(crate) fn client_clock(&self) -> u64 {
        self.client_clock
    }

    #[cfg(test)]
    pub(crate) fn client_last_active(&self) -> &HashMap<String, u64> {
        &self.client_last_active
    }

    /// The rules to apply the next command by.
    pub fn level(&self) -> FeatureLevel {
        self.feature_level.unwrap_or(FeatureLevel::V1)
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
        if self.level() >= FeatureLevel::V3 {
            self.forget_oldest(
                self.limits.max_finished_jobs,
                self.limits.max_events,
                self.limits.max_stat_snapshots,
            );
        }

        if !req.client_id.is_empty() && req.request_id > 0 {
            if self.level() >= FeatureLevel::V4 {
                self.client_clock = self.client_clock.saturating_add(1);
                self.client_last_active
                    .insert(req.client_id.clone(), self.client_clock);
            }
            self.dedup_table
                .insert(req.client_id, (req.request_id, outcome.clone()));
        }
        if self.level() >= FeatureLevel::V4 {
            self.forget_idle_clients(self.limits.max_clients, self.limits.clients_kept);
        }
        outcome
    }

    /// Leaves `keep` clients if there are more than `max`: those that were active last. The IDs
    /// decide between clients from before level 4, as every replica must forget the same ones.
    fn forget_idle_clients(&mut self, max: usize, keep: usize) {
        if self.dedup_table.len() <= max {
            return;
        }
        let mut clients: Vec<(u64, String)> = self
            .dedup_table
            .keys()
            .map(|id| {
                let last_active = self.client_last_active.get(id).copied().unwrap_or(0);
                (last_active, id.clone())
            })
            .collect();
        clients.sort_unstable();
        let surplus = clients.len().saturating_sub(keep);
        for (_, id) in clients.into_iter().take(surplus) {
            self.dedup_table.remove(&id);
            self.client_last_active.remove(&id);
        }
    }

    fn apply_command(&mut self, command: ClusterCommand) -> CommandOutcome {
        match command {
            ClusterCommand::NoOp => CommandOutcome::Applied,
            ClusterCommand::MergeTwin {
                delta,
                events,
                snapshot,
            } => {
                let (delta, events) = self.renumber(delta, events);
                self.merge_twin_delta(delta);
                self.record_observations(events, snapshot);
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
            ClusterCommand::SetFeatureLevel(level) => {
                self.feature_level = Some(self.level().max(level));
                CommandOutcome::Applied
            }
        }
    }

    /// Jobs that still wait or run always stay.
    fn forget_oldest(&mut self, jobs: usize, events: usize, stat_snapshots: usize) {
        self.monitor.keep_newest(events);
        self.observatory.keep_newest(stat_snapshots);
        // Counting comes first, as there is nothing to do for most commands.
        if self.jobs.len() <= jobs {
            return;
        }
        let is_finished = |job: &ScanJob| {
            matches!(
                job.status,
                JobStatus::Completed | JobStatus::DeadLetter { .. }
            )
        };
        let finished = self.jobs.values().filter(|job| is_finished(job)).count();
        let mut surplus = finished.saturating_sub(jobs);
        if surplus > 0 {
            self.jobs.retain(|_, job| {
                let forget = surplus > 0 && is_finished(job);
                surplus -= usize::from(forget);
                !forget
            });
        }
    }

    fn record_observations(&mut self, events: Vec<ChangeEvent>, snapshot: Option<StatSnapshot>) {
        for event in events {
            self.monitor.record(event);
        }
        if let Some(snap) = snapshot {
            self.observatory.record(snap);
        }
    }

    /// Replaces the sender's IDs by unused ones. Before level 2 they are used as they are,
    /// so results of different processes overwrite each other.
    fn renumber(
        &mut self,
        delta: DigitalTwin,
        mut events: Vec<ChangeEvent>,
    ) -> (DigitalTwin, Vec<ChangeEvent>) {
        if self.level() < FeatureLevel::V2 {
            return (delta, events);
        }
        if self.next_node_id == 0 {
            self.next_node_id = first_free_id(&self.twin, self.monitor.events());
        }
        let delta = renumber(&self.twin, &mut self.next_node_id, delta, &mut events);
        (delta, events)
    }

    fn merge_twin_delta(&mut self, mut delta: DigitalTwin) {
        if self.level() < FeatureLevel::V1 {
            // The older nodes lose these when they read the entry.
            for service in delta.services.values_mut() {
                service.certificate_validation = None;
            }
            for cert in delta.certificates.values_mut() {
                cert.x509 = Default::default();
            }
        }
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

        if self.level() < FeatureLevel::V1 {
            self.dedupe_certificates_v0();
        } else {
            cip_monitor::dedupe_certificates_by_identity(&mut self.twin);
        }
        self.twin.advance_id_counter();
    }

    /// Without fingerprints the same certificates are kept as ever, but level 0 drops the
    /// trust edges of the others instead of moving them.
    fn dedupe_certificates_v0(&mut self) {
        let edges = std::mem::take(&mut self.twin.trust_relationships);
        let mut removed: HashSet<NodeId> = self.twin.certificates.keys().copied().collect();
        cip_monitor::dedupe_certificates_by_identity(&mut self.twin);
        removed.retain(|id| !self.twin.certificates.contains_key(id));
        self.twin.trust_relationships = edges;
        self.twin
            .trust_relationships
            .retain(|edge| !removed.contains(&edge.from) && !removed.contains(&edge.to));
    }

    fn acquire_scan_job(
        &mut self,
        worker_id: String,
        now_ms: u64,
        lease_ttl_ms: u64,
    ) -> CommandOutcome {
        let has_attempt_limit = self.level() >= FeatureLevel::V1;
        let mut target_id = None;
        let mut was_expired_lease = false;

        for (id, job) in &mut self.jobs {
            match &job.status {
                JobStatus::Pending => {
                    target_id = Some(*id);
                    break;
                }
                JobStatus::Leased {
                    lease_expires_at_ms,
                    ..
                } if *lease_expires_at_ms <= now_ms => {
                    if has_attempt_limit && job.attempts >= job.max_attempts {
                        job.status = JobStatus::DeadLetter {
                            last_error: format!("lease expired after {} attempts", job.attempts),
                        };
                        continue;
                    }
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
            let has_delta = delta.is_some();
            let (delta, events) = self.renumber(delta.unwrap_or_default(), events);
            if has_delta || self.level() >= FeatureLevel::V1 {
                self.record_observations(events, snapshot);
            }
            if has_delta {
                self.merge_twin_delta(delta);
            }
            if let Some(job_mut) = self.jobs.get_mut(&job_id) {
                job_mut.status = JobStatus::Completed;
            }
            CommandOutcome::JobCompleted
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submit(sm: &mut ClusterStateMachine, max_attempts: u32) {
        sm.apply_command(ClusterCommand::SubmitScanJob {
            paths: Vec::new(),
            max_attempts,
        });
    }

    fn acquire(sm: &mut ClusterStateMachine, now_ms: u64) -> Option<ScanJob> {
        let outcome = sm.apply_command(ClusterCommand::AcquireScanJob {
            worker_id: "worker".to_string(),
            now_ms,
            lease_ttl_ms: 10,
        });
        match outcome {
            CommandOutcome::JobAcquired { job } => job,
            other => panic!("expected JobAcquired, got {other:?}"),
        }
    }

    #[test]
    fn a_completed_job_records_its_events_without_a_delta() {
        let mut sm = ClusterStateMachine::new();
        submit(&mut sm, 1);
        let job = acquire(&mut sm, 0).unwrap();
        let outcome = sm.apply_command(ClusterCommand::CompleteScanJob {
            job_id: job.id,
            worker_id: "worker".to_string(),
            fencing_token: job.fencing_token,
            delta: None,
            events: vec![ChangeEvent {
                node: cip_core::NodeMeta::new("n").id,
                kind: cip_monitor::ChangeKind::KeyRotated,
                observed_at: std::time::SystemTime::now(),
                detail: "gone".to_string(),
            }],
            snapshot: Some(StatSnapshot::default()),
            error: None,
        });
        assert_eq!(outcome, CommandOutcome::JobCompleted);
        assert_eq!(sm.monitor.events().len(), 1);
        assert_eq!(sm.observatory.history().len(), 1);
    }

    #[test]
    fn an_expired_lease_without_attempts_left_is_dead_lettered() {
        let mut sm = ClusterStateMachine::new();
        submit(&mut sm, 2);
        submit(&mut sm, 1);

        // Every worker crashes without reporting anything.
        let first = acquire(&mut sm, 0).unwrap();
        assert_eq!((first.id, first.attempts), (1, 1));
        let second = acquire(&mut sm, 10).unwrap();
        assert_eq!((second.id, second.attempts), (1, 2));

        // Job 1 used both attempts, so the same call hands out job 2.
        let third = acquire(&mut sm, 20).unwrap();
        assert_eq!((third.id, third.attempts), (2, 1));
        assert_eq!(
            sm.jobs[&1].status,
            JobStatus::DeadLetter {
                last_error: "lease expired after 2 attempts".to_string(),
            }
        );
        assert_eq!(sm.jobs[&1].attempts, 2);
        assert_eq!(sm.jobs_requeued_total, 1);

        assert!(acquire(&mut sm, 30).is_none());
        assert!(matches!(sm.jobs[&2].status, JobStatus::DeadLetter { .. }));

        // The last worker of job 1 comes back too late.
        let late = sm.apply_command(ClusterCommand::CompleteScanJob {
            job_id: 1,
            worker_id: "worker".to_string(),
            fencing_token: second.fencing_token,
            delta: None,
            events: Vec::new(),
            snapshot: None,
            error: None,
        });
        assert_eq!(late, CommandOutcome::StaleFencingToken);
    }

    #[test]
    fn level_0_keeps_the_rules_of_the_first_release_until_the_log_raises_it() {
        use cip_core::{Certificate, NodeMeta, TrustKind, TrustRelationship};
        use std::time::SystemTime;
        let cert = |subject: &str, fingerprint: &str| {
            let x509 = cip_core::X509Details {
                fingerprint_sha256: Some(fingerprint.to_string()),
                ..Default::default()
            };
            Certificate {
                meta: NodeMeta::new(subject),
                service_id: None,
                subject: subject.to_string(),
                issuer: "CN=ca".to_string(),
                not_before: SystemTime::UNIX_EPOCH,
                not_after: SystemTime::UNIX_EPOCH,
                key_id: None,
                signature_algorithm_id: None,
                x509,
            }
        };
        let merge = |sm: &mut ClusterStateMachine, fingerprint: &str| {
            let (leaf, ca) = (cert("CN=leaf", fingerprint), cert("CN=ca", "ca"));
            let mut delta = DigitalTwin::new();
            delta.trust_relationships.push(TrustRelationship {
                from: leaf.meta.id,
                to: ca.meta.id,
                kind: TrustKind::Chains,
            });
            let id = leaf.meta.id;
            delta.certificates.insert(id, leaf);
            delta.certificates.insert(ca.meta.id, ca);
            sm.apply_command(ClusterCommand::MergeTwin {
                delta,
                events: Vec::new(),
                snapshot: None,
            });
            id
        };
        let complete = |sm: &mut ClusterStateMachine, job: ScanJob| {
            sm.apply_command(ClusterCommand::CompleteScanJob {
                job_id: job.id,
                worker_id: "worker".to_string(),
                fencing_token: job.fencing_token,
                delta: None,
                events: Vec::new(),
                snapshot: Some(StatSnapshot::default()),
                error: None,
            })
        };

        let mut sm = ClusterStateMachine::new();
        sm.feature_level = Some(FeatureLevel::V0);
        submit(&mut sm, 1);
        for attempts in 1..=5 {
            let job = acquire(&mut sm, u64::from(attempts) * 10).unwrap();
            assert_eq!((job.id, job.attempts), (1, attempts));
        }
        let job = acquire(&mut sm, 100).unwrap();
        assert_eq!(complete(&mut sm, job), CommandOutcome::JobCompleted);
        assert!(sm.observatory.history().is_empty());

        // Names tell certificates apart, and the edges of the older ones go.
        merge(&mut sm, "aa");
        let kept = merge(&mut sm, "bb");
        assert_eq!(sm.twin.certificates.len(), 2);
        assert_eq!(sm.twin.certificates[&kept].x509, Default::default());
        assert_eq!(sm.twin.trust_relationships.len(), 1);
        assert_eq!(sm.twin.trust_relationships[0].from, kept);

        sm.apply_command(ClusterCommand::SetFeatureLevel(FeatureLevel::V1));
        assert_eq!(sm.level(), FeatureLevel::V1);
        // It never goes back.
        sm.apply_command(ClusterCommand::SetFeatureLevel(FeatureLevel::V0));
        assert_eq!(sm.level(), FeatureLevel::V1);

        submit(&mut sm, 1);
        let job = acquire(&mut sm, 200).unwrap();
        assert!(acquire(&mut sm, 210).is_none());
        assert_eq!(complete(&mut sm, job), CommandOutcome::StaleFencingToken);
        submit(&mut sm, 1);
        let job = acquire(&mut sm, 220).unwrap();
        assert_eq!(complete(&mut sm, job), CommandOutcome::JobCompleted);
        assert_eq!(sm.observatory.history().len(), 1);
        let kept = merge(&mut sm, "cc");
        let cert = &sm.twin.certificates[&kept];
        assert_eq!(cert.x509.fingerprint_sha256.as_deref(), Some("cc"));
    }

    /// What a new process finds on `host`: its IDs start at 1, whoever scans.
    fn scan(host: &str, fingerprint: &str) -> ClusterCommand {
        use cip_core::*;
        use std::time::SystemTime;
        let id = NodeId::from_raw;
        let meta = |raw: u64, label: &str| {
            let mut meta = NodeMeta::new(label);
            meta.id = id(raw);
            meta
        };
        let cert = |raw: u64, subject: &str, fingerprint: &str| Certificate {
            meta: meta(raw, subject),
            service_id: (raw == 8).then(|| id(5)),
            subject: subject.to_string(),
            issuer: "CN=ca".to_string(),
            not_before: SystemTime::UNIX_EPOCH,
            not_after: SystemTime::UNIX_EPOCH,
            key_id: (raw == 8).then(|| id(7)),
            signature_algorithm_id: (raw == 8).then(|| id(6)),
            x509: X509Details {
                fingerprint_sha256: Some(fingerprint.to_string()),
                ..Default::default()
            },
        };
        let mut delta = DigitalTwin::new();
        let organization = Organization {
            meta: meta(1, "scan"),
        };
        delta.organizations.insert(id(1), organization);
        let network = Network {
            meta: meta(2, "scan"),
            organization_id: id(1),
            cidr: None,
        };
        delta.networks.insert(id(2), network);
        let system = System {
            meta: meta(3, host),
            network_id: id(2),
            hostname: Some(host.to_string()),
            addresses: Vec::new(),
        };
        delta.systems.insert(id(3), system);
        let application = Application {
            meta: meta(4, "tls:443"),
            system_id: id(3),
        };
        delta.applications.insert(id(4), application);
        let service = Service {
            meta: meta(5, &format!("{host}:443")),
            application_id: id(4),
            port: Some(443),
            protocol: ServiceProtocol::Tls,
            negotiated_protocol_version: None,
            negotiated_cipher_suite: Some(fingerprint.to_string()),
            certificate_validation: None,
        };
        delta.services.insert(id(5), service);
        let algorithm = Algorithm {
            meta: meta(6, &format!("algorithm of {host}")),
            family: AlgorithmFamily::Signature,
            post_quantum: false,
        };
        delta.algorithms.insert(id(6), algorithm);
        let key = Key {
            meta: meta(7, &format!("key of {host}")),
            algorithm_id: id(6),
            size_bits: Some(2048),
        };
        delta.keys.insert(id(7), key);
        let leaf = cert(8, &format!("CN={host}"), fingerprint);
        delta.certificates.insert(id(8), leaf);
        delta.certificates.insert(id(9), cert(9, "CN=ca", "ca"));
        delta.trust_relationships.push(TrustRelationship {
            from: id(8),
            to: id(9),
            kind: TrustKind::Chains,
        });
        ClusterCommand::MergeTwin {
            delta,
            events: vec![ChangeEvent {
                node: id(8),
                kind: cip_monitor::ChangeKind::CertificateIssued,
                observed_at: SystemTime::UNIX_EPOCH,
                detail: host.to_string(),
            }],
            snapshot: None,
        }
    }

    /// Follows every reference from the certificate of `host` to the organization.
    fn assert_whole(sm: &ClusterStateMachine, host: &str) {
        let twin = &sm.twin;
        let subject = format!("CN={host}");
        let mut found = twin.certificates.values().filter(|c| c.subject == subject);
        let (cert, None) = (found.next().unwrap(), found.next()) else {
            panic!("{host} has several certificates");
        };
        let key = &twin.keys[&cert.key_id.unwrap()];
        assert_eq!(key.meta.label, format!("key of {host}"));
        for algorithm in [key.algorithm_id, cert.signature_algorithm_id.unwrap()] {
            let label = &twin.algorithms[&algorithm].meta.label;
            assert_eq!(*label, format!("algorithm of {host}"));
        }
        let service = &twin.services[&cert.service_id.unwrap()];
        assert_eq!(service.meta.label, format!("{host}:443"));
        assert_eq!(
            service.negotiated_cipher_suite,
            cert.x509.fingerprint_sha256
        );
        let system = &twin.systems[&twin.applications[&service.application_id].system_id];
        assert_eq!(system.meta.label, host);
        let network = &twin.networks[&system.network_id];
        assert!(twin.organizations.contains_key(&network.organization_id));
        let mut issuers = twin
            .trust_relationships
            .iter()
            .filter(|edge| edge.from == cert.meta.id)
            .map(|edge| twin.certificates[&edge.to].subject.as_str());
        assert_eq!((issuers.next(), issuers.next()), (Some("CN=ca"), None));
        let newest = sm.monitor.events().iter().rfind(|e| e.detail == host);
        assert_eq!(newest.unwrap().node, cert.meta.id);
    }

    #[test]
    fn scans_of_different_processes_do_not_overwrite_each_other() {
        let counts = |sm: &ClusterStateMachine| {
            let twin = &sm.twin;
            [
                twin.organizations.len(),
                twin.networks.len(),
                twin.systems.len(),
                twin.applications.len(),
                twin.services.len(),
                twin.algorithms.len(),
                twin.keys.len(),
                twin.certificates.len(),
                twin.trust_relationships.len(),
            ]
        };
        // The old rules stay as they were, for the entries in old logs.
        let mut old = ClusterStateMachine::new();
        old.feature_level = Some(FeatureLevel::V1);
        old.apply_command(scan("a", "a1"));
        old.apply_command(scan("b", "b1"));
        assert_eq!(counts(&old), [1, 1, 1, 1, 1, 1, 1, 2, 2]);
        assert_eq!(old.twin.certificates[&NodeId::from_raw(8)].subject, "CN=b");
        let state = serde_json::to_value(&old).unwrap();
        assert!(state.get("next_node_id").is_none());

        // The nodes from before the upgrade keep their IDs.
        let mut sm = ClusterStateMachine::new();
        sm.feature_level = Some(FeatureLevel::V1);
        sm.apply_command(scan("b", "b1"));
        sm.apply_command(ClusterCommand::SetFeatureLevel(FeatureLevel::V2));
        sm.apply_command(scan("a", "a1"));
        sm.apply_command(scan("c", "c1"));
        assert_eq!(counts(&sm), [1, 1, 3, 3, 3, 3, 3, 4, 3]);
        for host in ["a", "b", "c"] {
            assert_whole(&sm, host);
        }

        // Another replica gets there by a snapshot and the rest of the log.
        let snapshot = serde_json::to_string(&sm).unwrap();
        let mut other: ClusterStateMachine = serde_json::from_str(&snapshot).unwrap();
        // Scanned again without a change, and with a renewed certificate.
        for (host, fingerprint) in [("a", "a1"), ("a", "a1"), ("b", "b1"), ("c", "c1")] {
            let sent = serde_json::to_string(&scan(host, fingerprint)).unwrap();
            for replica in [&mut sm, &mut other] {
                replica.apply_command(serde_json::from_str(&sent).unwrap());
            }
            assert_eq!(counts(&sm), [1, 1, 3, 3, 3, 3, 3, 4, 3]);
            assert_whole(&sm, host);
        }
        assert_eq!(
            serde_json::to_value(&sm).unwrap(),
            serde_json::to_value(&other).unwrap()
        );
        for (id, cert) in &sm.twin.certificates {
            assert_eq!(*id, cert.meta.id);
        }
    }

    #[test]
    fn a_job_result_gets_new_ids_and_unknown_references_stay_unknown() {
        let mut sm = ClusterStateMachine::new();
        sm.feature_level = Some(FeatureLevel::V2);
        sm.apply_command(scan("a", "a1"));
        submit(&mut sm, 1);
        let job = acquire(&mut sm, 0).unwrap();
        let ClusterCommand::MergeTwin {
            mut delta,
            mut events,
            ..
        } = scan("b", "b1")
        else {
            unreachable!()
        };
        // Neither is in the delta, but the state has nodes with these numbers.
        let missing = NodeId::from_raw(1);
        delta.organizations.clear();
        delta
            .certificates
            .get_mut(&NodeId::from_raw(9))
            .unwrap()
            .key_id = Some(NodeId::from_raw(3));
        delta.systems.clear();
        events[0].node = missing;
        let outcome = sm.apply_command(ClusterCommand::CompleteScanJob {
            job_id: job.id,
            worker_id: "worker".to_string(),
            fencing_token: job.fencing_token,
            delta: Some(delta),
            events,
            snapshot: None,
            error: None,
        });
        assert_eq!(outcome, CommandOutcome::JobCompleted);
        assert_whole(&sm, "a");
        let ca = sm.twin.certificates.values().find(|c| c.subject == "CN=ca");
        assert!(!sm.twin.keys.contains_key(&ca.unwrap().key_id.unwrap()));
        let node = sm.monitor.events()[1].node;
        assert!(!sm.twin.organizations.contains_key(&node));
        assert!(!sm.twin.certificates.contains_key(&node));
    }

    #[test]
    fn only_the_oldest_finished_jobs_and_observations_are_forgotten() {
        let mut sm = ClusterStateMachine::new();
        for detail in ["e1", "e2", "e3"] {
            sm.apply_command(scan(detail, detail));
            sm.observatory.record(StatSnapshot {
                counts: [(detail.to_string(), 1)].into(),
                ..Default::default()
            });
        }
        // Job 1 runs, 2 to 5 are finished one way or the other, and 6 waits.
        for _ in 1..=6 {
            submit(&mut sm, 1);
        }
        for id in 1..=5 {
            assert_eq!(acquire(&mut sm, 0).unwrap().id, id);
        }
        for id in [2, 3, 5] {
            sm.jobs.get_mut(&id).unwrap().status = JobStatus::Completed;
        }
        sm.jobs.get_mut(&4).unwrap().status = JobStatus::DeadLetter {
            last_error: String::new(),
        };
        let kept = |sm: &ClusterStateMachine| sm.jobs.keys().copied().collect::<Vec<_>>();
        sm.forget_oldest(4, 3, 3);
        assert_eq!(kept(&sm), [1, 2, 3, 4, 5, 6]);
        sm.forget_oldest(2, 2, 1);
        assert_eq!(kept(&sm), [1, 4, 5, 6]);
        let events: Vec<_> = sm.monitor.events().iter().map(|e| &e.detail).collect();
        assert_eq!(events, ["e2", "e3"]);
        assert_eq!(sm.observatory.history().len(), 1);
        assert!(sm.observatory.history()[0].counts.contains_key("e3"));
        // The number of a forgotten job is not used again.
        submit(&mut sm, 1);
        assert_eq!(kept(&sm), [1, 4, 5, 6, 7]);
    }

    #[test]
    fn the_state_is_only_trimmed_from_level_3_on() {
        let mut sm = ClusterStateMachine::new();
        sm.feature_level = Some(FeatureLevel::V2);
        let request = |command| ClientRequest {
            client_id: String::new(),
            request_id: 0,
            command,
        };
        let many = MAX_STAT_SNAPSHOTS + 5;
        for _ in 0..many {
            sm.observatory.record(StatSnapshot::default());
        }
        sm.apply_client_request(request(ClusterCommand::NoOp));
        assert_eq!(sm.observatory.history().len(), many);
        // The entry that raises the level already trims, on every replica alike.
        let raise = ClusterCommand::SetFeatureLevel(FeatureLevel::V3);
        sm.apply_client_request(request(raise));
        assert_eq!(sm.observatory.history().len(), MAX_STAT_SNAPSHOTS);
    }

    #[test]
    fn the_clients_that_were_active_last_are_remembered_from_level_4_on() {
        let submit = |sm: &mut ClusterStateMachine, client: &str, request_id| {
            sm.apply_client_request(ClientRequest {
                client_id: client.to_string(),
                request_id,
                command: ClusterCommand::SubmitScanJob {
                    paths: Vec::new(),
                    max_attempts: 1,
                },
            })
        };
        let known = |sm: &ClusterStateMachine| {
            let mut ids: Vec<_> = sm.dedup_table.keys().cloned().collect();
            ids.sort();
            ids
        };
        let mut sm = ClusterStateMachine::new();
        sm.feature_level = Some(FeatureLevel::V3);
        for client in ["b", "a", "c"] {
            submit(&mut sm, client, 1);
        }
        assert!(sm.client_last_active.is_empty());
        let old_form = serde_json::to_value(&sm).unwrap();
        assert!(old_form.get("client_last_active").is_none());

        sm.feature_level = Some(FeatureLevel::V4);
        let first = submit(&mut sm, "d", 1);
        submit(&mut sm, "a", 2);
        sm.forget_idle_clients(5, 1);
        assert_eq!(known(&sm).len(), 4);
        // A replica that starts from a snapshot forgets the same ones.
        let mut copy: ClusterStateMachine =
            serde_json::from_value(serde_json::to_value(&sm).unwrap()).unwrap();
        for sm in [&mut sm, &mut copy] {
            sm.forget_idle_clients(3, 3);
            assert_eq!(known(sm), ["a", "c", "d"]);
            // A repeated request still gets its first answer.
            assert_eq!(submit(sm, "d", 1), first);
            sm.forget_idle_clients(2, 1);
            assert_eq!(known(sm), ["a"]);
            assert_eq!(sm.client_last_active.len(), 1);
        }

        for n in 0..MAX_CLIENTS {
            submit(&mut sm, &format!("client-{n}"), 1);
        }
        assert_eq!(sm.dedup_table.len(), CLIENTS_KEPT);
        assert_eq!(sm.client_last_active.len(), CLIENTS_KEPT);
        assert!(!sm.dedup_table.contains_key("a"));
    }

    #[test]
    fn unknown_levels_are_not_read() {
        let command = ClusterCommand::SetFeatureLevel(FeatureLevel::V1);
        let json = serde_json::to_string(&command).unwrap();
        assert_eq!(json, r#"{"SetFeatureLevel":1}"#);
        let newer = json.replace('1', "5");
        assert!(serde_json::from_str::<ClusterCommand>(&newer).is_err());

        let mut state = serde_json::to_value(ClusterStateMachine::new()).unwrap();
        state["feature_level"] = 5.into();
        assert!(serde_json::from_value::<ClusterStateMachine>(state).is_err());
    }
}
