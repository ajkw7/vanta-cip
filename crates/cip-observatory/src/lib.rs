#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Aggregates org-wide algorithm/CA usage counts into time-bucketed
//! snapshots. Counts only, never per-asset identity.

use std::collections::HashMap;
use std::time::SystemTime;

use cip_core::DigitalTwin;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatSnapshot {
    pub observed_at: Option<SystemTime>,
    /// e.g. "tls1.3" -> fraction of observed endpoints using it.
    pub counts: HashMap<String, u64>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Observatory {
    snapshots: Vec<StatSnapshot>,
}

impl Observatory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, snapshot: StatSnapshot) {
        self.snapshots.push(snapshot);
    }

    /// Forgets all but the last `count` snapshots.
    pub fn keep_newest(&mut self, count: usize) {
        let surplus = self.snapshots.len().saturating_sub(count);
        self.snapshots.drain(..surplus);
    }

    pub fn history(&self) -> &[StatSnapshot] {
        &self.snapshots
    }
}

/// Keys: `"key_algo:<name>"`, `"sig_algo:<name>"`, `"issuer:<name>"`,
/// `"post_quantum:{true,false}"`.
pub fn snapshot_from_twin(twin: &DigitalTwin) -> StatSnapshot {
    let mut counts: HashMap<String, u64> = HashMap::new();
    let mut bump = |key: String| *counts.entry(key).or_insert(0) += 1;

    for cert in twin.certificates.values() {
        bump(format!("issuer:{}", cert.issuer));

        if let Some(key_algo) = cert
            .key_id
            .and_then(|id| twin.keys.get(&id))
            .and_then(|k| twin.algorithms.get(&k.algorithm_id))
        {
            bump(format!("key_algo:{}", key_algo.meta.label));
            bump(format!("post_quantum:{}", key_algo.post_quantum));
        }
        if let Some(sig_algo) = cert
            .signature_algorithm_id
            .and_then(|id| twin.algorithms.get(&id))
        {
            bump(format!("sig_algo:{}", sig_algo.meta.label));
        }
    }

    StatSnapshot {
        observed_at: Some(SystemTime::now()),
        counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cip_core::{Algorithm, AlgorithmFamily, Certificate, Key, NodeMeta};

    #[test]
    fn counts_key_algorithms_and_issuers() {
        let mut twin = DigitalTwin::new();
        let algo = Algorithm {
            meta: NodeMeta::new("RSA"),
            family: AlgorithmFamily::KeyExchange,
            post_quantum: false,
        };
        let algo_id = algo.meta.id;
        let key = Key {
            meta: NodeMeta::new("k"),
            algorithm_id: algo_id,
            size_bits: Some(2048),
        };
        let key_id = key.meta.id;
        let cert = Certificate {
            meta: NodeMeta::new("c"),
            service_id: None,
            subject: "CN=example".into(),
            issuer: "CN=Example CA".into(),
            not_before: SystemTime::now(),
            not_after: SystemTime::now(),
            key_id: Some(key_id),
            signature_algorithm_id: None,
            x509: Default::default(),
        };
        twin.algorithms.insert(algo_id, algo);
        twin.keys.insert(key_id, key);
        twin.certificates.insert(cert.meta.id, cert);

        let snapshot = snapshot_from_twin(&twin);
        assert_eq!(snapshot.counts.get("key_algo:RSA"), Some(&1));
        assert_eq!(snapshot.counts.get("issuer:CN=Example CA"), Some(&1));
        assert_eq!(snapshot.counts.get("post_quantum:false"), Some(&1));
    }
}
