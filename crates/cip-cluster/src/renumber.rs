//! Gives the nodes of a scan result IDs of the replicated state.
//!
//! Every process counts its node IDs from 1, so the IDs in a delta only mean something
//! within that delta. What the state calls its nodes must depend on nothing but the state
//! and the entry, because every replica has to arrive at the same IDs. All loops below
//! therefore go by ID or by position, never by the order of a hash map.

use std::collections::HashMap;
use std::hash::Hash;

use cip_core::{DigitalTwin, NodeId, NodeMeta};
use cip_monitor::ChangeEvent;

/// One more than the highest ID that a twin or an event uses.
pub(crate) fn first_free_id(twin: &DigitalTwin, events: &[ChangeEvent]) -> u64 {
    twin.organizations
        .keys()
        .chain(twin.networks.keys())
        .chain(twin.systems.keys())
        .chain(twin.applications.keys())
        .chain(twin.services.keys())
        .chain(twin.certificates.keys())
        .chain(twin.keys.keys())
        .chain(twin.algorithms.keys())
        .chain(
            twin.trust_relationships
                .iter()
                .flat_map(|e| [&e.from, &e.to]),
        )
        .chain(events.iter().map(|e| &e.node))
        .map(|id| id.as_u64())
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

struct Renumbering<'a> {
    next_id: &'a mut u64,
    /// From the numbers of the sender to those of the state.
    ids: HashMap<NodeId, NodeId>,
}

impl Renumbering<'_> {
    /// A reference to something that the delta lacks gets an unused ID too. Kept as it
    /// is, it would point to an unrelated node.
    fn id(&mut self, sent: NodeId) -> NodeId {
        *self.ids.entry(sent).or_insert_with(|| {
            let id = NodeId::from_raw(*self.next_id);
            *self.next_id = self.next_id.saturating_add(1);
            id
        })
    }

    /// Nodes in the order the sender made them, so that later ones stay newer.
    fn nodes<T>(
        &mut self,
        sent: HashMap<NodeId, T>,
        mut change: impl FnMut(&mut Self, &mut T),
        meta: impl Fn(&mut T) -> &mut NodeMeta,
    ) -> HashMap<NodeId, T> {
        in_order(sent)
            .into_iter()
            .map(|(sent_id, mut node)| {
                change(self, &mut node);
                let id = self.id(sent_id);
                meta(&mut node).id = id;
                (id, node)
            })
            .collect()
    }

    /// Like `nodes`, but a node with the same `key` as one of `known` is that one, seen
    /// again.
    fn shared_nodes<T, K: Eq + Hash>(
        &mut self,
        known: &HashMap<NodeId, T>,
        sent: HashMap<NodeId, T>,
        mut change: impl FnMut(&mut Self, &mut T),
        meta: impl Fn(&mut T) -> &mut NodeMeta,
        key: impl Fn(&T) -> K,
    ) -> HashMap<NodeId, T> {
        if sent.is_empty() {
            return sent;
        }
        let mut by_key: HashMap<K, NodeId> = HashMap::new();
        for (id, node) in known {
            let newest = by_key.entry(key(node)).or_insert(*id);
            *newest = (*newest).max(*id);
        }
        let mut out = HashMap::new();
        for (sent_id, mut node) in in_order(sent) {
            change(self, &mut node);
            let node_key = key(&node);
            let id = match by_key.get(&node_key) {
                Some(id) => {
                    self.ids.insert(sent_id, *id);
                    *id
                }
                None => self.id(sent_id),
            };
            by_key.insert(node_key, id);
            meta(&mut node).id = id;
            out.insert(id, node);
        }
        out
    }
}

fn in_order<T>(nodes: HashMap<NodeId, T>) -> Vec<(NodeId, T)> {
    let mut nodes: Vec<_> = nodes.into_iter().collect();
    nodes.sort_unstable_by_key(|(id, _)| *id);
    nodes
}

/// Renumbers `delta`, which must hold everything it refers to, and `events` about it.
/// `next_id` is the first ID that nothing in the state uses, or ever used.
///
/// Organizations, networks, systems, applications and services that the state has already
/// keep their IDs. Certificates always get new ones: the higher ID is the newer record
/// when they are deduplicated.
pub(crate) fn renumber(
    twin: &DigitalTwin,
    next_id: &mut u64,
    delta: DigitalTwin,
    events: &mut [ChangeEvent],
) -> DigitalTwin {
    let mut to = Renumbering {
        next_id,
        ids: HashMap::new(),
    };
    let mut out = DigitalTwin::new();
    out.organizations = to.shared_nodes(
        &twin.organizations,
        delta.organizations,
        |_, _| {},
        |n| &mut n.meta,
        |n| n.meta.label.clone(),
    );
    out.networks = to.shared_nodes(
        &twin.networks,
        delta.networks,
        |to, n| n.organization_id = to.id(n.organization_id),
        |n| &mut n.meta,
        |n| (n.organization_id, n.meta.label.clone(), n.cidr.clone()),
    );
    out.systems = to.shared_nodes(
        &twin.systems,
        delta.systems,
        |to, n| n.network_id = to.id(n.network_id),
        |n| &mut n.meta,
        |n| (n.network_id, n.meta.label.clone(), n.hostname.clone()),
    );
    out.applications = to.shared_nodes(
        &twin.applications,
        delta.applications,
        |to, n| n.system_id = to.id(n.system_id),
        |n| &mut n.meta,
        |n| (n.system_id, n.meta.label.clone()),
    );
    out.services = to.shared_nodes(
        &twin.services,
        delta.services,
        |to, n| n.application_id = to.id(n.application_id),
        |n| &mut n.meta,
        |n| {
            let protocol = format!("{:?}", n.protocol);
            (n.application_id, n.meta.label.clone(), n.port, protocol)
        },
    );
    out.algorithms = to.nodes(delta.algorithms, |_, _| {}, |n| &mut n.meta);
    out.keys = to.nodes(
        delta.keys,
        |to, n| n.algorithm_id = to.id(n.algorithm_id),
        |n| &mut n.meta,
    );
    out.certificates = to.nodes(
        delta.certificates,
        |to, n| {
            n.service_id = n.service_id.map(|id| to.id(id));
            for sid in &mut n.x509.additional_service_ids {
                *sid = to.id(*sid);
            }
            n.key_id = n.key_id.map(|id| to.id(id));
            n.signature_algorithm_id = n.signature_algorithm_id.map(|id| to.id(id));
        },
        |n| &mut n.meta,
    );
    out.trust_relationships = delta.trust_relationships;
    for edge in &mut out.trust_relationships {
        edge.from = to.id(edge.from);
        edge.to = to.id(edge.to);
    }
    for event in events {
        event.node = to.id(event.node);
    }
    out
}
