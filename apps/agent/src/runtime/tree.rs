//! Bidirectional `k = 32` deterministic tree topology sync, 1-tick parent failure bypass,
//! child liveness aggregation, and downward `ClusterMapEpoch` routing for `gamja-agent`.

use arc_swap::ArcSwap;
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, AggregatedLivenessReport, ClusterMapEpoch, TREE_FANOUT, TreePosition,
        compute_tree_position,
    },
    replication::ReplicaId,
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Selected upstream heartbeat target for one `gamja-agent` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeartbeatTarget {
    /// `N <= 32` or L1 root (`depth == 1`): 1-hop direct to `gamja-controller` (0ms overhead).
    DirectController,
    /// `N > 32`: forward upward through deterministic tree parent.
    TreeParent { node_id: String, rpc_addr: String },
    /// `N > 32` after primary parent failure: immediate 1-tick bypass to deterministic fallback.
    FallbackParent { node_id: String, rpc_addr: String },
}

#[derive(Clone, Debug)]
struct ChildLiveness {
    state: NodeState,
    last_seen_ms: u64,
}

#[derive(Clone)]
struct TreeInner {
    sorted_live_nodes: Vec<String>,
    node_addrs: BTreeMap<String, String>,
    position: Option<TreePosition>,
    failed_parents: BTreeSet<String>,
    child_liveness: BTreeMap<String, ChildLiveness>,
    last_epoch: u64,
}

/// Thread-safe `k = 32` deterministic tree state maintained by `AgentNode`.
pub struct TreeSyncState {
    self_node_id: String,
    inner: ArcSwap<TreeInner>,
    write_lock: Mutex<()>,
}

impl TreeSyncState {
    pub fn new(self_node_id: impl Into<String>) -> Self {
        Self {
            self_node_id: self_node_id.into(),
            inner: ArcSwap::from_pointee(TreeInner {
                sorted_live_nodes: Vec::new(),
                node_addrs: BTreeMap::new(),
                position: None,
                failed_parents: BTreeSet::new(),
                child_liveness: BTreeMap::new(),
                last_epoch: 0,
            }),
            write_lock: Mutex::new(()),
        }
    }

    pub fn self_node_id(&self) -> &str {
        &self.self_node_id
    }

    /// Recompute `TreePosition` from discovered [`AgentRecord`]s, excluding `NodeState::Fenced`.
    pub fn sync_from_agents(&self, agents: &[AgentRecord]) -> Option<TreePosition> {
        self.recompute(agents, &[], None)
    }

    /// Recompute `TreePosition` from an authoritative [`ClusterMapEpoch`].
    pub fn sync_from_epoch(&self, epoch: &ClusterMapEpoch) -> Option<TreePosition> {
        self.recompute(
            &epoch.agents,
            &epoch.unavailable_replicas,
            Some(epoch.epoch),
        )
    }

    fn recompute(
        &self,
        agents: &[AgentRecord],
        unavailable: &[ReplicaId],
        epoch_num: Option<u64>,
    ) -> Option<TreePosition> {
        let mut live_ids = Vec::with_capacity(agents.len());
        let mut addrs = BTreeMap::new();
        for agent in agents {
            if agent.node_state == NodeState::Fenced || unavailable.contains(&agent.replica_id) {
                continue;
            }
            addrs.insert(agent.node_id.clone(), agent.rpc_addr.clone());
            live_ids.push(agent.node_id.clone());
        }
        if !addrs.contains_key(&self.self_node_id) {
            live_ids.push(self.self_node_id.clone());
        }
        live_ids.sort();
        live_ids.dedup();

        let pos = compute_tree_position(&live_ids, &self.self_node_id);
        let _write = self.write_lock.lock();
        let current = self.inner.load();
        if let Some(ep) = epoch_num
            && ep < current.last_epoch
        {
            return current.position.clone();
        }
        let mut next = (**current).clone();
        if let Some(ep) = epoch_num {
            next.last_epoch = ep;
        }
        let child_set: BTreeSet<String> = pos
            .as_ref()
            .map(|p| p.children_node_ids.iter().cloned().collect())
            .unwrap_or_default();
        next.child_liveness
            .retain(|node_id, _| child_set.contains(node_id));
        next.failed_parents
            .retain(|node_id| addrs.contains_key(node_id));
        next.sorted_live_nodes = live_ids;
        next.node_addrs = addrs;
        next.position = pos.clone();
        self.inner.store(Arc::new(next));
        pos
    }

    pub fn position(&self) -> Option<TreePosition> {
        self.inner.load().position.clone()
    }

    pub fn live_node_count(&self) -> usize {
        self.inner.load().sorted_live_nodes.len()
    }

    /// Select upstream heartbeat destination:
    /// - `N <= 32` or depth-1 root -> `DirectController` (0ms overhead).
    /// - `N > 32` -> `TreeParent`, or `FallbackParent` in 1 tick when primary parent failed.
    pub fn select_heartbeat_target(&self) -> HeartbeatTarget {
        let guard = self.inner.load();
        if guard.sorted_live_nodes.len() <= TREE_FANOUT {
            return HeartbeatTarget::DirectController;
        }
        let Some(pos) = &guard.position else {
            return HeartbeatTarget::DirectController;
        };
        let Some(parent_id) = &pos.parent_node_id else {
            return HeartbeatTarget::DirectController;
        };
        if !guard.failed_parents.contains(parent_id)
            && let Some(addr) = guard.node_addrs.get(parent_id)
        {
            return HeartbeatTarget::TreeParent {
                node_id: parent_id.clone(),
                rpc_addr: addr.clone(),
            };
        }
        if let Some(fallback_id) = &pos.fallback_parent_node_id
            && !guard.failed_parents.contains(fallback_id)
            && let Some(addr) = guard.node_addrs.get(fallback_id)
        {
            return HeartbeatTarget::FallbackParent {
                node_id: fallback_id.clone(),
                rpc_addr: addr.clone(),
            };
        }
        HeartbeatTarget::DirectController
    }

    /// Mark an upstream parent unreachable so the very next tick bypasses to `fallback_parent_node_id`.
    pub fn mark_parent_failed(&self, parent_node_id: &str) {
        if self.inner.load().failed_parents.contains(parent_node_id) {
            return;
        }
        let _write = self.write_lock.lock();
        let current = self.inner.load();
        if current.failed_parents.contains(parent_node_id) {
            return;
        }
        let mut next = (**current).clone();
        next.failed_parents.insert(parent_node_id.to_owned());
        self.inner.store(Arc::new(next));
    }

    /// Record a direct child node's heartbeat for upward [`AggregatedLivenessReport`] relay.
    pub fn record_child_heartbeat(
        &self,
        child_node_id: &str,
        state: NodeState,
        observed_at_ms: u64,
    ) {
        let _write = self.write_lock.lock();
        let mut next = (**self.inner.load()).clone();
        next.child_liveness.insert(
            child_node_id.to_owned(),
            ChildLiveness {
                state,
                last_seen_ms: observed_at_ms,
            },
        );
        self.inner.store(Arc::new(next));
    }

    /// Build an [`AggregatedLivenessReport`] summarizing this relay's assigned tree children.
    pub fn build_aggregated_liveness(
        &self,
        now_ms: u64,
        grace_ms: u64,
    ) -> AggregatedLivenessReport {
        let guard = self.inner.load();
        let mut report = AggregatedLivenessReport {
            reported_at_ms: now_ms,
            dead_nodes: Vec::new(),
            alive_nodes: Vec::new(),
            degraded_nodes: Vec::new(),
        };
        let Some(pos) = &guard.position else {
            return report;
        };
        for child_id in &pos.children_node_ids {
            match guard.child_liveness.get(child_id) {
                Some(entry) if now_ms.saturating_sub(entry.last_seen_ms) <= grace_ms => {
                    match entry.state {
                        NodeState::Degraded => report.degraded_nodes.push(child_id.clone()),
                        NodeState::Fenced => report.dead_nodes.push(child_id.clone()),
                        _ => report.alive_nodes.push(child_id.clone()),
                    }
                }
                _ => report.dead_nodes.push(child_id.clone()),
            }
        }
        report
    }

    /// Downstream child `(node_id, rpc_addr)` targets for downward `ClusterMapEpoch` propagation.
    pub fn downward_children_targets(&self) -> Vec<(String, String)> {
        let guard = self.inner.load();
        let Some(pos) = &guard.position else {
            return Vec::new();
        };
        pos.children_node_ids
            .iter()
            .filter_map(|id| {
                guard
                    .node_addrs
                    .get(id)
                    .map(|addr| (id.clone(), addr.clone()))
            })
            .collect()
    }
}

