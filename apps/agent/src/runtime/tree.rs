//! Bidirectional `k = 32` deterministic tree topology sync, 1-tick parent failure bypass,
//! child liveness aggregation, and downward `ClusterMapEpoch` routing for `gamja-agent`.

use arc_swap::ArcSwap;
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ClusterMapEpoch, TREE_FANOUT, TreePosition, compute_tree_position},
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

#[derive(Clone)]
struct TreeInner {
    sorted_live_nodes: Vec<String>,
    node_addrs: BTreeMap<String, String>,
    position: Option<TreePosition>,
    failed_parents: BTreeSet<String>,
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
                last_epoch: 0,
            }),
            write_lock: Mutex::new(()),
        }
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
}
