//! Local incrementally maintained [`ClusterMapState`] fed by binary `/v1/ctrl/watch-delta`.
//!
//! Replaces repeated full-snapshot control-plane fetches: consumers keep one bounded local map,
//! apply `O(|delta|)` [`TopologyDelta`]s in strict revision order, and rebuild a
//! [`ClusterMapEpoch`] view locally only when something changed. Any revision gap, epoch
//! regression, `requires_full_resync`, partial paged snapshot, or bound violation fails closed:
//! the state resets so the next [`ClusterMapState::watch_request`] asks for `since_revision = 0`.

use super::agents_to_endpoints_with_groups;
use crate::{AgentEndpoint, AgentPool, control::ControllerClient};
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, ClusterMapEpoch, MAX_FULL_RESYNC_RECORDS, ReplicaGroupRecord, TopologyDelta,
        WatchTopologyDeltaReply, WatchTopologyDeltaRequest,
    },
    replication::{ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

/// Bounded local cluster map maintained from `watch_topology_delta` replies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterMapState {
    loaded: bool,
    active_features: Arc<[String]>,
    revision: u64,
    cluster_epoch: u64,
    decision_group: Option<ReplicaGroupId>,
    agents: BTreeMap<ReplicaId, AgentRecord>,
    replica_groups: BTreeMap<ReplicaGroupId, ReplicaGroupRecord>,
    unavailable_replicas: BTreeSet<ReplicaId>,
}

impl ClusterMapState {
    /// `true` once a complete full snapshot has been applied and no resync is pending.
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn cluster_epoch(&self) -> u64 {
        self.cluster_epoch
    }

    pub fn agents(&self) -> impl ExactSizeIterator<Item = &AgentRecord> {
        self.agents.values()
    }

    pub fn replica_groups(&self) -> impl ExactSizeIterator<Item = &ReplicaGroupRecord> {
        self.replica_groups.values()
    }

    pub fn unavailable_replicas(&self) -> impl ExactSizeIterator<Item = &ReplicaId> {
        self.unavailable_replicas.iter()
    }

    /// Next long-poll request: `since_revision = 0` (full resync) until a snapshot is loaded.
    pub fn watch_request(&self, wait_timeout_ms: u64) -> WatchTopologyDeltaRequest {
        WatchTopologyDeltaRequest {
            since_revision: if self.loaded { self.revision } else { 0 },
            wait_timeout_ms,
            max_delta_entries: None,
            snapshot_cursor: None,
        }
    }

    /// Fail-closed reset forcing the next watch request into a full resync.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Apply one watch reply. Returns `Ok(true)` when local state changed, `Ok(false)` for an
    /// unchanged no-op (allocation-free), and `Err` after resetting on any gap or violation.
    pub fn apply_watch_reply(&mut self, reply: WatchTopologyDeltaReply) -> Result<bool> {
        if reply.next_snapshot_cursor.is_some() {
            return Err(Error::Corruption(
                "cluster map watch reply is an incomplete paged snapshot".into(),
            ));
        }
        if let Some(full) = reply.full_snapshot {
            self.replace_from_snapshot(full)?;
        } else {
            let outcome = match reply.delta {
                Some(delta) => self.apply_delta(delta),
                None if self.loaded
                    && reply.revision == self.revision
                    && reply.epoch == self.cluster_epoch =>
                {
                    Ok(false)
                }
                None => Err(Error::Conflict(
                    "cluster map no-op reply does not match local revision/epoch".into(),
                )),
            };
            if outcome.is_err() {
                self.reset();
            }
            if !outcome? && reply.active_features.is_none() {
                return Ok(false);
            }
        }
        if let Some(features) = reply.active_features {
            self.active_features = features.into();
        }
        Ok(true)
    }

    fn replace_from_snapshot(&mut self, full: ClusterMapEpoch) -> Result<()> {
        full.validate()?;
        check_bound(full.agents.len(), "agents")?;
        check_bound(full.replica_groups.len(), "replica_groups")?;
        check_bound(full.unavailable_replicas.len(), "unavailable_replicas")?;
        let agents: BTreeMap<ReplicaId, AgentRecord> = full
            .agents
            .into_iter()
            .map(|agent| (agent.replica_id, agent))
            .collect();
        let unavailable_replicas = derive_unavailable(&agents);
        let replica_groups = full
            .replica_groups
            .into_iter()
            .map(|group| (group.group_id, group))
            .collect();
        *self = Self {
            loaded: true,
            active_features: std::mem::take(&mut self.active_features),
            revision: full.revision,
            cluster_epoch: full.epoch,
            decision_group: full.decision_group,
            agents,
            replica_groups,
            unavailable_replicas,
        };
        Ok(())
    }

    fn apply_delta(&mut self, delta: TopologyDelta) -> Result<bool> {
        if !self.loaded || delta.requires_full_resync {
            return Err(Error::Conflict(
                "cluster map delta requires full resync".into(),
            ));
        }
        if delta.from_revision != self.revision {
            return Err(Error::Conflict(
                format!(
                    "cluster map delta revision gap: local={} from={}",
                    self.revision, delta.from_revision
                )
                .into(),
            ));
        }
        if delta.epoch < self.cluster_epoch || delta.to_revision < self.revision {
            return Err(Error::Conflict("cluster map delta regresses epoch".into()));
        }
        if delta.is_noop_for(self.revision, self.cluster_epoch) {
            return Ok(false);
        }
        delta.validate()?;
        check_bound(
            self.agents
                .len()
                .saturating_add(delta.upserted_agents.len()),
            "agents",
        )?;
        check_bound(
            self.replica_groups
                .len()
                .saturating_add(delta.upserted_groups.len()),
            "replica_groups",
        )?;
        for replica in &delta.removed_agents {
            self.agents.remove(replica);
            self.unavailable_replicas.remove(replica);
        }
        // Unavailability is derived solely from each agent's `node_state` (exactly as the
        // controller derives `ClusterMapEpoch::unavailable_replicas`), so a coalesced delta's
        // `unavailable_replicas` list can never resurrect a recovered or removed replica.
        for agent in delta.upserted_agents {
            if is_unavailable_state(agent.node_state) {
                self.unavailable_replicas.insert(agent.replica_id);
            } else {
                self.unavailable_replicas.remove(&agent.replica_id);
            }
            self.agents.insert(agent.replica_id, agent);
        }
        for group_id in &delta.removed_groups {
            self.replica_groups.remove(group_id);
        }
        for group in delta.upserted_groups {
            self.replica_groups.insert(group.group_id, group);
        }
        self.revision = delta.to_revision;
        self.cluster_epoch = delta.epoch;
        Ok(true)
    }

    /// Materialize a canonical (replica/group-id ordered) [`ClusterMapEpoch`] view.
    ///
    /// `min_term` mirrors the controller's `min_term = epoch` fencing rule.
    pub fn to_cluster_map_epoch(&self) -> ClusterMapEpoch {
        ClusterMapEpoch {
            epoch: self.cluster_epoch,
            revision: self.revision,
            min_term: self.cluster_epoch,
            decision_group: self.decision_group,
            agents: self.agents.values().cloned().collect(),
            replica_groups: self.replica_groups.values().cloned().collect(),
            unavailable_replicas: self.unavailable_replicas.iter().copied().collect(),
        }
    }

    /// Point lookup on the published map. Exclude unavailable leaders before
    /// constructing a peer client and avoid materializing all agent endpoints.
    pub fn group_leader(&self, group: ReplicaGroupId) -> Option<AgentEndpoint> {
        let record = self.replica_groups.get(&group)?;
        if record.sub_quorum_fail_closed
            || self.unavailable_replicas.contains(&record.leader_replica)
        {
            return None;
        }
        let leader = self.agents.get(&record.leader_replica)?;
        agents_to_endpoints_with_groups([leader], [record])
            .pop()
            .filter(|ep| ep.ready)
    }

    /// Deterministic [`AgentEndpoint`]s derived locally from the cluster map.
    pub fn endpoints(&self) -> Vec<AgentEndpoint> {
        agents_to_endpoints_with_groups(self.agents.values(), self.replica_groups.values())
    }

    /// Publish endpoints + group leaders into `pool`; a no-op until a snapshot is loaded.
    pub fn publish_to_pool(&self, pool: &AgentPool) -> Result<()> {
        if !self.loaded {
            return Ok(());
        }
        let groups: Vec<ReplicaGroupRecord> = self.replica_groups.values().cloned().collect();
        pool.publish_topology(
            self.revision,
            self.endpoints(),
            &groups,
            self.decision_group,
        )
    }
}

/// Clonable [`ClusterMapState`] shared by every local consumer of one process (bootstrap
/// discovery worker, `PooledTableClient`, agent workers). The mutex is never held across
/// network I/O: a reply whose request raced with a concurrent sync is discarded, and the
/// winner's state is used instead.
#[derive(Clone, Debug, Default)]
pub struct SharedClusterMap {
    inner: Arc<SharedInner>,
}

#[derive(Debug, Default)]
struct SharedInner {
    state: Mutex<ClusterMapState>,
    changed: Condvar,
}

impl SharedClusterMap {
    /// Issue one bounded `/v1/ctrl/watch-delta` long-poll and apply the reply.
    /// Returns `Ok(true)` when this call changed the local map.
    pub fn sync(&self, controller: &ControllerClient, wait_timeout_ms: u64) -> Result<bool> {
        let request = self.inner.state.lock().watch_request(wait_timeout_ms);
        let reply = controller.watch_topology_delta(&request)?;
        self.apply_if_current(request.since_revision, reply)
    }

    /// Apply `reply` only if the map is still at the `since_revision` it was requested for.
    pub fn apply_if_current(
        &self,
        since_revision: u64,
        reply: WatchTopologyDeltaReply,
    ) -> Result<bool> {
        let mut state = self.inner.state.lock();
        if state.watch_request(0).since_revision != since_revision {
            return Ok(false);
        }
        let changed = state.apply_watch_reply(reply)?;
        drop(state);
        if changed {
            self.inner.changed.notify_all();
        }
        Ok(changed)
    }

    /// Run `f` against the current local state (no network I/O under the lock).
    pub fn read<R>(&self, f: impl FnOnce(&ClusterMapState) -> R) -> R {
        f(&self.inner.state.lock())
    }

    /// Last complete gate snapshot accepted with this map.
    pub fn active_features(&self) -> Arc<[String]> {
        self.read(|state| state.active_features.clone())
    }

    /// Materialized [`ClusterMapEpoch`] view, or `None` until a full snapshot is loaded.
    pub fn snapshot(&self) -> Option<ClusterMapEpoch> {
        self.read(|state| state.is_loaded().then(|| state.to_cluster_map_epoch()))
    }

    /// Block up to `timeout` until the loaded revision differs from `seen_revision`.
    /// Returns the current loaded revision (`0` while unloaded).
    pub fn wait_for_change(&self, seen_revision: u64, timeout: Duration) -> u64 {
        let mut state = self.inner.state.lock();
        if loaded_revision(&state) == seen_revision {
            let _ = self.inner.changed.wait_for(&mut state, timeout);
        }
        loaded_revision(&state)
    }
}

fn loaded_revision(state: &ClusterMapState) -> u64 {
    if state.is_loaded() {
        state.revision()
    } else {
        0
    }
}

/// Single authority for local unavailability: the replicas whose agent `node_state` is
/// unavailable. Mirrors the controller's `ClusterMapEpoch::unavailable_replicas` derivation.
fn derive_unavailable(agents: &BTreeMap<ReplicaId, AgentRecord>) -> BTreeSet<ReplicaId> {
    agents
        .values()
        .filter(|agent| is_unavailable_state(agent.node_state))
        .map(|agent| agent.replica_id)
        .collect()
}

fn is_unavailable_state(state: NodeState) -> bool {
    matches!(state, NodeState::Fenced | NodeState::Maintenance)
}

fn check_bound(len: usize, field: &str) -> Result<()> {
    if len > MAX_FULL_RESYNC_RECORDS {
        return Err(Error::ResourceExhausted(
            format!("cluster map {field} exceeds MAX_FULL_RESYNC_RECORDS").into(),
        ));
    }
    Ok(())
}
