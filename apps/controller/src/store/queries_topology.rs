use super::{AgentsSnapshot, ControllerStore};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ClusterMapEpoch, ReplicaGroupRecord, TopologyDelta},
    replication::{ReplicaGroupId, ReplicaId},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub type TopologyWatch = (
    u64,
    u64,
    Option<TopologyDelta>,
    Option<ClusterMapEpoch>,
    Option<Arc<contracts::ops::ClusterFeatureGate>>,
);

impl ControllerStore {
    /// Wait-free incremental `TopologyDelta` lookup (or `requires_full_resync` + `ClusterMapEpoch`
    /// fallback when `since_revision == 0` or `since_revision` fell out of the bounded ring).
    pub fn watch_topology_delta(
        &self,
        since_revision: u64,
        max_delta_entries: Option<usize>,
        merge_agents: impl FnOnce(&AgentsSnapshot) -> Vec<Arc<AgentRecord>>,
    ) -> TopologyWatch {
        let snap = self.snapshot.load();
        let current_rev = snap.topology.meta.revision;
        let epoch = snap.topology.meta.cluster_epoch.max(1);

        if since_revision >= current_rev {
            return (current_rev, epoch, None, None, None);
        }

        let durable_agents = AgentsSnapshot::new(snap.topology.agents_sorted.clone());
        let merged_agents = merge_agents(&durable_agents);

        let oldest_from = snap
            .topology
            .delta_ring
            .entries
            .first_key_value()
            .map(|(_, (d, _))| d.from_revision);
        let ring_covers = since_revision > 0 && oldest_from.is_some_and(|f| since_revision >= f);

        // The immutable home travels in full snapshots. A watcher crossing
        // its creation must see it even if several group updates coalesce.
        let home = snap.topology.meta.decision_home;
        if ring_covers && home.is_none_or(|(_, revision)| since_revision >= revision) {
            let cap = max_delta_entries.unwrap_or(usize::MAX).max(1);
            let mut upserted_agents: BTreeMap<ReplicaId, AgentRecord> = BTreeMap::new();
            let mut removed_agents: BTreeSet<ReplicaId> = BTreeSet::new();
            let mut upserted_groups: BTreeMap<ReplicaGroupId, ReplicaGroupRecord> = BTreeMap::new();
            let mut removed_groups: BTreeSet<ReplicaGroupId> = BTreeSet::new();
            let mut unavailable_replicas: BTreeSet<ReplicaId> = BTreeSet::new();
            let mut to_revision = since_revision;
            let mut last_epoch = epoch;
            let mut taken = 0usize;
            let mut exceeded_single_entry = false;

            let merged_map: BTreeMap<ReplicaId, &AgentRecord> = merged_agents
                .iter()
                .map(|a| (a.replica_id, a.as_ref()))
                .collect();

            let mut gate = None;
            for (_, (d, update)) in snap
                .topology
                .delta_ring
                .entries
                .range_from(&(since_revision.saturating_add(1)))
            {
                if d.to_revision <= since_revision {
                    continue;
                }
                if taken >= cap {
                    break;
                }
                let would_exceed = upserted_agents
                    .len()
                    .saturating_add(d.upserted_agents.len())
                    > contracts::controller::MAX_CTRL_AGENTS_PER_FRAME
                    || removed_agents.len().saturating_add(d.removed_agents.len())
                        > contracts::controller::MAX_CTRL_AGENTS_PER_FRAME
                    || upserted_groups
                        .len()
                        .saturating_add(d.upserted_groups.len())
                        > contracts::controller::MAX_CTRL_GROUPS_PER_FRAME
                    || removed_groups.len().saturating_add(d.removed_groups.len())
                        > contracts::controller::MAX_CTRL_GROUPS_PER_FRAME
                    || unavailable_replicas
                        .len()
                        .saturating_add(d.unavailable_replicas.len())
                        > contracts::controller::MAX_CTRL_UNAVAILABLE_PER_FRAME;
                if would_exceed {
                    if taken == 0 {
                        exceeded_single_entry = true;
                    }
                    break;
                }
                if update.is_some() {
                    gate = update.clone();
                }
                taken += 1;
                to_revision = d.to_revision;
                last_epoch = d.epoch;
                for rid in &d.removed_agents {
                    upserted_agents.remove(rid);
                    removed_agents.insert(*rid);
                }
                for a in &d.upserted_agents {
                    removed_agents.remove(&a.replica_id);
                    let rec = merged_map
                        .get(&a.replica_id)
                        .map_or_else(|| a.clone(), |m| (*m).clone());
                    upserted_agents.insert(a.replica_id, rec);
                }
                for gid in &d.removed_groups {
                    upserted_groups.remove(gid);
                    removed_groups.insert(*gid);
                }
                for g in &d.upserted_groups {
                    removed_groups.remove(&g.group_id);
                    upserted_groups.insert(g.group_id, g.clone());
                }
                for rid in &d.unavailable_replicas {
                    unavailable_replicas.insert(*rid);
                }
            }

            if !exceeded_single_entry {
                // A coalesced window may fence then recover (or remove) a replica; keep only
                // replicas whose final coalesced record is still unavailable so the delta never
                // contradicts its own `upserted_agents` / `removed_agents`.
                unavailable_replicas.retain(|rid| {
                    !removed_agents.contains(rid)
                        && upserted_agents
                            .get(rid)
                            .map(|a| a.node_state)
                            .or_else(|| merged_map.get(rid).map(|a| a.node_state))
                            .is_some_and(|state| {
                                matches!(state, NodeState::Fenced | NodeState::Maintenance)
                            })
                });
                let mut delta = TopologyDelta {
                    from_revision: since_revision,
                    to_revision,
                    epoch: last_epoch,
                    upserted_agents: upserted_agents.into_values().collect(),
                    removed_agents: removed_agents.into_iter().collect(),
                    upserted_groups: upserted_groups.into_values().collect(),
                    removed_groups: removed_groups.into_iter().collect(),
                    unavailable_replicas: unavailable_replicas.into_iter().collect(),
                    requires_full_resync: false,
                    delta_hash: [0u8; 32],
                };
                if let Ok(hash) = delta.compute_delta_hash() {
                    delta.delta_hash = hash;
                }
                return (
                    to_revision,
                    last_epoch,
                    Some(delta),
                    None,
                    gate.map(|g| snap.topology.filter_gate(g)),
                );
            }
        }

        // Ring overflow or initial since_revision == 0 -> full ClusterMapEpoch resync!
        let unavailable_replicas: Vec<ReplicaId> = merged_agents
            .iter()
            .filter(|a| matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
            .map(|a| a.replica_id)
            .collect();
        let full = ClusterMapEpoch {
            epoch,
            revision: current_rev,
            min_term: epoch,
            decision_group: home.map(|(group, _)| group),
            agents: merged_agents.iter().map(|a| (**a).clone()).collect(),
            replica_groups: snap
                .topology
                .replica_groups
                .values()
                .map(|g| (**g).clone())
                .collect(),
            unavailable_replicas,
        };
        let mut overflow_delta = TopologyDelta {
            from_revision: since_revision,
            to_revision: current_rev,
            epoch,
            requires_full_resync: true,
            ..TopologyDelta::default()
        };
        if let Ok(hash) = overflow_delta.compute_delta_hash() {
            overflow_delta.delta_hash = hash;
        }
        (
            current_rev,
            epoch,
            Some(overflow_delta),
            Some(full),
            Some(snap.topology.effective_gate()),
        )
    }
}
