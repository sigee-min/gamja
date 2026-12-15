use super::{
    PersistentMap,
    agent_index::{
        SortedAgentsMap, insert_agent_into_sorted_and_index, remove_agent_from_sorted,
        sync_node_index_after_removal,
    },
    default_cluster_feature_gate,
    delta_helpers::{apply_arc_map_delta, apply_group_delta},
};
use crate::{
    ca::{CaRootRecord, JoinTokenRecord},
    store::{MAX_DELTA_RING, commands::RaftMeta, feature_gate},
};
use contracts::{
    controller::{
        AgentRecord, JoinTokenSummary, PlacementPolicyRecord, ReplicaGroupRecord, TopologyDelta,
    },
    ops::ClusterFeatureGate,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use std::{collections::BTreeMap, sync::Arc};

/// Ephemeral in-memory `TopologyDelta` ring buffer backed by a persistent ordered map.
///
/// This ring is intentionally excluded from `PartialEq` because it is not persisted
/// to KV storage and therefore starts empty when rebuilding a snapshot from disk.
#[derive(Clone, Debug, Eq)]
pub(in crate::store) struct EphemeralDeltaRing {
    pub(in crate::store) entries:
        PersistentMap<u64, (Arc<TopologyDelta>, Option<Arc<ClusterFeatureGate>>)>,
    pub(in crate::store) max_entries: usize,
}

impl Default for EphemeralDeltaRing {
    fn default() -> Self {
        Self {
            entries: PersistentMap::new(),
            max_entries: MAX_DELTA_RING,
        }
    }
}

impl PartialEq for EphemeralDeltaRing {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// Core cluster topology, membership, placements, Raft cursors, PKI state, and runtime feature gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::store) struct TopologySnapshot {
    pub(in crate::store) meta: RaftMeta,
    pub(in crate::store) last_cursor: (u64, AuthorityTerm),
    pub(in crate::store) earliest_order: u64,
    pub(in crate::store) ca_root: Option<Arc<CaRootRecord>>,
    pub(in crate::store) join_tokens: PersistentMap<[u8; 16], Arc<JoinTokenRecord>>,
    pub(in crate::store) join_token_summaries:
        PersistentMap<(u64, [u8; 16]), Arc<JoinTokenSummary>>,
    pub(in crate::store) agents_by_replica: PersistentMap<ReplicaId, Arc<AgentRecord>>,
    pub(in crate::store) agents_by_node: PersistentMap<Arc<str>, ReplicaId>,
    // Derived alongside the agent indexes, so gate transitions need no fleet scan.
    pub(super) incompatible_readers: [usize; 2],
    pub(in crate::store) agents_sorted: SortedAgentsMap,
    pub(in crate::store) replica_groups: PersistentMap<ReplicaGroupId, Arc<ReplicaGroupRecord>>,
    pub(in crate::store) placement_policies: PersistentMap<Arc<str>, Arc<PlacementPolicyRecord>>,
    pub(in crate::store) issued_certs_count: usize,
    pub(in crate::store) feature_gate: Arc<ClusterFeatureGate>,
    pub(in crate::store) delta_ring: EphemeralDeltaRing,
}

impl Default for TopologySnapshot {
    fn default() -> Self {
        Self {
            meta: RaftMeta::default(),
            last_cursor: (0, AuthorityTerm::ZERO),
            earliest_order: 0,
            ca_root: None,
            join_tokens: PersistentMap::new(),
            join_token_summaries: PersistentMap::new(),
            agents_by_replica: PersistentMap::new(),
            agents_by_node: PersistentMap::new(),
            incompatible_readers: [0; 2],
            agents_sorted: PersistentMap::new(),
            replica_groups: PersistentMap::new(),
            placement_policies: PersistentMap::new(),
            issued_certs_count: 0,
            feature_gate: Arc::new(default_cluster_feature_gate()),
            delta_ring: EphemeralDeltaRing::default(),
        }
    }
}

/// Incremental topology, PKI, placement, and runtime metadata mutations from a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct TopologySnapshotDelta {
    pub(in crate::store) ca_root: Option<CaRootRecord>,
    pub(in crate::store) join_tokens: Vec<JoinTokenRecord>,
    pub(in crate::store) evicted_tokens: Vec<[u8; 16]>,
    pub(in crate::store) agents: Vec<AgentRecord>,
    pub(in crate::store) removed_agents: Vec<ReplicaId>,
    pub(in crate::store) replica_groups: Vec<ReplicaGroupRecord>,
    pub(in crate::store) removed_groups: Vec<ReplicaGroupId>,
    pub(in crate::store) unavailable_replicas: Vec<ReplicaId>,
    pub(in crate::store) upsert_policies: Vec<PlacementPolicyRecord>,
    pub(in crate::store) issued_certs_count: Option<usize>,
    pub(in crate::store) feature_gate: Option<ClusterFeatureGate>,
}

impl TopologySnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        if let Some(ca) = other.ca_root {
            self.ca_root = Some(ca);
        }
        self.join_tokens.extend(other.join_tokens);
        self.evicted_tokens.extend(other.evicted_tokens);
        self.agents.extend(other.agents);
        self.removed_agents.extend(other.removed_agents);
        self.replica_groups.extend(other.replica_groups);
        self.removed_groups.extend(other.removed_groups);
        self.unavailable_replicas.extend(other.unavailable_replicas);
        self.upsert_policies.extend(other.upsert_policies);
        if let Some(cnt) = other.issued_certs_count {
            self.issued_certs_count = Some(cnt);
        }
        if let Some(gate) = other.feature_gate {
            self.feature_gate = Some(gate);
        }
    }
}

impl TopologySnapshot {
    pub(in crate::store) fn default_policy(&self) -> Arc<PlacementPolicyRecord> {
        self.placement_policies
            .get(PlacementPolicyRecord::DEFAULT_ID)
            .cloned()
            .unwrap_or_else(|| {
                Arc::new(PlacementPolicyRecord {
                    policy_id: PlacementPolicyRecord::DEFAULT_ID.into(),
                    ..Default::default()
                })
            })
    }

    fn readers_ready(&self, gate: &ClusterFeatureGate) -> bool {
        self.incompatible_readers[usize::from(feature_gate::qualified_active(gate))] == 0
            && !self.agents_by_replica.is_empty()
    }

    fn count_reader(&mut self, agent: &AgentRecord, add: bool) {
        let version = feature_gate::parse_version(feature_gate::agent_version(agent));
        for (count, floor) in self.incompatible_readers.iter_mut().zip([
            feature_gate::MIN_BRANCH_READER,
            feature_gate::MIN_QUALIFIED_READER,
        ]) {
            if !feature_gate::meets(version.as_ref(), &floor) {
                if add {
                    *count += 1;
                } else {
                    *count -= 1;
                }
            }
        }
    }

    pub(in crate::store) fn filter_gate(
        &self,
        gate: Arc<ClusterFeatureGate>,
    ) -> Arc<ClusterFeatureGate> {
        let ready = self.readers_ready(&gate);
        feature_gate::for_fleet(gate, ready)
    }

    pub(in crate::store) fn effective_gate(&self) -> Arc<ClusterFeatureGate> {
        self.filter_gate(self.feature_gate.clone())
    }

    pub(in crate::store) fn apply_delta(
        &mut self,
        prev_revision: u64,
        meta: &RaftMeta,
        delta: TopologySnapshotDelta,
        record_ring: bool,
    ) {
        if let Some(ca_root) = delta.ca_root {
            self.ca_root = Some(Arc::new(ca_root));
        }

        self.apply_join_token_delta(delta.join_tokens, delta.evicted_tokens);
        let was_ready = self.readers_ready(&self.feature_gate);
        let gate_changed = delta.feature_gate.is_some();
        if let Some(gate) = delta.feature_gate {
            self.feature_gate = Arc::new(gate);
        }

        let dedup_agents = self.apply_agent_delta(delta.agents, &delta.removed_agents, record_ring);
        let dedup_groups = apply_group_delta(
            &mut self.replica_groups,
            delta.replica_groups,
            &delta.removed_groups,
            record_ring,
        );

        if let Some(count) = delta.issued_certs_count {
            self.issued_certs_count = count;
        }
        apply_arc_map_delta(
            &mut self.placement_policies,
            delta.upsert_policies,
            Vec::new(),
            |p| p.policy_id.as_str(),
        );
        if record_ring {
            // A watch may have consumed activation while a reader was incompatible.
            // Preserve both suppression and restoration at their committed revisions.
            let readiness_changed = was_ready != self.readers_ready(&self.feature_gate)
                && feature_gate::branch_active(&self.feature_gate);
            let gate_update = (gate_changed || readiness_changed).then(|| self.effective_gate());
            let mut unavailable = delta.unavailable_replicas;
            unavailable.sort();
            unavailable.dedup();
            let topo_delta = TopologyDelta {
                from_revision: prev_revision,
                to_revision: meta.revision,
                epoch: meta.cluster_epoch,
                upserted_agents: dedup_agents.into_values().map(|a| (*a).clone()).collect(),
                removed_agents: delta.removed_agents,
                upserted_groups: dedup_groups.into_values().map(|g| (*g).clone()).collect(),
                removed_groups: delta.removed_groups,
                unavailable_replicas: unavailable,
                requires_full_resync: false,
                delta_hash: [0u8; 32],
            };
            let max_ring = self.delta_ring.max_entries.max(1);
            self.delta_ring
                .entries
                .insert(topo_delta.to_revision, (Arc::new(topo_delta), gate_update));
            while self.delta_ring.entries.len() > max_ring {
                self.delta_ring.entries.pop_first();
            }
        }
    }

    fn apply_join_token_delta(&mut self, upsert: Vec<JoinTokenRecord>, evict: Vec<[u8; 16]>) {
        if upsert.is_empty() && evict.is_empty() {
            return;
        }
        for tok in upsert {
            let token_id = tok.summary.token_id;
            let summary = Arc::new(tok.summary());
            if let Some(prev) = self.join_tokens.insert(token_id, Arc::new(tok)) {
                self.join_token_summaries
                    .remove(&(prev.summary.created_at_ms, token_id));
            }
            self.join_token_summaries
                .insert((summary.created_at_ms, token_id), summary);
        }
        for tok_id in evict {
            if let Some(prev) = self.join_tokens.remove(&tok_id) {
                self.join_token_summaries
                    .remove(&(prev.summary.created_at_ms, tok_id));
            }
        }
    }

    fn apply_agent_delta(
        &mut self,
        agents: Vec<AgentRecord>,
        removed: &[ReplicaId],
        record_ring: bool,
    ) -> BTreeMap<ReplicaId, Arc<AgentRecord>> {
        let mut dedup_agents = BTreeMap::new();
        if removed.is_empty() && agents.is_empty() {
            return dedup_agents;
        }

        for replica_id in removed {
            if let Some(old) = self.agents_by_replica.remove(replica_id) {
                self.count_reader(&old, false);
                remove_agent_from_sorted(&mut self.agents_sorted, &old);
                sync_node_index_after_removal(
                    &mut self.agents_by_node,
                    &self.agents_sorted,
                    &old.node_id,
                    old.replica_id,
                );
            }
        }
        for mut agent in agents {
            if feature_gate::requires_fence(&self.feature_gate, &agent) {
                feature_gate::fence(&mut agent);
            }
            self.count_reader(&agent, true);
            let arc_agent = Arc::new(agent);
            if record_ring {
                dedup_agents.insert(arc_agent.replica_id, Arc::clone(&arc_agent));
            }
            if let Some(old) = self
                .agents_by_replica
                .insert(arc_agent.replica_id, Arc::clone(&arc_agent))
            {
                self.count_reader(&old, false);
                if old.node_id == arc_agent.node_id {
                    self.agents_sorted.insert(
                        (Arc::from(arc_agent.node_id.as_str()), arc_agent.replica_id),
                        arc_agent,
                    );
                    continue;
                }
                remove_agent_from_sorted(&mut self.agents_sorted, &old);
                sync_node_index_after_removal(
                    &mut self.agents_by_node,
                    &self.agents_sorted,
                    &old.node_id,
                    old.replica_id,
                );
            }
            insert_agent_into_sorted_and_index(
                &mut self.agents_sorted,
                &mut self.agents_by_node,
                arc_agent,
            );
        }
        dedup_agents
    }

    pub(super) fn rebuild_join_token_summaries(&mut self) {
        let mut out = PersistentMap::new();
        for rec in self.join_tokens.values() {
            let summary = Arc::new(rec.summary());
            out.insert((summary.created_at_ms, summary.token_id), summary);
        }
        self.join_token_summaries = out;
    }

    pub(super) fn rebuild_agent_projections(&mut self) {
        let mut sorted: SortedAgentsMap = PersistentMap::new();
        self.incompatible_readers = [0; 2];
        // The persistent root is shared. Repair pre-enforcement records in the same
        // pass that rebuilds the indexes, without materializing a second fleet.
        for stored in self.agents_by_replica.clone().values() {
            let mut agent = Arc::clone(stored);
            if agent.node_state != contracts::agent::NodeState::Fenced
                && feature_gate::requires_fence(&self.feature_gate, &agent)
            {
                feature_gate::fence(Arc::make_mut(&mut agent));
                self.agents_by_replica
                    .insert(agent.replica_id, Arc::clone(&agent));
            }
            self.count_reader(&agent, true);
            sorted.insert((Arc::from(agent.node_id.as_str()), agent.replica_id), agent);
        }
        let mut by_node: PersistentMap<Arc<str>, ReplicaId> = PersistentMap::new();
        for ((node_id, replica_id), _) in sorted.iter() {
            if !by_node.contains_key(node_id.as_ref()) {
                by_node.insert(Arc::clone(node_id), *replica_id);
            }
        }
        self.agents_sorted = sorted;
        self.agents_by_node = by_node;
    }
}
