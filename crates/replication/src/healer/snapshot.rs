//! One immutable per-sweep placement snapshot: the control-plane topology revision (epoch,
//! overrides, configured targets) overlaid with live transport liveness probes. Repair planning
//! (`ClusterMap::plan_replacement`), shard reachability, and candidate acceptance all read this
//! single snapshot, so a cached topology revision can never override probed peer liveness.

use crate::slab::{ShardTransport, SlabFabric};
use contracts::{replication::ReplicaId, slab::SlabRef};
use model::{Result, exec::global_fanout_pool};
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{collections::BTreeSet, sync::Arc};

pub(super) struct SweepSnapshot {
    map: ClusterMap,
}

impl SweepSnapshot {
    /// Capture the fabric topology revision and probe every control-plane-healthy target.
    pub(super) fn capture(fabric: &SlabFabric) -> Result<Self> {
        let topology = fabric.topology_snapshot()?;
        let dead = probe_dead_replicas(fabric.transport(), topology.targets())?;
        Self::from_liveness(topology, &dead)
    }

    /// Derive the snapshot from `topology` with every `dead` replica demoted to unhealthy.
    /// Liveness probes only demote: control-plane `unhealthy`/`draining` state is never lifted.
    pub(super) fn from_liveness(topology: ClusterMap, dead: &BTreeSet<ReplicaId>) -> Result<Self> {
        let demotes = topology
            .targets()
            .iter()
            .any(|t| !t.unhealthy && dead.contains(&t.replica));
        if !demotes {
            return Ok(Self { map: topology });
        }
        let targets = topology
            .targets()
            .iter()
            .cloned()
            .map(|mut t| {
                t.unhealthy |= dead.contains(&t.replica);
                t
            })
            .collect();
        let map = ClusterMap::build(topology.epoch(), targets, topology.overrides().clone())?;
        Ok(Self { map })
    }

    /// The live placement map; its epoch and overrides are the control-plane provenance.
    pub(super) fn cluster_map(&self) -> &ClusterMap {
        &self.map
    }

    pub(super) fn targets(&self) -> &[ReplicaTarget] {
        self.map.targets()
    }

    /// Whether shards on `replica` may be read: known to the snapshot and live.
    pub(super) fn is_reachable(&self, replica: ReplicaId) -> bool {
        self.map
            .target_by_replica(replica)
            .is_some_and(|t| !t.unhealthy)
    }

    /// Whether `replica` may receive repair writes: known, live, and not draining.
    pub(super) fn is_eligible(&self, replica: ReplicaId) -> bool {
        self.map
            .target_by_replica(replica)
            .is_some_and(|t| !t.unhealthy && !t.draining)
    }
}

/// Probe transport liveness for every control-plane-healthy target. A fan-out failure is
/// propagated instead of silently treating unprobed peers as alive.
fn probe_dead_replicas(
    transport: &Arc<dyn ShardTransport>,
    targets: &[ReplicaTarget],
) -> Result<BTreeSet<ReplicaId>> {
    let check: Vec<ReplicaId> = targets
        .iter()
        .filter(|t| !t.unhealthy)
        .map(|t| t.replica)
        .collect();
    let transport = Arc::clone(transport);
    let probed = global_fanout_pool().map(check, move |rep| {
        let alive =
            transport.is_healthy(rep) && transport.describe_slab(rep, SlabRef::ZERO).is_ok();
        (rep, alive)
    })?;
    Ok(probed
        .into_iter()
        .filter_map(|(rep, alive)| (!alive).then_some(rep))
        .collect())
}
