mod agent_index;
mod catalog;
mod db_load;
mod delta_helpers;
mod ops;
pub(crate) mod persistent_map;
mod security;
mod topology;

pub use agent_index::AgentsSnapshot;
use catalog::CatalogSnapshot;
pub(in crate::store) use catalog::CatalogSnapshotDelta;
pub(crate) use catalog::TableCatalog;
pub(in crate::store) use catalog::{PartitionDirectory, PlatformTableIds};
pub(in crate::store) use db_load::build_snapshot_from_db;
use ops::OpsSnapshot;
pub(in crate::store) use ops::OpsSnapshotDelta;
pub(in crate::store) use persistent_map::PersistentMap;
use security::SecuritySnapshot;
pub(in crate::store) use security::SecuritySnapshotDelta;
use topology::{EphemeralDeltaRing, TopologySnapshot};
pub(in crate::store) use topology::{RegisteredAutopilotCert, TopologySnapshotDelta};

use super::{commands::RaftMeta, replication::log_last_cursor};
use contracts::ops::ClusterFeatureGate;
use replication::CatchupLog;

pub(super) fn default_cluster_feature_gate() -> ClusterFeatureGate {
    ClusterFeatureGate {
        min_node_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_features: vec![
            "cluster_map_epoch_v1".into(),
            "events_outbox_v1".into(),
            "hooks_v1".into(),
            "zero_knob_v1".into(),
            "telemetry_ring_v1".into(),
        ],
        active_features: vec!["cluster_map_epoch_v1".into()],
    }
}

/// Immutable wait-free read projection published atomically via `ArcSwap` after committed mutations.
/// All collection fields use persistent copy-on-write B+trees (`PersistentMap`) with `Arc`
/// structural sharing so single-record deltas copy only `O(log N)` touched nodes and leave all
/// unaffected subtrees and records shared across snapshot versions.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::store) struct ControllerReadSnapshot {
    pub(in crate::store) topology: TopologySnapshot,
    pub(in crate::store) catalog: CatalogSnapshot,
    pub(in crate::store) ops: OpsSnapshot,
    pub(in crate::store) security: SecuritySnapshot,
}

/// Incremental state changes produced by a single committed `WriteTransaction`.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::store) struct SnapshotDelta {
    pub(in crate::store) topology: TopologySnapshotDelta,
    pub(in crate::store) catalog: CatalogSnapshotDelta,
    pub(in crate::store) ops: OpsSnapshotDelta,
    pub(in crate::store) security: SecuritySnapshotDelta,
}

impl From<OpsSnapshotDelta> for SnapshotDelta {
    fn from(ops: OpsSnapshotDelta) -> Self {
        Self {
            ops,
            ..Self::default()
        }
    }
}

impl SnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        self.topology.merge(other.topology);
        self.catalog.merge(other.catalog);
        self.ops.merge(other.ops);
        self.security.merge(other.security);
    }
}

impl ControllerReadSnapshot {
    pub(in crate::store) fn with_cursor_and_meta(&self, meta: &RaftMeta, log: &CatchupLog) -> Self {
        let mut next = self.clone();
        next.topology.meta = meta.clone();
        next.topology.last_cursor = log_last_cursor(log, meta.applied_order, meta.applied_term);
        next.topology.earliest_order = log.earliest_retained_order();
        next
    }

    pub(in crate::store) fn apply_delta(
        &self,
        meta: &RaftMeta,
        log: &CatchupLog,
        delta: SnapshotDelta,
    ) -> Self {
        let prev_revision = self.topology.meta.revision;
        let record_ring = meta.revision > prev_revision;
        let mut next = self.with_cursor_and_meta(meta, log);
        next.topology
            .apply_delta(prev_revision, meta, delta.topology, record_ring);
        next.catalog.apply_delta(delta.catalog);
        next.ops.apply_delta(delta.ops);
        next.security.apply_delta(delta.security);
        next
    }
}
