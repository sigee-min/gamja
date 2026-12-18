//! Batch-report and delta-relay friendly control-plane wire contracts.
//!
//! Separates rarely-changing static [`NodeDescriptor`] metadata from per-tick volatile
//! [`HeartbeatItem`] state so direct agents (`entries.len() == 1`) and future rack/zone relays
//! (`1..=MAX_HEARTBEAT_BATCH`) share a single compact binary wire contract with zero schema change.

use super::{
    ControlDomainRevisions, MAX_LIVENESS_NODES, topology::validate_hierarchy_metadata,
    validate_node_id,
};
use crate::{
    agent::{MaintenanceKind, NodeState},
    replication::{ReconcileReport, ReplicaId, ReplicaRole},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// HTTP `Content-Type` for internal binary control-plane wire messages.
pub const CTRL_BINARY_CONTENT_TYPE: &str = "application/vnd.gamja.ctrl+bin";

/// Maximum entries accepted in one [`HeartbeatBatchRequest`] or [`HeartbeatBatchReply`].
pub const MAX_HEARTBEAT_BATCH: usize = 4_096;

/// Maximum serialized byte size of one internal control-plane binary frame (8 MiB).
pub const MAX_CTRL_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Maximum agent records allowed in a single binary topology delta or snapshot frame.
///
/// Larger clusters (up to [`MAX_FULL_RESYNC_RECORDS`], targeting 100k+ nodes) paginate full
/// resync across multiple bounded frames using [`SnapshotResyncCursor`].
pub const MAX_CTRL_AGENTS_PER_FRAME: usize = MAX_LIVENESS_NODES;

/// Maximum replica group records allowed in a single binary topology delta or snapshot frame.
pub const MAX_CTRL_GROUPS_PER_FRAME: usize = MAX_LIVENESS_NODES;

/// Maximum unavailable replica IDs allowed in a single binary topology delta or snapshot frame.
pub const MAX_CTRL_UNAVAILABLE_PER_FRAME: usize = MAX_LIVENESS_NODES;

/// Maximum total agents, replica groups, or unavailable replicas supported across a multi-frame
/// full-resync sequence (covers the 100k-node target scale while keeping every frame within
/// [`MAX_CTRL_FRAME_BYTES`]).
pub const MAX_FULL_RESYNC_RECORDS: usize = 131_072;

/// Maximum node labels allowed on an agent record or [`NodeDescriptor`].
pub const MAX_NODE_LABELS: usize = 64;

/// Maximum byte length of a node label key.
pub const MAX_LABEL_KEY_BYTES: usize = 128;

/// Maximum byte length of a node label value.
pub const MAX_LABEL_VALUE_BYTES: usize = 256;

/// Maximum byte length of a `pool_id` string.
pub const MAX_POOL_ID_BYTES: usize = 128;

/// Maximum byte length of a `rack` string.
pub const MAX_RACK_BYTES: usize = 128;

/// Maximum byte length of a `zone` string.
pub const MAX_ZONE_BYTES: usize = 128;

/// Maximum byte length of a `media_class` string.
pub const MAX_MEDIA_CLASS_BYTES: usize = 64;

/// Maximum byte length of a `tier_role` string.
pub const MAX_TIER_ROLE_BYTES: usize = 64;

/// Maximum byte length of an `rpc_addr`, `metrics_addr`, or `leader_addr` string.
pub const MAX_ADDR_BYTES: usize = 256;

/// Maximum byte length of an agent `version` string.
pub const MAX_VERSION_BYTES: usize = 64;

/// Bitmask covering all defined [`MaintenanceKind`] flags (bits 0..5).
pub const MAINTENANCE_MASK_VALID: u8 = 0b0001_1111;

/// Convert a slice of [`MaintenanceKind`] values into a compact wire bitmask.
pub fn maintenance_kinds_to_mask(kinds: &[MaintenanceKind]) -> u8 {
    let mut mask = 0u8;
    for kind in kinds {
        let bit = match kind {
            MaintenanceKind::AutoSealer => 1 << 0,
            MaintenanceKind::Rebalance => 1 << 1,
            MaintenanceKind::Scrub => 1 << 2,
            MaintenanceKind::OnlineGc => 1 << 3,
            MaintenanceKind::VectorCompact => 1 << 4,
        };
        mask |= bit;
    }
    mask
}

/// Convert a wire maintenance bitmask into [`MaintenanceKind`] entries, failing closed on unknown bits.
pub fn maintenance_mask_to_kinds(mask: u8) -> Result<Vec<MaintenanceKind>> {
    if mask & !MAINTENANCE_MASK_VALID != 0 {
        return Err(Error::Corruption(
            format!("unknown maintenance bitmask bits: 0x{mask:02x}").into(),
        ));
    }
    let mut out = Vec::new();
    if mask & (1 << 0) != 0 {
        out.push(MaintenanceKind::AutoSealer);
    }
    if mask & (1 << 1) != 0 {
        out.push(MaintenanceKind::Rebalance);
    }
    if mask & (1 << 2) != 0 {
        out.push(MaintenanceKind::Scrub);
    }
    if mask & (1 << 3) != 0 {
        out.push(MaintenanceKind::OnlineGc);
    }
    if mask & (1 << 4) != 0 {
        out.push(MaintenanceKind::VectorCompact);
    }
    Ok(out)
}

/// Rarely-changing static node metadata separated from per-tick volatile heartbeat fields.
///
/// Hash-addressed by [`NodeDescriptor::descriptor_hash`] so steady-state heartbeats omit this
/// payload unless the descriptor changed or the controller requests it via `missing_descriptors`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeDescriptor {
    pub node_id: String,
    pub pool_id: String,
    #[serde(default)]
    pub rack: String,
    pub rpc_addr: String,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub metrics_addr: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub zone: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub media_class: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub tier_role: Option<String>,
    #[serde(default, with = "crate::binary_serde::canonical_map_u16")]
    pub labels: BTreeMap<String, String>,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub primary_affinity: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub group_id: Option<crate::replication::ReplicaGroupId>,
    #[serde(default)]
    pub version: String,
}

impl NodeDescriptor {
    pub fn validate(&self) -> Result<()> {
        if let Some(group_id) = self.group_id {
            group_id.validate()?;
        }
        validate_node_id(&self.node_id)?;
        if self.pool_id.is_empty()
            || self.pool_id.len() > MAX_POOL_ID_BYTES
            || self.rpc_addr.is_empty()
            || self.rpc_addr.len() > MAX_ADDR_BYTES
            || self.rack.len() > MAX_RACK_BYTES
        {
            return Err(Error::InvalidArgument(
                "invalid node descriptor identity or address".into(),
            ));
        }
        if let Some(metrics_addr) = &self.metrics_addr
            && (metrics_addr.is_empty() || metrics_addr.len() > MAX_ADDR_BYTES)
        {
            return Err(Error::InvalidArgument(
                "invalid node descriptor metrics_addr".into(),
            ));
        }
        if self.version.len() > MAX_VERSION_BYTES {
            return Err(Error::InvalidArgument(
                "invalid node descriptor version".into(),
            ));
        }
        validate_hierarchy_metadata(
            self.zone.as_deref(),
            self.media_class.as_deref(),
            self.tier_role.as_deref(),
            &self.labels,
        )?;
        Ok(())
    }

    /// Compute the deterministic 64-bit BLAKE3-derived content hash for this descriptor.
    pub fn descriptor_hash(&self) -> Result<u64> {
        super::binary_codec::compute_node_descriptor_hash(self)
    }
}

/// Current quorum evidence. An explicitly empty peer set proves a local
/// quorum whereas an absent report cannot establish ownership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatQuorum {
    pub fenced: bool,
    pub draining: bool,
    #[serde(with = "crate::binary_serde::vec_u8_len")]
    pub peers: Vec<crate::replication::PeerStatus>,
}

impl HeartbeatQuorum {
    pub fn from_status(status: &crate::agent::AgentStatus) -> Option<Self> {
        status.replication.as_ref().map(|r| Self {
            fenced: r.fenced,
            draining: status.activity.draining,
            peers: r.peers.clone(),
        })
    }
}

/// Compact per-tick volatile heartbeat state for a single agent node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatItem {
    pub replica_id: ReplicaId,
    pub descriptor_hash: u64,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub descriptor: Option<NodeDescriptor>,
    pub node_state: NodeState,
    pub role: ReplicaRole,
    pub last_term: u64,
    pub durable_order: u64,
    #[serde(default)]
    pub in_flight_maintenance: u8,
    pub capacity_bytes: u64,
    pub committed_bytes: u64,
    pub memory_used_bytes: u64,
    pub memory_budget_bytes: u64,
    #[serde(default)]
    pub activity_transactions: u32,
    #[serde(default)]
    pub activity_read_views: u32,
    #[serde(default)]
    pub activity_write_waiters: u32,
    #[serde(default)]
    pub activity_journal_waiters: u32,
    #[serde(default)]
    pub s3_fifo_hits_total: u64,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub quorum: Option<HeartbeatQuorum>,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub reconcile_report: Option<ReconcileReport>,
}

impl HeartbeatItem {
    pub fn validate(&self) -> Result<()> {
        self.replica_id.validate()?;
        if self.in_flight_maintenance & !MAINTENANCE_MASK_VALID != 0 {
            return Err(Error::InvalidArgument(
                "heartbeat in_flight_maintenance contains unknown flag bits".into(),
            ));
        }
        if let Some(descriptor) = &self.descriptor {
            descriptor.validate()?;
            let expected = descriptor.descriptor_hash()?;
            if self.descriptor_hash != expected {
                return Err(Error::InvalidArgument(
                    "heartbeat descriptor_hash does not match attached NodeDescriptor".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Bounded pagination cursor for multi-frame full-resync snapshots at 100k-node scale.
///
/// Every individual binary frame remains bounded by [`MAX_CTRL_FRAME_BYTES`] (8 MiB) and the
/// per-frame record caps, while successive pages pinned to one `snapshot_revision` reassemble
/// the complete [`super::ClusterMapEpoch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotResyncCursor {
    /// Durable snapshot revision being paginated; clients restart if the revision changes.
    pub snapshot_revision: u64,
    /// Next agent record index to fetch (`0..=total_agents`).
    pub agent_offset: u32,
    /// Next replica group record index to fetch (`0..=total_groups`).
    pub group_offset: u32,
    /// Next unavailable replica index to fetch (`0..=total_unavailable`).
    pub unavailable_offset: u32,
}

impl SnapshotResyncCursor {
    pub fn validate(&self) -> Result<()> {
        if (self.agent_offset as usize) > MAX_FULL_RESYNC_RECORDS
            || (self.group_offset as usize) > MAX_FULL_RESYNC_RECORDS
            || (self.unavailable_offset as usize) > MAX_FULL_RESYNC_RECORDS
        {
            return Err(Error::InvalidArgument(
                "snapshot resync cursor offset exceeds MAX_FULL_RESYNC_RECORDS".into(),
            ));
        }
        Ok(())
    }
}

/// Batch- and relay-friendly heartbeat request (`entries.len() == 1` for direct agents,
/// `1..=MAX_HEARTBEAT_BATCH` for future rack/zone relays).
///
/// The v1 wire contract intentionally omits any self-reported sender identity field and binds
/// reporter identity to the authenticated mTLS SPIFFE peer (`PeerPrincipal`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatBatchRequest {
    pub entries: Vec<HeartbeatItem>,
}

impl HeartbeatBatchRequest {
    pub fn validate(&self) -> Result<()> {
        if self.entries.is_empty() || self.entries.len() > MAX_HEARTBEAT_BATCH {
            return Err(Error::InvalidArgument(
                "heartbeat batch entries must be within 1..=MAX_HEARTBEAT_BATCH".into(),
            ));
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        Ok(())
    }
}

/// Non-default desired lifecycle state directed by the controller for a specific replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredNodeState {
    pub replica_id: ReplicaId,
    pub desired_state: NodeState,
}

impl DesiredNodeState {
    pub fn validate(&self) -> Result<()> {
        self.replica_id.validate()
    }
}

/// Controller acknowledgment for [`HeartbeatBatchRequest`].
///
/// Only non-default/changed `desired_states` are emitted, and `missing_descriptors` prompts
/// callers to attach `descriptor: Some(...)` on the next tick when the controller lacks the
/// static metadata for a reported `descriptor_hash` (e.g., after leader failover or restart).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatBatchReply {
    pub revision: u64,
    pub epoch: u64,
    pub server_time_ms: u64,
    #[serde(default)]
    pub domain_revisions: ControlDomainRevisions,
    #[serde(default)]
    pub desired_states: Vec<DesiredNodeState>,
    #[serde(default)]
    pub missing_descriptors: Vec<ReplicaId>,
}

impl HeartbeatBatchReply {
    pub fn validate(&self) -> Result<()> {
        if self.desired_states.len() > MAX_HEARTBEAT_BATCH {
            return Err(Error::InvalidArgument(
                "heartbeat batch reply desired_states exceeds MAX_HEARTBEAT_BATCH".into(),
            ));
        }
        if self.missing_descriptors.len() > MAX_HEARTBEAT_BATCH {
            return Err(Error::InvalidArgument(
                "heartbeat batch reply missing_descriptors exceeds MAX_HEARTBEAT_BATCH".into(),
            ));
        }
        for desired in &self.desired_states {
            desired.validate()?;
        }
        for replica in &self.missing_descriptors {
            replica.validate()?;
        }
        Ok(())
    }
}

/// Controller acknowledgment for tree-aggregated `POST /v1/ctrl/liveness-delta`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivenessDeltaReply {
    pub revision: u64,
    pub epoch: u64,
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub accepted_alive: usize,
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub transitions_committed: usize,
}
