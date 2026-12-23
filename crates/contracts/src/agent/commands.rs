//! Operator control-plane command requests and reports routed to `gamja-agent`.

use super::NodeState;
use crate::{
    ops::admin::ExactU64,
    replication::{
        AuthorityTerm, AutoSealStats, MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId,
        valid_domain_id,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum `mark_timeout_ms` accepted for an online GC trigger (10 minutes).
pub const MAX_ONLINE_GC_TIMEOUT_MS: u64 = 600_000;

/// Maximum `drain_timeout_ms` accepted for planned primary step-down (5 minutes).
pub const MAX_STEP_DOWN_TIMEOUT_MS: u64 = 300_000;

/// Maximum length of operator reason/detail text fields in agent RPC DTOs.
pub const MAX_AGENT_REASON_BYTES: usize = 512;

/// Request to execute a bounded online segment-GC sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineGcRequest {
    #[serde(default = "default_online_gc_timeout_ms")]
    pub mark_timeout_ms: u64,
    #[serde(default)]
    pub dry_run: bool,
}

const fn default_online_gc_timeout_ms() -> u64 {
    5_000
}

impl Default for OnlineGcRequest {
    fn default() -> Self {
        Self {
            mark_timeout_ms: default_online_gc_timeout_ms(),
            dry_run: false,
        }
    }
}

impl OnlineGcRequest {
    pub fn validate(&self) -> Result<()> {
        if self.mark_timeout_ms == 0 || self.mark_timeout_ms > MAX_ONLINE_GC_TIMEOUT_MS {
            return Err(Error::InvalidArgument(
                "online GC mark_timeout_ms outside allowed bounds".into(),
            ));
        }
        Ok(())
    }
}

/// Outcome of an online GC trigger.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineGcReport {
    pub ran: bool,
    pub generation: u64,
    pub free_segments: u64,
    pub retained_segments: u64,
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub detail: String,
}

/// Request to transition a node's lifecycle state (cordon, uncordon, drain, maintenance).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeStateRequest {
    pub state: NodeState,
    #[serde(default)]
    pub reason: String,
}

impl NodeStateRequest {
    pub fn validate(&self) -> Result<()> {
        if self.reason.len() > MAX_AGENT_REASON_BYTES {
            return Err(Error::InvalidArgument(
                "node state change reason exceeds maximum length".into(),
            ));
        }
        Ok(())
    }
}

/// Planned Primary step-down request for zero-data-loss authority handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDownRequest {
    pub group: ReplicaGroupId,
    pub expected_term: AuthorityTerm,
    #[serde(default = "default_step_down_timeout_ms")]
    pub drain_timeout_ms: u64,
}

const fn default_step_down_timeout_ms() -> u64 {
    10_000
}

impl StepDownRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.expected_term.validate()?;
        if self.drain_timeout_ms == 0 || self.drain_timeout_ms > MAX_STEP_DOWN_TIMEOUT_MS {
            return Err(Error::InvalidArgument(
                "step-down drain_timeout_ms outside allowed bounds".into(),
            ));
        }
        Ok(())
    }
}

/// Confirmation returned after the Primary stops admitting batches and fences its term.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDownReply {
    pub fenced_term: AuthorityTerm,
    pub final_order: u64,
}

/// Peer endpoint descriptor passed during term promotion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotePeer {
    pub replica: ReplicaId,
    pub node: String,
    pub rpc_addr: String,
}

impl PromotePeer {
    pub fn validate(&self) -> Result<()> {
        self.replica.validate()?;
        if !valid_domain_id(&self.node) || self.rpc_addr.is_empty() || self.rpc_addr.len() > 256 {
            return Err(Error::InvalidArgument(
                "invalid promote peer descriptor".into(),
            ));
        }
        Ok(())
    }
}

/// Request to promote a caught-up Follower to Primary at `new_term`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteTermRequest {
    pub group: ReplicaGroupId,
    pub new_term: AuthorityTerm,
    pub min_required_order: u64,
    #[serde(default)]
    pub peers: Vec<PromotePeer>,
    #[serde(default)]
    pub force_subquorum: bool,
}

impl PromoteTermRequest {
    /// Marker of the replica's stale-term rejection: the requested term does not exceed the
    /// replica's durable term. Byte-identical cross-process sentinel produced by
    /// `replication::ReplicaApplier::promote_to_term` and matched by controller failover to retry
    /// with a refreshed term.
    pub const STALE_TERM_MARKER: &'static str = "current durable term is";

    /// Stale-term rejection for a promotion to `new_term` over a replica at `durable_term`.
    pub fn stale_term_error(new_term: AuthorityTerm, durable_term: AuthorityTerm) -> Error {
        Error::Conflict(
            format!(
                "cannot promote replica to term {new_term}; {} {durable_term}",
                Self::STALE_TERM_MARKER
            )
            .into(),
        )
    }

    /// Returns `true` when `error` is the replica's stale-term rejection.
    pub fn is_stale_term_error(error: &Error) -> bool {
        matches!(error, Error::Conflict(m) if m.contains(Self::STALE_TERM_MARKER))
    }

    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.new_term.validate()?;
        if 1 + self.peers.len() > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "promote peer list exceeds MAX_REPLICAS_PER_GROUP".into(),
            ));
        }
        for peer in &self.peers {
            peer.validate()?;
        }
        Ok(())
    }
}

/// Confirmation returned after a replica persists `new_term` and verifies caught-up order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteTermReply {
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    pub durable_order: u64,
}

/// Request to seal the slab that is active when the agent runs it, then compact.
///
/// The caller selects neither the slab nor its erasure scheme; the scheme follows from the
/// configured placement policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealSegmentRequest {
    /// Report the current counts without sealing or compacting.
    #[serde(default)]
    pub dry_run: bool,
}

/// Outcome of a `seal_segment` RPC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealSegmentReport {
    #[serde(with = "exact_u64")]
    pub segments_sealed: u64,
    #[serde(with = "exact_u64")]
    pub bytes_sealed: u64,
    #[serde(with = "exact_u64")]
    pub compacted_slabs: u64,
    #[serde(with = "exact_u64")]
    pub reclaimed_bytes: u64,
    /// Present only after a dry run, which seals and compacts nothing.
    pub inventory: Option<SealInventory>,
}

/// What a dry run finds. The totals cover every seal since the agent started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealInventory {
    #[serde(with = "exact_u64")]
    pub indexed_slabs: u64,
    #[serde(with = "exact_u64")]
    pub sealed_slabs_total: u64,
    #[serde(with = "exact_u64")]
    pub sealed_bytes_total: u64,
}

impl SealSegmentReport {
    pub fn dry_run(indexed_slabs: u64, stats: AutoSealStats) -> Self {
        Self {
            inventory: Some(SealInventory {
                indexed_slabs,
                sealed_slabs_total: stats.sealed_segments_total,
                sealed_bytes_total: stats.sealed_bytes_total,
            }),
            ..Self::default()
        }
    }
}

/// Reads back the decimal digits that [`ExactU64`] writes.
mod exact_u64 {
    use super::ExactU64;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
        ExactU64(*value).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
}

/// Bounded capacity and logical deduplication/compression analysis payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityAnalysisDto {
    pub allocated_extent_bytes: u64,
    pub reusable_extent_bytes: u64,
    pub unallocated_extent_bytes: u64,
    pub reserved_bytes: u64,
    pub captured_at_ms: u64,
    pub generation: u64,
    pub unique_logical_bytes: u64,
    pub stored_payload_bytes: u64,
    pub manifest_references: u64,
    pub unique_chunks: u64,
    pub referenced_logical_bytes: u64,
    pub metadata_record_bytes: u64,
}

/// Operator device lifecycle command routed to an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceOpRequest {
    Grow {
        device: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity_bytes: Option<u64>,
    },
    Join {
        candidate: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity_bytes: Option<u64>,
    },
    Replace {
        device: u32,
        candidate: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity_bytes: Option<u64>,
    },
    Remove {
        device: u32,
    },
    Drain {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
}

/// Outcome of an agent device lifecycle command.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceOpOutcome {
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<CapacityAnalysisDto>,
    #[serde(default)]
    pub submitted: bool,
}
