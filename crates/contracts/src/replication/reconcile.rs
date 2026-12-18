//! Tier 2 self-healing reconciler policy, safety brakes, and operational status contracts.

use super::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use model::STRIPE_CHUNK_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

const DEFAULT_GRACE_WINDOW_SECS: u64 = 300;
const DEFAULT_MAX_REPAIR_BYTES_PER_SEC: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_UNHEALTHY_NODE_BPS: u16 = 3334; // 33.34% (allows 1/3 down, trips at 2/3)
const DEFAULT_MAX_STRIPES_PER_SWEEP: usize = 16;
const DEFAULT_SWEEP_INTERVAL_MS: u64 = 5_000;

/// Bounded self-healing policy enforcing grace window, bandwidth throttling, and
/// cluster-wide down-node circuit breaking to prevent cascading repair storms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcilePolicy {
    /// Minimum duration a peer/shard must stay missing before replacement repair starts.
    #[serde(default = "default_grace_window_secs")]
    pub grace_window_secs: u64,
    /// Per-node repair throughput ceiling in bytes/sec (token-bucket throttled).
    #[serde(default = "default_max_repair_bytes_per_sec")]
    pub max_repair_bytes_per_sec: u64,
    /// Circuit breaker threshold in basis points (`0..=10_000`; e.g., `3334` = 33.34%).
    /// If `unhealthy_nodes * 10_000 > total_nodes * max_unhealthy_node_bps`, abort repair sweep.
    #[serde(default = "default_max_unhealthy_node_bps")]
    pub max_unhealthy_node_bps: u16,
    /// Maximum stripe manifests inspected per reconciler sweep tick.
    #[serde(default = "default_max_stripes_per_sweep")]
    pub max_stripes_per_sweep: usize,
    /// Background reconciler poll period in milliseconds (`0` disables periodic sweeps).
    #[serde(default = "default_sweep_interval_ms")]
    pub sweep_interval_ms: u64,
    /// Perform BLAKE3 deep-scrub on `HeadShard` during reconciler sweeps.
    #[serde(default = "default_verify_checksums")]
    pub verify_checksums_on_scrub: bool,
}

const fn default_grace_window_secs() -> u64 {
    DEFAULT_GRACE_WINDOW_SECS
}

const fn default_max_repair_bytes_per_sec() -> u64 {
    DEFAULT_MAX_REPAIR_BYTES_PER_SEC
}

const fn default_max_unhealthy_node_bps() -> u16 {
    DEFAULT_MAX_UNHEALTHY_NODE_BPS
}

const fn default_max_stripes_per_sweep() -> usize {
    DEFAULT_MAX_STRIPES_PER_SWEEP
}

const fn default_sweep_interval_ms() -> u64 {
    DEFAULT_SWEEP_INTERVAL_MS
}

const fn default_verify_checksums() -> bool {
    true
}

impl Default for ReconcilePolicy {
    fn default() -> Self {
        Self {
            grace_window_secs: DEFAULT_GRACE_WINDOW_SECS,
            max_repair_bytes_per_sec: DEFAULT_MAX_REPAIR_BYTES_PER_SEC,
            max_unhealthy_node_bps: DEFAULT_MAX_UNHEALTHY_NODE_BPS,
            max_stripes_per_sweep: DEFAULT_MAX_STRIPES_PER_SWEEP,
            sweep_interval_ms: DEFAULT_SWEEP_INTERVAL_MS,
            verify_checksums_on_scrub: true,
        }
    }
}

impl ReconcilePolicy {
    pub fn validate(&self) -> Result<()> {
        if self.grace_window_secs > 86_400
            || self.max_repair_bytes_per_sec < STRIPE_CHUNK_BYTES as u64
            || self.max_repair_bytes_per_sec > 16 * 1024 * 1024 * 1024
            || !(1..=10_000).contains(&self.max_unhealthy_node_bps)
            || !(1..=256).contains(&self.max_stripes_per_sweep)
            || self.sweep_interval_ms > 3_600_000
        {
            return Err(Error::InvalidArgument(
                "invalid replication self-healer reconcile policy bounds".into(),
            ));
        }
        Ok(())
    }

    /// Exact integer check for the max simultaneous down-node ratio circuit breaker.
    pub fn exceeds_unhealthy_ratio(&self, unhealthy_nodes: usize, total_nodes: usize) -> bool {
        total_nodes > 0
            && (unhealthy_nodes as u128) * 10_000
                > (total_nodes as u128) * u128::from(self.max_unhealthy_node_bps)
    }
}

/// Safety brake that paused or aborted a self-healing sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrakeReason {
    GraceWindowPending,
    ClusterUnhealthyRatioExceeded {
        unhealthy_nodes: usize,
        total_nodes: usize,
        limit_bps: u16,
    },
    BandwidthBudgetExhausted,
    InsufficientHealthyTargets,
}

/// Health classification for one erasure-coded stripe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum StripeHealth {
    Healthy,
    Degraded {
        missing_shards: Vec<u8>,
        corrupt_shards: Vec<u8>,
        recoverable: bool,
    },
    Unrecoverable {
        missing_shards: Vec<u8>,
        corrupt_shards: Vec<u8>,
    },
}

/// Summary of one bounded `SelfHealer` reconciler sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileReport {
    pub stripes_scanned: u64,
    pub stripes_healthy: u64,
    pub stripes_degraded: u64,
    pub stripes_unrecoverable: u64,
    pub stripes_repaired: u64,
    pub shards_repaired: u64,
    pub corrupt_shards_healed: u64,
    pub bytes_repaired: u64,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable",
        with = "opt_brake_bin"
    )]
    pub brake_triggered: Option<BrakeReason>,
}

mod opt_brake_bin {
    use super::BrakeReason;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    #[derive(Serialize, Deserialize)]
    enum Bin {
        GraceWindowPending,
        ClusterUnhealthyRatioExceeded(usize, usize, u16),
        BandwidthBudgetExhausted,
        InsufficientHealthyTargets,
    }
    pub fn serialize<S: Serializer>(v: &Option<BrakeReason>, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return v.serialize(s);
        }
        v.map(|b| match b {
            BrakeReason::GraceWindowPending => Bin::GraceWindowPending,
            BrakeReason::ClusterUnhealthyRatioExceeded {
                unhealthy_nodes,
                total_nodes,
                limit_bps,
            } => Bin::ClusterUnhealthyRatioExceeded(unhealthy_nodes, total_nodes, limit_bps),
            BrakeReason::BandwidthBudgetExhausted => Bin::BandwidthBudgetExhausted,
            BrakeReason::InsufficientHealthyTargets => Bin::InsufficientHealthyTargets,
        })
        .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<BrakeReason>, D::Error> {
        if d.is_human_readable() {
            return Option::<BrakeReason>::deserialize(d);
        }
        Ok(Option::<Bin>::deserialize(d)?.map(|b| match b {
            Bin::GraceWindowPending => BrakeReason::GraceWindowPending,
            Bin::ClusterUnhealthyRatioExceeded(unhealthy_nodes, total_nodes, limit_bps) => {
                BrakeReason::ClusterUnhealthyRatioExceeded {
                    unhealthy_nodes,
                    total_nodes,
                    limit_bps,
                }
            }
            Bin::BandwidthBudgetExhausted => BrakeReason::BandwidthBudgetExhausted,
            Bin::InsufficientHealthyTargets => BrakeReason::InsufficientHealthyTargets,
        }))
    }
}

/// Configured or active replication role for one node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaRole {
    Primary,
    Follower,
    Standalone,
}

/// Health and replication progress snapshot for one peer replica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerStatus {
    pub replica: ReplicaId,
    pub node: String,
    pub reachable: bool,
    pub durable_order: u64,
}

/// Cumulative Tier 2 asynchronous auto-sealing telemetry counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoSealStats {
    pub sealed_segments_total: u64,
    pub sealed_bytes_total: u64,
    pub skipped_insufficient_domains_total: u64,
    pub errors_total: u64,
    pub last_seal_unix_ms: u64,
}

/// Cumulative Tier 2 orphan shard GC and local reverse-scrub telemetry counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanShardGcStats {
    pub pending_deletes: u64,
    pub deleted_remote_shards_total: u64,
    pub deleted_local_orphans_total: u64,
    pub reclaimed_shard_bytes_total: u64,
    pub reverse_scrub_runs_total: u64,
}

/// Operational snapshot returned via `native control <socket> replication-status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationStatus {
    pub role: ReplicaRole,
    pub group: ReplicaGroupId,
    pub replica: ReplicaId,
    pub term: AuthorityTerm,
    pub committed_order: u64,
    pub applied_order: u64,
    pub fenced: bool,
    #[serde(with = "crate::binary_serde::vec_u8_len")]
    pub peers: Vec<PeerStatus>,
    pub local_shards: u64,
    pub local_shard_bytes: u64,
    pub stripe_manifests: u64,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub last_reconcile: Option<ReconcileReport>,
    #[serde(default)]
    pub auto_seal: AutoSealStats,
    #[serde(default)]
    pub orphan_gc: OrphanShardGcStats,
}
