//! Agent node lifecycle state, heartbeat status, and read-only telemetry DTOs.

use crate::{
    ops::telemetry::{TableTelemetrySummary, latency_histogram_serde},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus},
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Operational lifecycle state of one `gamja-agent` storage node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeState {
    #[default]
    Active,
    Cordoned,
    Draining,
    Maintenance,
    Fenced,
    Degraded,
}

impl NodeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded => "degraded",
            Self::Cordoned => "cordoned",
            Self::Draining => "draining",
            Self::Maintenance => "maintenance",
            Self::Fenced => "fenced",
        }
    }

    /// Stable numeric gauge encoding for Prometheus `gamja_agent_node_state`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Cordoned => 1,
            Self::Draining => 2,
            Self::Maintenance => 3,
            Self::Fenced => 4,
            Self::Degraded => 5,
        }
    }
}

impl fmt::Display for NodeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Active background maintenance task kind reported by an agent to guard against conflicting work.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceKind {
    AutoSealer,
    Rebalance,
    Scrub,
    OnlineGc,
    VectorCompact,
}

impl MaintenanceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoSealer => "auto_sealer",
            Self::Rebalance => "rebalance",
            Self::Scrub => "scrub",
            Self::OnlineGc => "online_gc",
            Self::VectorCompact => "vector_compact",
        }
    }
}

impl fmt::Display for MaintenanceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded disk capacity and segment-GC observability counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskGcStats {
    pub capacity_bytes: u64,
    pub committed_bytes: u64,
    pub reusable_bytes: u64,
    pub unallocated_bytes: u64,
    pub append_only: bool,
    pub oldest_pinned_snapshot_age_secs: u64,
    pub pending_free_segments: u64,
    pub gc_runs_total: u64,
    pub gc_reclaimed_bytes_total: u64,
    #[serde(default)]
    pub gc_adaptive_threshold_percent: u8,
}

/// Bounded memory accounting, S3-FIFO page cache, and elastic reclaim telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElasticMemoryStats {
    pub budget_bytes: u64,
    pub used_bytes: u64,
    pub peak_bytes: u64,
    pub cache_bytes: u64,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub rss_bytes: Option<u64>,
    pub s3_fifo_small_entries: u64,
    pub s3_fifo_main_entries: u64,
    pub s3_fifo_ghost_entries: u64,
    pub s3_fifo_hits_total: u64,
    pub s3_fifo_misses_total: u64,
    pub s3_fifo_promotions_total: u64,
    pub elastic_reclaims_total: u64,
    pub elastic_reclaimed_bytes_total: u64,
    pub memory_denials_total: u64,
}

/// Identity of one lifetime of an agent's cumulative I/O counters.
///
/// Generated once when the agent runtime is initialized; never derived from a
/// stable replica identity, wall clock, or sampled uptime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoCounterEpoch(pub [u8; 16]);

impl IoCounterEpoch {
    /// Allocate a fresh 128-bit epoch using the OS random source.
    pub fn random() -> model::Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(model::Error::backend)?;
        Ok(Self(bytes))
    }
}

/// Constant-space store I/O counters and power-of-two nanosecond latency histogram.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoTelemetryCounters {
    pub reads: u64,
    pub writes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub errors: u64,
    #[serde(with = "latency_histogram_serde")]
    pub latency: [u64; 64],
}

impl Default for IoTelemetryCounters {
    fn default() -> Self {
        Self {
            reads: 0,
            writes: 0,
            read_bytes: 0,
            write_bytes: 0,
            errors: 0,
            latency: [0; 64],
        }
    }
}

/// Live store concurrency and drain state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreActivity {
    pub transactions: usize,
    pub journal_appends: usize,
    pub journal_waiters: usize,
    pub read_views: usize,
    pub write_waiters: usize,
    pub draining: bool,
}

/// Bounded per-device geometry and health snapshot reported by an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTelemetry {
    pub id: u32,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub kind: String,
    pub state: String,
    pub capacity_bytes: u64,
    pub observed_capacity_bytes: u64,
    pub committed_bytes: u64,
    pub pending_bytes: u64,
    pub logical_sector_bytes: u32,
    pub physical_sector_bytes: u32,
}

/// Lightweight heartbeat and cluster-topology status snapshot for one `gamja-agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStatus {
    pub replica_id: ReplicaId,
    pub pool_id: String,
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    pub node_state: NodeState,
    pub role: ReplicaRole,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub group_id: Option<ReplicaGroupId>,
    pub last_term: AuthorityTerm,
    pub last_order: u64,
    pub committed_order: u64,
    pub applied_order: u64,
    pub generation: u64,
    pub uptime_secs: u64,
    pub version: String,
    pub disk: DiskGcStats,
    pub memory: ElasticMemoryStats,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub replication: Option<ReplicationStatus>,
    pub activity: StoreActivity,
    pub rpc_addr: String,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub metrics_addr: Option<String>,
    #[serde(default, with = "crate::binary_serde::vec_u8_len")]
    pub in_flight_maintenance: Vec<MaintenanceKind>,
}

/// Full read-only telemetry payload returned by `/v1/agent/telemetry` for Console & Prometheus.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTelemetry {
    pub status: AgentStatus,
    /// Required epoch of the cumulative counters in io.
    pub io_counter_epoch: IoCounterEpoch,
    pub io: IoTelemetryCounters,
    #[serde(default)]
    pub devices: Vec<DeviceTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<TableTelemetrySummary>,
}
