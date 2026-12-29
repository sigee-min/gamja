#![forbid(unsafe_code)]
//! Canonical operability, telemetry, zero-knob sizing, doctor/preflight, backup,
//! ILM, tenant quota, upgrade, and topology planning contracts.

#[cfg(feature = "control")]
pub mod admin;
pub mod auth;
mod auth_alg;
mod doctor;
mod lifecycle;
mod limits;
mod storage_profile;
#[cfg(any(feature = "control", feature = "table"))]
pub mod table_telemetry;
pub mod telemetry;

#[cfg(feature = "control")]
pub use admin::{
    AdminOpExecuteRequest, AdminOpPreviewReply, AdminOpPreviewRequest, CONFIRMATION_TTL_SECS,
    ConsoleAdminOp,
};

pub use auth::{
    ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, ExternalAuthConfig,
    ExternalAuthRuntimeConfig, ExternalAuthSection, ExternalAuthUpsertReq,
    MAX_WORKLOAD_OIDC_ALGORITHMS, MAX_WORKLOAD_OIDC_AUDIENCES, MAX_WORKLOAD_OIDC_ISSUERS,
    MAX_WORKLOAD_OIDC_JWKS_BYTES, OidcDiscoveryTestReq, OidcDiscoveryTestResp,
    OidcExternalAuthConfig, OidcExternalAuthUpsertReq, OidcPreset, SamlExternalAuthConfig,
    SamlExternalAuthUpsertReq, ScimExternalAuthConfig, ScimExternalAuthUpsertReq,
    ScimRotateTokenResp, WorkloadOidcAlgorithm, WorkloadOidcIssuerConfig,
    validate_workload_oidc_issuers,
};
pub use doctor::{
    ClusterFeatureGate, DoctorCheckItem, DoctorCheckStatus, DoctorReport, PlacementPolicySummary,
    PreflightReport, TopologyPlanReport, UpgradePlanReport, UpgradeVerifyReport,
};
pub use lifecycle::{IlmAction, IlmPolicy, IlmRule, SnapshotSchedule};
pub use limits::{QuotaRule, TenantQuota, ZeroKnobLimits, compute_zero_knob_limits};
pub use storage_profile::{
    BucketProfileBinding, COLD_RF1_RISK_STATEMENT, ColdRf1RiskAcknowledgement,
    MAX_PROFILE_REQUIRED_TAGS, MAX_STORAGE_PROFILE_ID_BYTES, MIN_PROFILE_PROBE_BYTES,
    StorageProfile, StorageProfileBindRequest, StorageProfileDeleteRequest,
    StorageProfileGetRequest, StorageProfileUpsertRequest, StorageProtectionPolicy, StorageTier,
};
pub use telemetry::{
    CapacityWaterfall, ClusterTelemetrySummary, ElasticMemorySummary, LATENCY_HISTOGRAM_BUCKETS,
    MAX_MICRO_STORE_CELLS, MetricSample, MicroStoreCell, NodeTelemetrySnapshot,
    OverviewTelemetryBands, QosPipeStats, ReadWritePoint, ReadWriteSeries, RollupWindow,
    WorkloadMix, default_latency_histogram, latency_percentiles_ms,
};

/// Reserved internal operations namespace in data `volume::Store` (never Raft `controller.img`).
/// Contains both replicated operational state and node-local best-effort telemetry.
pub const OPS_KEY_PREFIX: &[u8] = b"\x82ops/";

/// Node-local telemetry rollup resolution prefixes, not replicated through TKV1.
pub const ROLLUP_1M_PREFIX: &[u8] = b"\x82ops/1m/";
pub const ROLLUP_5M_PREFIX: &[u8] = b"\x82ops/5m/";
pub const ROLLUP_1H_PREFIX: &[u8] = b"\x82ops/1h/";

/// Durable per-parent accumulators of pruned source children, stored outside
/// `{1m,5m,1h}/` and updated atomically in the same pure-KV commit that
/// deletes expired source rows. Deleted atomically when the parent expires.
pub const PRUNED_5M_PREFIX: &[u8] = b"\x82ops/pruned/5m/";
pub const PRUNED_1H_PREFIX: &[u8] = b"\x82ops/pruned/1h/";

/// Durable dirty-window markers written atomically alongside source mutations
/// and deleted atomically once the target window has been recomputed.
pub const DIRTY_5M_PREFIX: &[u8] = b"\x82ops/dirty/5m/";
pub const DIRTY_1H_PREFIX: &[u8] = b"\x82ops/dirty/1h/";

/// Durable replay cursor stored in the shard `volume::Store` alongside 1m rollups.
/// Lives under `OPS_KEY_PREFIX` (`b"\x82ops/"`) outside `{1m,5m,1h}/` so resolution
/// queries, downsampling, and TTL pruning never touch it.
pub const RING_REPLAY_CHECKPOINT_KEY: &[u8] = b"\x82ops/ring_replay_seq";

pub fn is_local_telemetry(key: &[u8]) -> bool {
    key == RING_REPLAY_CHECKPOINT_KEY
        || [
            ROLLUP_1M_PREFIX,
            ROLLUP_5M_PREFIX,
            ROLLUP_1H_PREFIX,
            PRUNED_5M_PREFIX,
            PRUNED_1H_PREFIX,
            DIRTY_5M_PREFIX,
            DIRTY_1H_PREFIX,
        ]
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

pub use crate::storage::{
    ILM_COLD_MARKER_PREFIX, QUOTA_DATASET_BYTES_PREFIX, SNAP_SCHED_STATE_PREFIX,
};
pub use crate::storage::{
    QUOTA_DATASET_BYTES_KEY_LEN, decode_quota_dataset_bytes_key, quota_dataset_bytes_key,
};

/// Compute the signed byte delta `new_bytes - prev_bytes` without overflow.
pub fn signed_usage_delta(new_bytes: u64, prev_bytes: u64) -> i64 {
    if new_bytes >= prev_bytes {
        i64::try_from(new_bytes - prev_bytes).unwrap_or(i64::MAX)
    } else {
        -i64::try_from(prev_bytes - new_bytes).unwrap_or(i64::MAX)
    }
}

/// Apply a signed byte delta to a durable logical byte counter without underflow or overflow.
pub fn apply_signed_usage_delta(current: u64, delta: i64) -> u64 {
    if delta >= 0 {
        current.saturating_add(delta as u64)
    } else {
        current.saturating_sub(delta.unsigned_abs())
    }
}
