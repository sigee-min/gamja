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

/// Replicated snapshot schedule state: schedule key -> last run and window ID.
pub const SNAP_SCHED_STATE_PREFIX: &[u8] = b"\x82ops/snap_sched/";
/// Replicated ILM cold marker: dataset/key -> object version and transition timestamp.
pub const ILM_COLD_MARKER_PREFIX: &[u8] = b"\x82ops/ilm/cold/";
/// Replicated quota ledger: dataset ID -> logical byte total.
pub const QUOTA_DATASET_BYTES_PREFIX: &[u8] = b"\x82ops/quota/ds_bytes/";
/// Fixed encoded byte length of a per-dataset logical byte counter key.
pub const QUOTA_DATASET_BYTES_KEY_LEN: usize = QUOTA_DATASET_BYTES_PREFIX.len() + 8;

/// Encode the canonical durable per-dataset logical byte counter key.
pub fn quota_dataset_bytes_key(dataset: model::DatasetId) -> [u8; QUOTA_DATASET_BYTES_KEY_LEN] {
    let mut key = [0u8; QUOTA_DATASET_BYTES_KEY_LEN];
    key[..QUOTA_DATASET_BYTES_PREFIX.len()].copy_from_slice(QUOTA_DATASET_BYTES_PREFIX);
    key[QUOTA_DATASET_BYTES_PREFIX.len()..].copy_from_slice(&dataset.0.to_be_bytes());
    key
}

/// Decode a durable per-dataset logical byte counter key back into its [`model::DatasetId`].
pub fn decode_quota_dataset_bytes_key(key: &[u8]) -> Option<model::DatasetId> {
    let tail = key.strip_prefix(QUOTA_DATASET_BYTES_PREFIX)?;
    let bytes: [u8; 8] = tail.try_into().ok()?;
    Some(model::DatasetId(u64::from_be_bytes(bytes)))
}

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

/// Only explicitly replicated ops namespaces may enter authoritative KV batches.
/// Node-local rollups, their checkpoint/retirement metadata, and unknown operations
/// keys are excluded even though they share the reserved operations namespace.
pub(crate) fn is_replicated_ops_key(key: &[u8]) -> bool {
    key.starts_with(SNAP_SCHED_STATE_PREFIX)
        || key.starts_with(ILM_COLD_MARKER_PREFIX)
        || key.starts_with(QUOTA_DATASET_BYTES_PREFIX)
}
