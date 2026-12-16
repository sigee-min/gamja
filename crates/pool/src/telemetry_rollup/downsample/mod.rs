//! Incremental dirty-window aggregation and durable pruned-child baseline accounting.

mod cost;
mod store;
mod window;

#[cfg(test)]
mod tests;

pub(super) use cost::{merge_cost, recompute_cost, rollup_cost, slots};
pub(super) use window::{Window, require_parent_base_staged_snap};

use super::{
    RollupBucket, RollupResolution,
    types::{decode_bucket, encode_prefixed_key},
};
use model::{Error, Result};

/// Durable per-parent accumulators of pruned source children, stored outside
/// `{1m,5m,1h}/` and updated atomically in the same pure-KV commit that
/// deletes expired source rows. Deleted atomically when the parent expires.
pub(super) const PRUNED_5M_PREFIX: &[u8] = b"\x82ops/pruned/5m/";
pub(super) const PRUNED_1H_PREFIX: &[u8] = b"\x82ops/pruned/1h/";

/// Durable dirty-window markers written atomically alongside source mutations
/// and deleted atomically once the target window has been recomputed.
pub(super) const DIRTY_5M_PREFIX: &[u8] = b"\x82ops/dirty/5m/";
pub(super) const DIRTY_1H_PREFIX: &[u8] = b"\x82ops/dirty/1h/";

/// Upper bound on windows aggregated per resolution per `downsample_and_prune`
/// tick so CPU, allocations, and pure-KV commit volume remain bounded
/// regardless of total retained history or replay backlog.
pub(super) const MAX_DOWNSAMPLE_WINDOWS_PER_TICK: usize = 256;

pub(super) const fn parent_resolution(resolution: RollupResolution) -> Option<RollupResolution> {
    match resolution {
        RollupResolution::OneMinute => Some(RollupResolution::FiveMinutes),
        RollupResolution::FiveMinutes => Some(RollupResolution::OneHour),
        RollupResolution::OneHour => None,
    }
}

pub(super) const fn dirty_prefix(resolution: RollupResolution) -> Option<&'static [u8]> {
    match resolution {
        RollupResolution::OneMinute => None,
        RollupResolution::FiveMinutes => Some(DIRTY_5M_PREFIX),
        RollupResolution::OneHour => Some(DIRTY_1H_PREFIX),
    }
}

pub(super) fn encode_dirty_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Option<Vec<u8>> {
    dirty_prefix(resolution).map(|prefix| encode_prefixed_key(prefix, bucket_start_ms, metric))
}

pub(super) fn encode_pruned_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Option<Vec<u8>> {
    let prefix = match resolution {
        RollupResolution::OneMinute => return None,
        RollupResolution::FiveMinutes => PRUNED_5M_PREFIX,
        RollupResolution::OneHour => PRUNED_1H_PREFIX,
    };
    Some(encode_prefixed_key(prefix, bucket_start_ms, metric))
}

pub(super) fn decode_checked_bucket(
    bytes: &[u8],
    expected_resolution: RollupResolution,
    expected_ts: u64,
    expected_metric: &str,
) -> Result<RollupBucket> {
    let bucket = decode_bucket(bytes)?;
    if bucket.resolution != expected_resolution
        || bucket.bucket_start_ms != expected_ts
        || bucket.metric != expected_metric
    {
        return Err(Error::corruption("telemetry rollup key/value mismatch"));
    }
    Ok(bucket)
}
