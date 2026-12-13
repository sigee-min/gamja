//! `P2` 60-second `_gamja_ops` rollup aggregator/downsampler (`b"\x82ops/{1m,5m,1h}/..."`)
//! backed by a shard's `volume::Store` with non-blocking fallback to [`TelemetryRingBuffer`].
#![forbid(unsafe_code)]

mod downsample;
mod prune;
mod retirement;
mod storage;
mod types;

pub use types::{
    DownsampleReport, FlushReport, OPS_KEY_PREFIX, ROLLUP_1H_BUCKET_MS, ROLLUP_1H_PREFIX,
    ROLLUP_1H_TTL_SECS, ROLLUP_1M_BUCKET_MS, ROLLUP_1M_PREFIX, ROLLUP_1M_TTL_SECS,
    ROLLUP_5M_BUCKET_MS, ROLLUP_5M_PREFIX, ROLLUP_5M_TTL_SECS, RollupBucket, RollupResolution,
    TelemetrySample, decode_rollup_key, encode_rollup_key,
};

use crate::telemetry_ring::TelemetryRingBuffer;
use model::{Error, Result, io};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU64},
};
use types::MAX_PENDING_BUCKETS;
use volume::budget::WriteCost;

/// `P2` 60-second `_gamja_ops` rollup aggregator & downsampler backed by a shard's `volume::Store`
/// (`b"\x82ops/{1m,5m,1h}/..."`) with non-blocking fallback to `TelemetryRingBuffer`.
///
/// A shard exposes rollup operations, not ownership of its backing store:
///
/// ```compile_fail
/// use pool::{MicroStoreShard, TelemetryRingBuffer};
/// use std::sync::Arc;
///
/// fn raw_store(shard: &MicroStoreShard, ring: Arc<TelemetryRingBuffer>) {
///     let rollups = shard.telemetry_rollup_store(ring);
///     let _store = Arc::clone(rollups.store());
/// }
/// ```
pub struct TelemetryRollupStore {
    store: Arc<volume::Store>,
    pub(super) ring: Arc<TelemetryRingBuffer>,
    pub(super) flush_lock: Mutex<()>,
    pub(super) pending: Mutex<BTreeMap<(u64, String), RollupBucket>>,
    pub(super) prune_cursors: Mutex<[Option<Vec<u8>>; 3]>,
    pub(super) corrupt_ring_envelopes: AtomicU64,
    #[cfg(test)]
    pub(super) test_fault: std::sync::atomic::AtomicU8,
    #[cfg(test)]
    pub(super) test_backfill_read_fault: Mutex<Option<Error>>,
    #[cfg(test)]
    pub(super) test_before_prune: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pub(super) test_before_prune_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl TelemetryRollupStore {
    /// Construct a rollup store backed by a shard's `volume::Store`.
    pub fn new(store: Arc<volume::Store>, ring: Arc<TelemetryRingBuffer>) -> Self {
        Self {
            store,
            ring,
            flush_lock: Mutex::new(()),
            pending: Mutex::new(BTreeMap::new()),
            prune_cursors: Mutex::new([None, None, None]),
            corrupt_ring_envelopes: AtomicU64::new(0),
            #[cfg(test)]
            test_fault: std::sync::atomic::AtomicU8::new(0),
            #[cfg(test)]
            test_backfill_read_fault: Mutex::new(None),
            #[cfg(test)]
            test_before_prune: Mutex::new(None),
            #[cfg(test)]
            test_before_prune_commit: Mutex::new(None),
        }
    }

    /// Items per transaction from worst-case costs. A single item is always
    /// attempted: its actual charge is often below the worst case, and the
    /// Store refuses an over-limit transaction before it can commit.
    pub(super) fn rollup_batch_limit(&self, item: WriteCost, overhead: WriteCost) -> usize {
        let limit = self.store.limits().write_limit();
        16usize
            .min(limit.operations.saturating_sub(overhead.operations) / item.operations)
            .min(limit.bytes.saturating_sub(overhead.bytes) / item.bytes)
            .max(1)
    }

    /// Direct flushes charge only the merges; replay also charges checkpoint get/put.
    pub(super) fn merge_batch_limit(&self, replay: bool) -> usize {
        let overhead = if replay {
            downsample::rollup_cost(2, 1)
        } else {
            WriteCost::default()
        };
        self.rollup_batch_limit(downsample::merge_cost(), overhead)
    }

    /// Cumulative number of spilled ring records rejected due to corrupt or unknown envelopes.
    pub fn corrupt_ring_envelopes(&self) -> u64 {
        self.corrupt_ring_envelopes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    // Only rollup-internal fault and recovery tests may borrow the raw store.
    #[cfg(test)]
    fn store(&self) -> &Arc<volume::Store> {
        &self.store
    }

    pub fn ring(&self) -> &Arc<TelemetryRingBuffer> {
        &self.ring
    }

    /// Record one sample into the pending 60s window; non-blocking and bounded in memory.
    pub fn record_sample(&self, sample: TelemetrySample) -> Result<()> {
        sample.validate()?;
        let bucket = RollupBucket::from_sample(RollupResolution::OneMinute, &sample);
        let key = (bucket.bucket_start_ms, bucket.metric.clone());
        let should_flush = {
            let mut pending = self.pending.lock();
            if pending.len() >= MAX_PENDING_BUCKETS && !pending.contains_key(&key) {
                // A permanent replay failure can leave the pending batch in
                // place. Make room before admitting a distinct key, without
                // taking the flush lock while holding the pending lock.
                drop(pending);
                self.flush_pending()?;
                pending = self.pending.lock();
                if pending.len() >= MAX_PENDING_BUCKETS && !pending.contains_key(&key) {
                    return Err(Error::ResourceExhausted(
                        "telemetry pending bucket limit reached".into(),
                    ));
                }
            }
            pending
                .entry(key)
                .and_modify(|existing| existing.merge(&bucket))
                .or_insert(bucket);
            pending.len() >= MAX_PENDING_BUCKETS
        };
        if should_flush {
            let _ = self.flush_pending()?;
        }
        Ok(())
    }

    /// Non-blocking flush of pending 1m rollups into `Store` (`b"\x82ops/1m/..."`).
    /// Retires obsolete v1 buckets in bounded batches before writing v2. While retirement is
    /// pending, or the store is fenced, draining, or congested, falls back to `telemetry.ring`.
    pub fn flush_pending(&self) -> Result<FlushReport> {
        io::with_class(io::Class::Background, || self.flush_pending_inner())
    }

    /// Deterministically aggregate `1m -> 5m -> 1h` rollups and prune expired buckets
    /// according to `1m` (24h), `5m` (7d), and `1h` (30d) TTLs.
    pub fn downsample_and_prune(&self, now_ms: u64) -> Result<DownsampleReport> {
        io::with_class(io::Class::Background, || {
            self.downsample_and_prune_inner(now_ms)
        })
    }

    /// Query persisted rollup buckets for `resolution` in `[start_ms, end_ms]`.
    pub fn query(
        &self,
        resolution: RollupResolution,
        metric: Option<&str>,
        start_ms: u64,
        end_ms: u64,
        limit: usize,
    ) -> Result<Vec<RollupBucket>> {
        self.query_range(resolution, metric, start_ms, end_ms, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
    use placement::MediaClass;
    use std::time::Duration;

    #[test]
    fn shard_rollup_capability_samples_spills_and_replays_after_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let open_router = || {
            MicroStoreRouter::open(
                MicroStoreConfig::default(),
                vec![DiskSpec {
                    disk_id: "telemetry".into(),
                    control_path: dir.path().join("shards"),
                    devices: vec![],
                    media_class: MediaClass::Nvme,
                    shards_override: Some(4),
                }],
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
        };
        let open_ring =
            || TelemetryRingBuffer::open_with_capacity(dir.path().join("ring"), 4096).map(Arc::new);
        let query = |rollups: &TelemetryRollupStore| {
            rollups.query(RollupResolution::OneMinute, Some("sample"), 0, 120_000, 10)
        };

        let store_id = {
            let router = open_router()?;
            assert_eq!(router.shards().len(), 4);
            let shard = router.primary_shard();
            let rollups = shard.telemetry_rollup_store(open_ring()?);
            rollups.record_sample(TelemetrySample::point("sample", 60_000, 10))?;
            assert_eq!(rollups.downsample_and_prune(60_000)?.flushed_1m, 1);
            let rows = query(&rollups)?;
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].count, rows[0].sum), (1, 10));

            // Public shard lifecycle operations close writer admission deterministically.
            shard.drain(Duration::from_secs(5))?;
            assert!(shard.is_draining());
            rollups.record_sample(TelemetrySample::point("sample", 60_001, 20))?;
            let spilled = rollups.downsample_and_prune(60_001)?;
            assert_eq!((spilled.flushed_1m, spilled.spilled_to_ring), (0, 1));
            shard.store_id()
        };

        // Reopen both the backing shard and its ring like agent startup, without a Store handle.
        for expected_replays in [1, 0] {
            let router = open_router()?;
            assert_eq!(router.shards().len(), 4);
            let shard = router.primary_shard();
            assert_eq!(shard.store_id(), store_id);
            let rollups = shard.telemetry_rollup_store(open_ring()?);
            let report = rollups.downsample_and_prune(60_002)?;
            assert_eq!(report.flushed_1m, expected_replays);
            assert_eq!(report.spilled_to_ring, 0);
            let rows = query(&rollups)?;
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].count, rows[0].sum, rows[0].last), (2, 30, 20));
        }
        Ok(())
    }
}
