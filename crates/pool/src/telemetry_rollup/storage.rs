use super::{
    FlushReport, RollupBucket, RollupResolution, TelemetryRollupStore,
    downsample::{encode_dirty_key, require_parent_base_staged_snap},
    encode_rollup_key,
    types::{
        RingRollupEnvelope, decode_bucket, decode_ring_envelope, decode_rollup_key_ref,
        encode_bucket, encode_ring_envelope,
    },
};
use crate::telemetry_ring::RingRecord;
use model::{
    Error, Result,
    binary::{read_bytes, read_u64_be, seal_blake3_frame, verify_blake3_frame},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
    time::Duration,
};
use volume::{
    KvGuard, KvOp, Snapshot,
    fault::{RetryClass, is_transient, retry_class},
};

/// Durable replay cursor stored in the shard `volume::Store` alongside 1m rollups.
/// Lives under `OPS_KEY_PREFIX` (`b"\x82ops/"`) outside `{1m,5m,1h}/` so resolution
/// queries, downsampling, and TTL pruning never touch it.
const RING_REPLAY_CHECKPOINT_KEY: &[u8] = b"\x82ops/ring_replay_seq";
const RING_REPLAY_SCAN_LIMIT: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplayCheckpoint {
    ring_identity: [u8; 16],
    seq: u64,
}

impl ReplayCheckpoint {
    fn seq_for(checkpoint: Option<Self>, ring_identity: [u8; 16]) -> u64 {
        checkpoint
            .filter(|checkpoint| checkpoint.ring_identity == ring_identity)
            .map_or(0, |checkpoint| checkpoint.seq)
    }
}

fn encode_replay_checkpoint(checkpoint: &ReplayCheckpoint) -> Vec<u8> {
    // The dedicated Store key identifies this fixed-width record type.
    let mut body = [0u8; 24];
    body[..16].copy_from_slice(&checkpoint.ring_identity);
    body[16..].copy_from_slice(&checkpoint.seq.to_be_bytes());
    seal_blake3_frame(&[], &body)
}

fn decode_replay_checkpoint(bytes: &[u8]) -> Result<ReplayCheckpoint> {
    let body = verify_blake3_frame(bytes, &[], 24)?;
    if body.len() != 24 {
        return Err(Error::corruption(
            "invalid telemetry ring replay checkpoint length",
        ));
    }
    Ok(ReplayCheckpoint {
        ring_identity: read_bytes(&body[..16])?,
        seq: read_u64_be(&body[16..])?,
    })
}

pub(super) enum OwnedKvGuard {
    Absent(Vec<u8>),
    Equal(Vec<u8>, Vec<u8>),
}

pub(super) enum OwnedKvOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

#[derive(Default)]
pub(super) struct KvBatch {
    guards: Vec<OwnedKvGuard>,
    ops: Vec<OwnedKvOp>,
}

impl KvBatch {
    pub(super) fn guard_observed(&mut self, key: Vec<u8>, observed: Option<Vec<u8>>) {
        match observed {
            Some(bytes) => self.guards.push(OwnedKvGuard::Equal(key, bytes)),
            None => self.guards.push(OwnedKvGuard::Absent(key)),
        }
    }

    pub(super) fn guard_absent(&mut self, key: Vec<u8>) {
        self.guards.push(OwnedKvGuard::Absent(key));
    }

    pub(super) fn guard_equal(&mut self, key: Vec<u8>, expected: Vec<u8>) {
        self.guards.push(OwnedKvGuard::Equal(key, expected));
    }

    pub(super) fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.ops.push(OwnedKvOp::Put(key, value));
    }

    pub(super) fn delete(&mut self, key: Vec<u8>) {
        self.ops.push(OwnedKvOp::Delete(key));
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

fn read_replay_checkpoint_snap(
    snap: &Snapshot,
) -> Result<(Option<Vec<u8>>, Option<ReplayCheckpoint>)> {
    match snap.get_with(RING_REPLAY_CHECKPOINT_KEY, |bytes| Ok(bytes.to_vec()))? {
        Some(raw) => {
            let decoded = decode_replay_checkpoint(&raw)?;
            Ok((Some(raw), Some(decoded)))
        }
        None => Ok((None, None)),
    }
}

/// What a failed 1m merge flush does with its chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FlushFailureAction {
    /// The Store refused the transaction before it could commit: replay later.
    Spill,
    /// The transaction may have committed: a replay would merge it twice.
    Drop,
    /// A permanent failure the caller must see.
    Fail,
}

/// Decide the fate of a failed non-idempotent merge flush. Only a failure that
/// is known not to have committed (`Backpressure`) may be replayed.
pub(super) fn flush_failure_action(err: &model::Error) -> FlushFailureAction {
    match retry_class(err) {
        RetryClass::Backpressure => FlushFailureAction::Spill,
        RetryClass::Indeterminate | RetryClass::DeviceFault => FlushFailureAction::Drop,
        RetryClass::Permanent => FlushFailureAction::Fail,
    }
}

fn stage_bucket_merge<'a>(
    snap: &Snapshot,
    batch: &mut KvBatch,
    bucket: &'a RollupBucket,
    checked_parents: &mut BTreeSet<(u64, &'a str)>,
    dirty_5m: &mut BTreeSet<(u64, &'a str)>,
) -> Result<()> {
    let parent_start = RollupResolution::FiveMinutes.align_ts(bucket.bucket_start_ms);
    if checked_parents.insert((parent_start, bucket.metric.as_str())) {
        require_parent_base_staged_snap(snap, batch, bucket)?;
    }
    let key = encode_rollup_key(bucket.resolution, bucket.bucket_start_ms, &bucket.metric);
    let existing_raw = snap.get_with(&key, |bytes| Ok(bytes.to_vec()))?;
    let mut merged = bucket.clone();
    if let Some(ref existing_bytes) = existing_raw {
        let mut existing = decode_bucket(existing_bytes)?;
        existing.merge(bucket);
        merged = existing;
    }
    batch.guard_observed(key.clone(), existing_raw);
    batch.put(key, encode_bucket(&merged)?);
    if bucket.resolution == RollupResolution::OneMinute {
        dirty_5m.insert((parent_start, bucket.metric.as_str()));
    }
    Ok(())
}

fn emit_dirty_markers<'a>(
    batch: &mut KvBatch,
    resolution: RollupResolution,
    windows: impl IntoIterator<Item = (u64, &'a str)>,
) {
    for (start, metric) in windows {
        if let Some(dirty_key) = encode_dirty_key(resolution, start, metric) {
            batch.put(dirty_key, Vec::new());
        }
    }
}

impl TelemetryRollupStore {
    pub(super) fn flush_pending_inner(&self) -> Result<FlushReport> {
        let _flush_guard = self.flush_lock.lock();
        let mut report = FlushReport::default();

        if self.store.is_fenced() || self.store.is_draining() {
            let pending = self.take_pending_buckets()?;
            if !pending.is_empty() {
                report.spilled_to_ring = self.spill_buckets_to_ring(&pending)?;
            }
            return Ok(report);
        }

        let replay_blocked = self.replay_ring_buckets(&mut report)?;
        let pending = self.take_pending_buckets()?;
        if pending.is_empty() {
            return Ok(report);
        }
        if replay_blocked {
            report.spilled_to_ring += self.spill_buckets_to_ring(&pending)?;
            return Ok(report);
        }

        for chunk in pending.chunks(self.merge_batch_limit(false)) {
            // Staging writes only idempotent baselines, never the pending
            // observations, so any retryable staging failure keeps the chunk
            // replayable. Drop semantics apply only to an ambiguous merge.
            let staged = self.stage_historical_bases(
                RollupResolution::OneMinute,
                chunk.iter().map(|b| (b.bucket_start_ms, b.metric.as_str())),
            );
            if let Err(err) = staged {
                if retry_class(&err) == RetryClass::Permanent {
                    return Err(err);
                }
                report.spilled_to_ring += self.spill_buckets_to_ring(chunk)?;
                continue;
            }
            match self.write_merge_buckets_nonblocking(chunk) {
                Ok(n) => report.flushed_to_store += n,
                Err(err) => match flush_failure_action(&err) {
                    FlushFailureAction::Spill => {
                        report.spilled_to_ring += self.spill_buckets_to_ring(chunk)?;
                    }
                    FlushFailureAction::Drop => {
                        // The merge write is not idempotent (read-merge-put): the
                        // chunk may already be durable, so replaying it could
                        // double-count. Dropping loses at most this chunk and is
                        // counted in the report.
                        report.dropped_indeterminate += chunk.len();
                    }
                    FlushFailureAction::Fail => return Err(err),
                },
            }
        }
        Ok(report)
    }

    fn take_pending_buckets(&self) -> Result<Vec<RollupBucket>> {
        let mut pending = self.pending.lock();
        if pending.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(std::mem::take(&mut *pending).into_values().collect())
        }
    }

    fn load_replay_checkpoint(&self) -> Result<Option<ReplayCheckpoint>> {
        let snap = self.store.snapshot()?;
        snap.get_with(RING_REPLAY_CHECKPOINT_KEY, decode_replay_checkpoint)
    }

    /// Replay spilled ring records into `Store`, committing the durable replay
    /// checkpoint atomically with each chunk's bucket merges.
    ///
    /// Returns `Ok(true)` when a non-permanent store write failure stopped replay,
    /// signaling the caller to spill pending buckets to the ring instead of writing
    /// them directly to the store.
    fn replay_ring_buckets(&self, report: &mut FlushReport) -> Result<bool> {
        let checkpoint = match self.load_replay_checkpoint() {
            Ok(checkpoint) => checkpoint,
            Err(err) if is_transient(&err) => return Ok(true),
            Err(err) => return Err(err),
        };
        let ring_identity = self.ring.identity();
        let durable_seq = ReplayCheckpoint::seq_for(checkpoint, ring_identity);
        let Ok(spilled) = self.ring.read_since(durable_seq, RING_REPLAY_SCAN_LIMIT) else {
            return Ok(false);
        };
        if spilled.is_empty() {
            return Ok(false);
        }

        for chunk in spilled.chunks(self.merge_batch_limit(true)) {
            match self.commit_ring_replay_chunk(chunk, ring_identity, checkpoint) {
                Ok((flushed, corrupt)) => {
                    report.flushed_to_store += flushed;
                    report.corrupt_ring_envelopes += corrupt;
                    if corrupt > 0 {
                        self.corrupt_ring_envelopes
                            .fetch_add(corrupt as u64, Ordering::Relaxed);
                    }
                }
                Err(err) => match flush_failure_action(&err) {
                    // Spilled records remain in `telemetry.ring` and the durable
                    // replay checkpoint only advances atomically with committed
                    // bucket merges: never re-spill them. A later flush reads the
                    // checkpoint and skips committed records or retries uncommitted
                    // ones exactly once.
                    FlushFailureAction::Spill | FlushFailureAction::Drop => return Ok(true),
                    FlushFailureAction::Fail => return Err(err),
                },
            }
        }
        Ok(false)
    }

    fn commit_ring_replay_chunk(
        &self,
        chunk: &[RingRecord],
        ring_identity: [u8; 16],
        observed_checkpoint: Option<ReplayCheckpoint>,
    ) -> Result<(usize, usize)> {
        let decoded: Vec<(u64, Option<RollupBucket>)> = chunk
            .iter()
            .map(|rec| {
                let bucket = match decode_ring_envelope(&rec.payload) {
                    Ok(env)
                        if env.kind == 1
                            && env.bucket.resolution == RollupResolution::OneMinute =>
                    {
                        Some(env.bucket)
                    }
                    Ok(_) | Err(_) => None,
                };
                (rec.seq, bucket)
            })
            .collect();

        self.stage_historical_bases(
            RollupResolution::OneMinute,
            decoded.iter().filter_map(|(_, bucket)| {
                bucket
                    .as_ref()
                    .map(|b| (b.bucket_start_ms, b.metric.as_str()))
            }),
        )?;

        self.run_kv_cas(|snap| {
            let (raw_checkpoint, current_checkpoint) = read_replay_checkpoint_snap(snap)?;
            if current_checkpoint.is_some_and(|c| c.ring_identity != ring_identity)
                && current_checkpoint != observed_checkpoint
            {
                // A different ring incarnation published progress since the
                // scan. Do not replace its checkpoint with a stale claim.
                return Err(Error::ResourceExhausted(
                    "telemetry ring replay checkpoint changed incarnation".into(),
                ));
            }
            let current_seq = ReplayCheckpoint::seq_for(current_checkpoint, ring_identity);
            let mut max_seq = current_seq;
            let mut flushed = 0usize;
            let mut corrupt = 0usize;
            let mut merged_in_chunk: BTreeMap<(RollupResolution, u64, String), RollupBucket> =
                BTreeMap::new();

            for (seq, maybe_bucket) in &decoded {
                if *seq <= current_seq {
                    continue;
                }
                max_seq = max_seq.max(*seq);
                if let Some(bucket) = maybe_bucket {
                    let key = (
                        bucket.resolution,
                        bucket.bucket_start_ms,
                        bucket.metric.clone(),
                    );
                    merged_in_chunk
                        .entry(key)
                        .and_modify(|existing| existing.merge(bucket))
                        .or_insert_with(|| bucket.clone());
                    flushed += 1;
                } else {
                    corrupt += 1;
                }
            }

            if max_seq == current_seq {
                return Ok((KvBatch::default(), (0, 0)));
            }

            let mut batch = KvBatch::default();
            batch.guard_observed(RING_REPLAY_CHECKPOINT_KEY.to_vec(), raw_checkpoint);
            let mut checked_parents = BTreeSet::new();
            let mut dirty_5m = BTreeSet::new();
            for bucket in merged_in_chunk.values() {
                stage_bucket_merge(
                    snap,
                    &mut batch,
                    bucket,
                    &mut checked_parents,
                    &mut dirty_5m,
                )?;
            }
            emit_dirty_markers(&mut batch, RollupResolution::FiveMinutes, dirty_5m);
            batch.put(
                RING_REPLAY_CHECKPOINT_KEY.to_vec(),
                encode_replay_checkpoint(&ReplayCheckpoint {
                    ring_identity,
                    seq: max_seq,
                }),
            );
            Ok((batch, (flushed, corrupt)))
        })
    }

    pub(super) fn query_range(
        &self,
        resolution: RollupResolution,
        metric: Option<&str>,
        start_ms: u64,
        end_ms: u64,
        limit: usize,
    ) -> Result<Vec<RollupBucket>> {
        if limit == 0 || start_ms > end_ms {
            return Ok(Vec::new());
        }
        let mut cursor = Vec::with_capacity(resolution.prefix().len() + 8);
        cursor.extend_from_slice(resolution.prefix());
        cursor.extend_from_slice(&start_ms.to_be_bytes());
        let mut out = Vec::new();
        let snap = self.store.snapshot()?;
        self.visit_resolution_rows(&snap, resolution, Some(&cursor), |ts, row_metric, val| {
            if ts > end_ms {
                return Ok(false);
            }
            if metric.is_none_or(|m| m == row_metric) {
                out.push(decode_bucket(val)?);
            }
            Ok(out.len() < limit)
        })?;
        Ok(out)
    }

    /// Visit rows in the caller's read view, so callers that also stage
    /// baselines while scanning reuse one admitted view.
    pub(super) fn visit_resolution_rows(
        &self,
        snap: &volume::Snapshot,
        resolution: RollupResolution,
        cursor: Option<&[u8]>,
        mut on_row: impl FnMut(u64, &str, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let mut rows = volume::Export::from_snapshot(snap, cursor.or(Some(resolution.prefix())))?;
        while let Some(row) = rows.next_row()? {
            if !row.key().starts_with(resolution.prefix()) {
                break;
            }
            let Some((ts, metric)) = decode_rollup_key_ref(resolution, row.key()) else {
                continue;
            };
            if !on_row(ts, metric, row.value())? {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn commit_kv_batch(&self, batch: &KvBatch) -> Result<bool> {
        if batch.is_empty() {
            return Ok(true);
        }
        let ops: Vec<KvOp<'_>> = batch
            .ops
            .iter()
            .map(|op| match op {
                OwnedKvOp::Put(key, value) => KvOp::Put(key, value),
                OwnedKvOp::Delete(key) => KvOp::Delete(key),
            })
            .collect();
        if batch.guards.is_empty() {
            self.commit_kv_unconditional(&ops)?;
            return Ok(true);
        }
        let guards: Vec<KvGuard<'_>> = batch
            .guards
            .iter()
            .map(|guard| match guard {
                OwnedKvGuard::Absent(key) => KvGuard::Absent(key),
                OwnedKvGuard::Equal(key, value) => KvGuard::Equal(key, value),
            })
            .collect();
        self.commit_kv_checked(&guards, &ops)
    }

    pub(super) fn commit_kv_unconditional(&self, ops: &[KvOp<'_>]) -> Result<()> {
        #[cfg(test)]
        {
            match self.test_fault.swap(0, Ordering::SeqCst) {
                3 => {
                    return Err(Error::ResourceExhausted("writer busy".into()));
                }
                4 => {
                    return Err(Error::OutcomeUnknown(
                        "commit outcome unknown before durability".into(),
                    ));
                }
                1 => {
                    self.store.commit_kv_ops(ops, Duration::ZERO)?;
                    return Err(Error::OutcomeUnknown("root durable, publish failed".into()));
                }
                2 => {
                    self.store.commit_kv_ops(ops, Duration::ZERO)?;
                    return Err(Error::Io(std::io::Error::other("post-commit device fault")));
                }
                _ => {}
            }
        }
        self.store.commit_kv_ops(ops, Duration::ZERO)
    }

    pub(super) fn commit_kv_checked(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
    ) -> Result<bool> {
        #[cfg(test)]
        {
            match self.test_fault.swap(0, Ordering::SeqCst) {
                3 => {
                    return Err(Error::ResourceExhausted("writer busy".into()));
                }
                4 => {
                    return Err(Error::OutcomeUnknown(
                        "commit outcome unknown before durability".into(),
                    ));
                }
                1 => {
                    let _ = self
                        .store
                        .commit_kv_ops_checked(guards, ops, Duration::ZERO)?;
                    return Err(Error::OutcomeUnknown("root durable, publish failed".into()));
                }
                2 => {
                    let _ = self
                        .store
                        .commit_kv_ops_checked(guards, ops, Duration::ZERO)?;
                    return Err(Error::Io(std::io::Error::other("post-commit device fault")));
                }
                _ => {}
            }
        }
        self.store
            .commit_kv_ops_checked(guards, ops, Duration::ZERO)
    }

    /// Build a pure-KV batch from a fresh snapshot, drop the snapshot before
    /// committing so `max_read_views == 1` is always respected, and retry on
    /// guard mismatch for a bounded number of attempts.
    pub(super) fn run_kv_cas<T>(
        &self,
        build: impl FnMut(&Snapshot) -> Result<(KvBatch, T)>,
    ) -> Result<T> {
        self.run_kv_cas_with_before_commit(build, || {})
    }

    pub(super) fn run_kv_cas_with_before_commit<T>(
        &self,
        mut build: impl FnMut(&Snapshot) -> Result<(KvBatch, T)>,
        mut before_commit: impl FnMut(),
    ) -> Result<T> {
        const KV_COMMIT_ATTEMPTS: usize = 16;
        for _ in 0..KV_COMMIT_ATTEMPTS {
            let (batch, output) = {
                let snap = self.store.snapshot()?;
                build(&snap)?
            };
            before_commit();
            if self.commit_kv_batch(&batch)? {
                return Ok(output);
            }
        }
        Err(Error::ResourceExhausted(
            "telemetry rollup concurrent mutation contention".into(),
        ))
    }

    fn write_merge_buckets_nonblocking(&self, buckets: &[RollupBucket]) -> Result<usize> {
        self.run_kv_cas(|snap| {
            let mut batch = KvBatch::default();
            let mut checked_parents = BTreeSet::new();
            let mut dirty_5m = BTreeSet::new();
            for bucket in buckets {
                stage_bucket_merge(
                    snap,
                    &mut batch,
                    bucket,
                    &mut checked_parents,
                    &mut dirty_5m,
                )?;
            }
            emit_dirty_markers(&mut batch, RollupResolution::FiveMinutes, dirty_5m);
            Ok((batch, buckets.len()))
        })
    }

    fn spill_buckets_to_ring(&self, buckets: &[RollupBucket]) -> Result<usize> {
        let mut spilled = 0usize;
        for bucket in buckets {
            let payload = encode_ring_envelope(&RingRollupEnvelope {
                kind: 1,
                bucket: bucket.clone(),
            })?;
            if self
                .ring
                .try_append(bucket.bucket_start_ms, &payload)?
                .is_some()
            {
                spilled += 1;
            }
        }
        Ok(spilled)
    }
}

#[cfg(test)]
mod tests {
    use super::super::downsample::{PRUNED_1H_PREFIX, PRUNED_5M_PREFIX};
    use super::{FlushFailureAction, RollupBucket, encode_rollup_key, flush_failure_action};
    use crate::{
        Pool, RollupResolution, TelemetryRingBuffer, TelemetryRollupStore, TelemetrySample,
    };
    use model::{Error, Result};
    use std::sync::{Arc, atomic::Ordering};

    /// Commit the transaction, then report an unknown outcome.
    const COMMIT_THEN_UNKNOWN: u8 = 1;
    /// Commit the transaction, then report a device fault.
    const COMMIT_THEN_IO: u8 = 2;
    /// Refuse before running the transaction (admission backpressure).
    const REFUSE: u8 = 3;
    /// Report an unknown outcome without committing the transaction.
    const ABORT_THEN_UNKNOWN: u8 = 4;

    fn rollup_totals(rollups: &TelemetryRollupStore) -> Result<(u64, u64)> {
        let rows = rollups.query(RollupResolution::OneMinute, Some("m"), 0, 120_000, 10)?;
        let count = rows.iter().map(|b| b.count).sum();
        let sum = rows.iter().map(|b| b.sum).sum();
        Ok((count, sum))
    }

    fn rollup_count(rollups: &TelemetryRollupStore) -> Result<u64> {
        Ok(rollup_totals(rollups)?.0)
    }

    fn harness(fault: u8) -> Result<(tempfile::TempDir, TelemetryRollupStore)> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("rollup.img"),
            64 << 20,
            volume::Limits::default(),
        )?;
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        rollups.test_fault.store(fault, Ordering::SeqCst);
        Ok((dir, rollups))
    }

    #[test]
    fn only_backpressure_replays_a_merge_flush() {
        assert_eq!(
            flush_failure_action(&Error::ResourceExhausted("busy".into())),
            FlushFailureAction::Spill
        );
        assert_eq!(
            flush_failure_action(&Error::OutcomeUnknown("unknown".into())),
            FlushFailureAction::Drop
        );
        assert_eq!(
            flush_failure_action(&Error::Io(std::io::Error::other("io"))),
            FlushFailureAction::Drop
        );
        assert_eq!(
            flush_failure_action(&Error::corruption("bad row")),
            FlushFailureAction::Fail
        );
    }

    #[test]
    fn ambiguous_flush_is_never_merged_twice() -> Result<()> {
        for fault in [COMMIT_THEN_UNKNOWN, COMMIT_THEN_IO] {
            let (_dir, rollups) = harness(fault)?;
            rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
            let first = rollups.flush_pending()?;
            assert_eq!(
                (
                    first.flushed_to_store,
                    first.spilled_to_ring,
                    first.dropped_indeterminate
                ),
                (0, 0, 1)
            );
            // A later flush must not replay the chunk that already committed.
            let second = rollups.flush_pending()?;
            assert_eq!(second, Default::default());
            assert_eq!(rollup_count(&rollups)?, 1);
        }
        Ok(())
    }

    #[test]
    fn refused_flush_is_spilled_and_replayed_exactly_once() -> Result<()> {
        let (_dir, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        let first = rollups.flush_pending()?;
        assert_eq!((first.flushed_to_store, first.spilled_to_ring), (0, 1));
        assert_eq!(rollup_count(&rollups)?, 0);
        let replay = rollups.flush_pending()?;
        assert_eq!((replay.flushed_to_store, replay.spilled_to_ring), (1, 0));
        assert_eq!(rollups.flush_pending()?, Default::default());
        assert_eq!(rollup_count(&rollups)?, 1);
        Ok(())
    }

    #[test]
    fn last_observation_survives_delayed_spill_replay_downsampling_and_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        let assert_bucket =
            |rollups: &TelemetryRollupStore, resolution, start, expected| -> Result<()> {
                let rows = rollups.query(resolution, Some("m"), start, start, 2)?;
                assert_eq!(rows.len(), 1);
                let b = &rows[0];
                assert_eq!(
                    (b.count, b.sum, b.min, b.max, b.last, b.last_observed_at_ms),
                    expected
                );
                Ok(())
            };
        let minute = RollupResolution::OneMinute;
        let five_minutes = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;

        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            // A newer, smaller value arrives before an older, larger one.
            rollups.record_sample(TelemetrySample::point("m", 119_999, 7))?;
            rollups.record_sample(TelemetrySample::point("m", 60_000, 100))?;
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            assert_bucket(&rollups, minute, 60_000, (2, 107, 7, 100, 7, 119_999))?;

            // Both spills are older than the durable observation and arrive in
            // reverse timestamp order. The second REFUSE also prevents replay
            // of the first spill until the next open.
            for (timestamp, value) in [(65_000, 200), (60_100, 300)] {
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }
            assert_bucket(&rollups, minute, 60_000, (2, 107, 7, 100, 7, 119_999))?;
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 2);
            assert_bucket(&rollups, minute, 60_000, (4, 607, 7, 300, 7, 119_999))?;
            assert_eq!(rollups.flush_pending()?, Default::default());

            // Late direct writes and ties must obey the same merge invariant.
            for (timestamp, value) in [(61_000, 400), (119_999, 8), (119_999, 1)] {
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
                assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            }
            assert_bucket(&rollups, minute, 60_000, (7, 1016, 1, 400, 8, 119_999))?;

            // Cross both the minute and five-minute boundaries. The winner
            // at each coarser tier must retain its unaligned observation time.
            for (timestamp, value) in [(179_999, 2), (120_000, 3), (359_999, 1), (300_000, 88)] {
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
            }
            let report = rollups.downsample_and_prune(360_000)?;
            assert_eq!((report.written_5m, report.written_1h), (2, 1));
            assert_bucket(&rollups, five_minutes, 0, (9, 1021, 1, 400, 2, 179_999))?;
            assert_bucket(&rollups, five_minutes, 300_000, (2, 89, 1, 88, 1, 359_999))?;
            assert_bucket(&rollups, hour, 0, (11, 1110, 1, 400, 1, 359_999))?;
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            assert_bucket(&rollups, minute, 60_000, (7, 1016, 1, 400, 8, 119_999))?;
            assert_bucket(&rollups, five_minutes, 0, (9, 1021, 1, 400, 2, 179_999))?;
            assert_bucket(&rollups, five_minutes, 300_000, (2, 89, 1, 88, 1, 359_999))?;
            assert_bucket(&rollups, hour, 0, (11, 1110, 1, 400, 1, 359_999))?;
        }
        Ok(())
    }

    fn assert_stats(
        rollups: &TelemetryRollupStore,
        resolution: RollupResolution,
        start: u64,
        expected: (u64, u64, u64, u64),
    ) -> Result<()> {
        let rows = rollups.query(resolution, Some("m"), start, start, 2)?;
        assert_eq!(rows.len(), 1);
        let b = &rows[0];
        assert_eq!((b.count, b.sum, b.min, b.max), expected);
        Ok(())
    }

    #[test]
    fn staggered_source_expiry_preserves_finalized_rollups_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let first_expiry = start + minute.ttl_ms();
        let five_expiry = start + five.ttl_ms();
        let hour_expiry = start + hour.ttl_ms();

        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            for (offset, value) in [
                (0, 1),
                (minute.bucket_ms(), 99),
                (4 * minute.bucket_ms(), 30),
                (five.bucket_ms(), 20),
                (11 * five.bucket_ms(), 40),
            ] {
                rollups.record_sample(TelemetrySample::point("m", start + offset, value))?;
            }
            rollups.downsample_and_prune(first_expiry - 1)?;
            assert_stats(&rollups, five, start, (3, 130, 1, 99))?;
            assert_stats(&rollups, hour, start, (5, 190, 1, 99))?;

            // A late observation is durable before the first prune. Refusal
            // of the aggregate write must not advance the frontier or delete
            // any children. The retry must finalize with this observation.
            rollups.record_sample(TelemetrySample::point(
                "m",
                start + 2 * minute.bucket_ms(),
                2,
            ))?;
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            assert_eq!(rollups.downsample_and_prune(first_expiry)?.pruned_1m, 0);
            assert_stats(&rollups, minute, start, (1, 1, 1, 1))?;
            assert_stats(&rollups, five, start, (3, 130, 1, 99))?;
            assert_eq!(rollups.downsample_and_prune(first_expiry)?.pruned_1m, 1);
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
            assert_stats(&rollups, hour, start, (6, 192, 1, 99))?;
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            // The earliest child (the minimum) is gone. A backwards clock
            // must not make this window mutable again.
            assert!(
                rollups
                    .query(minute, Some("m"), start, start, 2)?
                    .is_empty()
            );
            rollups.downsample_and_prune(first_expiry - 1)?;
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;

            // The next child is the maximum. Repeated aggregation before,
            // at, and after each TTL boundary must retain both extrema.
            for offset in [
                0,
                minute.bucket_ms() - 1,
                minute.bucket_ms(),
                2 * minute.bucket_ms(),
                4 * minute.bucket_ms(),
                4 * minute.bucket_ms() + 1,
            ] {
                rollups.downsample_and_prune(first_expiry + offset)?;
                assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
                assert_stats(&rollups, hour, start, (6, 192, 1, 99))?;
                let children =
                    rollups.query(minute, Some("m"), start, start + five.bucket_ms() - 1, 8)?;
                assert!(children.iter().all(|b| b.bucket_start_ms > start + offset));
            }
            // A different, still-retained window remains mutable even after
            // the first window has finalized.
            rollups.record_sample(TelemetrySample::point(
                "m",
                start + 6 * minute.bucket_ms(),
                80,
            ))?;
            rollups.downsample_and_prune(first_expiry + 4 * minute.bucket_ms() + 2)?;
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
            assert_stats(&rollups, five, start + five.bucket_ms(), (2, 100, 20, 80))?;
            assert_stats(&rollups, hour, start, (7, 272, 1, 99))?;

            // Repeat the same staggered-expiry failure path at 5m -> 1h.
            rollups.downsample_and_prune(five_expiry - 1)?;
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
            for offset in [
                0,
                five.bucket_ms() - 1,
                five.bucket_ms(),
                11 * five.bucket_ms(),
            ] {
                rollups.downsample_and_prune(five_expiry + offset)?;
                assert_stats(&rollups, hour, start, (7, 272, 1, 99))?;
                let children =
                    rollups.query(five, Some("m"), start, start + hour.bucket_ms() - 1, 16)?;
                assert!(children.iter().all(|b| b.bucket_start_ms > start + offset));
            }
            rollups.downsample_and_prune(hour_expiry - 1)?;
            assert_stats(&rollups, hour, start, (7, 272, 1, 99))?;
            assert_eq!(rollups.downsample_and_prune(hour_expiry)?.pruned_1h, 1);
            let snap = rollups.store().snapshot()?;
            for resolution in [minute, five, hour] {
                assert!(rollups.query(resolution, None, 0, u64::MAX, 1)?.is_empty());
                let residual = snap.scan_prefix(resolution.prefix(), None, 1)?;
                assert!(residual.entries.is_empty());
                assert!(residual.next_cursor.is_none());
            }
            for prefix in [PRUNED_5M_PREFIX, PRUNED_1H_PREFIX] {
                let residual = snap.scan_prefix(prefix, None, 1)?;
                assert!(residual.entries.is_empty());
                assert!(residual.next_cursor.is_none());
            }
        }
        Ok(())
    }

    /// Seed exactly what the pre-accounting writer persisted: ordinary
    /// aggregate and surviving child rows, with no pruned-base metadata.
    fn seed_pre_accounting(
        rollups: &TelemetryRollupStore,
        source: RollupResolution,
        target: RollupResolution,
        start: u64,
    ) -> Result<()> {
        rollups.store().transaction(|tx| {
            for (metric, historical, surviving) in [("m", 100, Some(5)), ("sparse", 99, None)] {
                let old = TelemetrySample::point(metric, start, historical);
                let mut parent = super::RollupBucket::from_sample(target, &old);
                if let Some(value) = surviving {
                    let sample =
                        TelemetrySample::point(metric, start + 2 * source.bucket_ms(), value);
                    let child = super::RollupBucket::from_sample(source, &sample);
                    parent.merge(&child);
                    tx.put(
                        &super::encode_rollup_key(source, child.bucket_start_ms, metric),
                        &super::encode_bucket(&child)?,
                    )?;
                }
                tx.put(
                    &super::encode_rollup_key(target, start, metric),
                    &super::encode_bucket(&parent)?,
                )?;
            }
            Ok(())
        })?;
        let snap = rollups.store().snapshot()?;
        for prefix in [PRUNED_5M_PREFIX, PRUNED_1H_PREFIX] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        Ok(())
    }

    fn verify_pre_accounting_transition(
        source: RollupResolution,
        target: RollupResolution,
    ) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        let start = target.bucket_ms();
        let expiry = start + source.ttl_ms();
        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            seed_pre_accounting(&rollups, source, target, start)?;
        }
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);

            // Replay changes an already-aggregated, surviving child. The
            // direct write creates a new child, including a sparse window
            // where none of the old parent's children are still present.
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point(
                "m",
                start + 2 * source.bucket_ms() + 1,
                1,
            ))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            for metric in ["m", "sparse"] {
                rollups.record_sample(TelemetrySample::point(
                    metric,
                    start + source.bucket_ms(),
                    20,
                ))?;
            }
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 3);
        }

        // Reopen between merging the delayed samples and downsampling. Any
        // baseline needed before a child mutation must already be durable.
        // Subsequent aggregation and pruning must not count old children twice.
        let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        for now in [
            expiry,
            expiry + source.bucket_ms(),
            expiry + 2 * source.bucket_ms(),
        ] {
            rollups.downsample_and_prune(now)?;
            assert_stats(&rollups, target, start, (4, 126, 1, 100))?;
            let rows = rollups.query(target, Some("m"), start, start, 2)?;
            assert_eq!(
                (rows[0].last, rows[0].last_observed_at_ms),
                (1, start + 2 * source.bucket_ms() + 1)
            );
            let rows = rollups.query(target, Some("sparse"), start, start, 2)?;
            assert_eq!(rows.len(), 1);
            assert_eq!(
                (rows[0].count, rows[0].sum, rows[0].min, rows[0].max),
                (2, 119, 20, 99)
            );
            assert_eq!(
                (rows[0].last, rows[0].last_observed_at_ms),
                (20, start + source.bucket_ms())
            );
        }

        rollups.downsample_and_prune(start + target.ttl_ms() + target.bucket_ms())?;
        let snap = rollups.store().snapshot()?;
        for prefix in [
            source.prefix(),
            target.prefix(),
            if target == RollupResolution::FiveMinutes {
                PRUNED_5M_PREFIX
            } else {
                PRUNED_1H_PREFIX
            },
        ] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        Ok(())
    }

    #[test]
    fn pre_accounting_five_minute_parent_preserves_sparse_and_surviving_children() -> Result<()> {
        verify_pre_accounting_transition(RollupResolution::OneMinute, RollupResolution::FiveMinutes)
    }

    #[test]
    fn pre_accounting_hourly_parent_preserves_sparse_and_surviving_children() -> Result<()> {
        verify_pre_accounting_transition(RollupResolution::FiveMinutes, RollupResolution::OneHour)
    }

    #[test]
    fn pre_accounting_nested_parents_advance_under_low_write_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("rollup.img"),
            64 << 20,
            volume::Limits {
                max_write_operations: 21,
                ..volume::Limits::default()
            },
        )?;
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        assert_eq!(rollups.flush_pending()?, Default::default());

        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let surviving_1m =
            super::RollupBucket::from_sample(minute, &TelemetrySample::point("m", start, 5));
        let mut parent_5m =
            super::RollupBucket::from_sample(five, &TelemetrySample::point("m", start, 100));
        parent_5m.merge(&surviving_1m);
        let mut parent_1h =
            super::RollupBucket::from_sample(hour, &TelemetrySample::point("m", start, 200));
        parent_1h.merge(&parent_5m);

        rollups.store().transaction(|tx| {
            tx.put(
                &super::encode_rollup_key(minute, start, "m"),
                &super::encode_bucket(&surviving_1m)?,
            )?;
            tx.put(
                &super::encode_rollup_key(five, start, "m"),
                &super::encode_bucket(&parent_5m)?,
            )?;
            tx.put(
                &super::encode_rollup_key(hour, start, "m"),
                &super::encode_bucket(&parent_1h)?,
            )?;
            Ok(())
        })?;
        let snap = rollups.store().snapshot()?;
        for prefix in [PRUNED_5M_PREFIX, PRUNED_1H_PREFIX] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        drop(snap);

        // Both pre-accounting parents (5m and 1h) lack accounting bases in the
        // same window, yet max_write_operations = 21 (< old 24-op combined cost)
        // must stage bases and advance through pruning without rewriting
        // already-matching historical parents.
        let report = rollups.downsample_and_prune(start + minute.ttl_ms())?;
        assert_eq!(
            (report.written_5m, report.written_1h, report.pruned_1m),
            (0, 0, 1)
        );
        assert_stats(&rollups, five, start, (2, 105, 5, 100))?;
        assert_stats(&rollups, hour, start, (3, 305, 5, 200))?;

        let report = rollups.downsample_and_prune(start + five.ttl_ms())?;
        assert_eq!((report.written_1h, report.pruned_5m), (0, 1));
        assert_stats(&rollups, hour, start, (3, 305, 5, 200))?;

        let report = rollups.downsample_and_prune(start + hour.ttl_ms())?;
        assert_eq!(report.pruned_1h, 1);
        let snap = rollups.store().snapshot()?;
        for prefix in [
            minute.prefix(),
            five.prefix(),
            hour.prefix(),
            PRUNED_5M_PREFIX,
            PRUNED_1H_PREFIX,
        ] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }

        Ok(())
    }

    fn limited_harness(
        limits: volume::Limits,
    ) -> Result<(tempfile::TempDir, TelemetryRollupStore)> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
        }
        let pool = Pool::open(std::slice::from_ref(&img), limits)?;
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        Ok((dir, TelemetryRollupStore::new(pool.raw_store(), ring)))
    }

    #[test]
    fn affordable_direct_write_persists_below_worst_case_replay_budget() -> Result<()> {
        // A fresh minute merge charges four operations (base get, parent get,
        // minute get/put); replay would add checkpoint get/put on top.
        let (_dir, rollups) = limited_harness(volume::Limits {
            max_write_operations: 5,
            ..volume::Limits::default()
        })?;
        assert_eq!(rollups.merge_batch_limit(false), 1);
        for (round, timestamp) in [60_000, 120_000].into_iter().enumerate() {
            rollups.record_sample(TelemetrySample::point("m", timestamp, 10))?;
            let report = rollups.flush_pending()?;
            assert_eq!(
                (report.flushed_to_store, report.spilled_to_ring),
                (1, 0),
                "round {round}"
            );
        }
        assert_eq!(rollups.flush_pending()?, Default::default());
        assert_eq!(rollup_totals(&rollups)?, (2, 20));
        Ok(())
    }

    #[test]
    fn ambiguous_baseline_staging_spills_and_replays_sample_exactly_once() -> Result<()> {
        let five = RollupResolution::FiveMinutes;
        let start = five.bucket_ms();
        for fault in [COMMIT_THEN_UNKNOWN, COMMIT_THEN_IO, ABORT_THEN_UNKNOWN] {
            let (_dir, rollups) = limited_harness(volume::Limits::default())?;
            seed_pre_accounting(&rollups, RollupResolution::OneMinute, five, start)?;
            // The next transaction is the standalone baseline staging write.
            rollups.test_fault.store(fault, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", start + 60_000, 20))?;
            let first = rollups.flush_pending()?;
            assert_eq!(
                (
                    first.flushed_to_store,
                    first.spilled_to_ring,
                    first.dropped_indeterminate
                ),
                (0, 1, 0),
                "fault {fault}"
            );
            let replay = rollups.flush_pending()?;
            assert_eq!(
                (replay.flushed_to_store, replay.dropped_indeterminate),
                (1, 0)
            );
            assert_eq!(rollups.flush_pending()?, Default::default());
            let rows = rollups.query(
                RollupResolution::OneMinute,
                Some("m"),
                start,
                start + five.bucket_ms() - 1,
                8,
            )?;
            // Seeded surviving child (5) plus the replayed sample (20).
            let totals: (u64, u64) = rows
                .iter()
                .fold((0, 0), |acc, b| (acc.0 + b.count, acc.1 + b.sum));
            assert_eq!(totals, (2, 25), "fault {fault}");
            // Downsampling counts the seeded historical observation once.
            rollups.downsample_and_prune(start + 2 * five.bucket_ms())?;
            assert_stats(&rollups, five, start, (3, 125, 5, 100))?;
        }
        Ok(())
    }

    #[test]
    fn aggregation_stages_within_the_scanning_read_view() -> Result<()> {
        let (_dir, rollups) = limited_harness(volume::Limits {
            max_read_views: 1,
            ..volume::Limits::default()
        })?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let start = RollupResolution::OneHour.bucket_ms();
        // A full batch of one completed window, then a child in the next one,
        // so recomputation (and staging) runs while the scan is still open.
        let metrics = 16; // The per-transaction batch cap.
        for index in 0..metrics {
            rollups.record_sample(TelemetrySample::point(format!("m{index:02}"), start, 1))?;
        }
        rollups.record_sample(TelemetrySample::point("next", start + five.bucket_ms(), 2))?;
        let now = start + 2 * five.bucket_ms();
        let first = rollups.downsample_and_prune(now)?;
        assert_eq!(first.written_5m, metrics + 1);
        assert_eq!(first.written_1h, metrics + 1);
        // Sealed windows with no new mutations must not be rewritten on repeat ticks.
        let second = rollups.downsample_and_prune(now)?;
        assert_eq!((second.written_5m, second.written_1h), (0, 0));
        let report = rollups.downsample_and_prune(start + minute.ttl_ms() + five.bucket_ms())?;
        assert_eq!(report.pruned_1m, metrics + 1);
        let rows = rollups.query(five, None, start, start + five.bucket_ms(), 64)?;
        assert_eq!(rows.len(), metrics + 1);
        Ok(())
    }

    #[test]
    fn initialized_five_minute_prune_fits_its_actual_nineteen_operations() -> Result<()> {
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        {
            // Initialize parents, their bases and 1m expiry under default limits.
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            for (offset, value) in [(0, 1), (five.bucket_ms(), 9)] {
                rollups.record_sample(TelemetrySample::point("m", start + offset, value))?;
            }
            rollups.downsample_and_prune(start + 2 * five.bucket_ms())?;
            let report =
                rollups.downsample_and_prune(start + minute.ttl_ms() + hour.bucket_ms())?;
            assert_eq!(report.pruned_1m, 2);
        }
        // Worst-case 5m prune is 20 operations; this initialized one needs 19:
        // source get/delete, own base get/delete, upper base get, folded base
        // put, 12 child gets and the parent put.
        let pool = Pool::open(
            std::slice::from_ref(&img),
            volume::Limits {
                max_write_operations: 19,
                ..volume::Limits::default()
            },
        )?;
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        let first_expiry = start + five.ttl_ms();
        let report = rollups.downsample_and_prune(first_expiry)?;
        assert_eq!(report.pruned_5m, 1);
        assert_stats(&rollups, hour, start, (2, 10, 1, 9))?;
        let report = rollups.downsample_and_prune(first_expiry + five.bucket_ms())?;
        assert_eq!(report.pruned_5m, 1);
        assert_stats(&rollups, hour, start, (2, 10, 1, 9))?;
        assert_eq!(
            rollups
                .downsample_and_prune(first_expiry + 2 * five.bucket_ms())?
                .pruned_5m,
            0
        );
        assert_eq!(
            rollups
                .downsample_and_prune(start + hour.ttl_ms() + hour.bucket_ms())?
                .pruned_1h,
            1
        );
        let snap = rollups.store().snapshot()?;
        for prefix in [
            five.prefix(),
            hour.prefix(),
            PRUNED_5M_PREFIX,
            PRUNED_1H_PREFIX,
        ] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        Ok(())
    }

    #[test]
    fn low_budget_batches_make_progress_at_both_prune_tiers() -> Result<()> {
        // Exercise operation and logical-byte limits separately. Use maximum
        // metric lengths so per-item key and encoded-value costs matter.
        for (max_write_operations, max_write_bytes) in
            [(128, 1 << 20), (36, 1 << 20), (512, 32 << 10)]
        {
            let dir = tempfile::tempdir()?;
            let pool = Pool::create_image(
                dir.path().join("rollup.img"),
                64 << 20,
                volume::Limits {
                    max_write_operations,
                    max_write_bytes,
                    ..volume::Limits::default()
                },
            )?;
            let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            let minute = RollupResolution::OneMinute;
            let five = RollupResolution::FiveMinutes;
            let hour = RollupResolution::OneHour;
            let start = hour.bucket_ms();
            let metrics = 20;
            for index in 0..metrics {
                let metric = format!("{index:0128}");
                for (offset, value) in [(0, 1), (minute.bucket_ms(), 99), (five.bucket_ms(), 5)] {
                    rollups.record_sample(TelemetrySample::point(
                        &metric,
                        start + offset,
                        value,
                    ))?;
                }
            }
            let report = rollups.downsample_and_prune(start + minute.ttl_ms())?;
            assert_eq!(
                (
                    report.flushed_1m,
                    report.written_5m,
                    report.written_1h,
                    report.pruned_1m
                ),
                (3 * metrics, 2 * metrics, metrics, metrics)
            );
            let report =
                rollups.downsample_and_prune(start + minute.ttl_ms() + five.bucket_ms())?;
            assert_eq!(report.pruned_1m, 2 * metrics);
            let report = rollups.downsample_and_prune(start + five.ttl_ms())?;
            assert_eq!((report.written_1h, report.pruned_5m), (0, metrics));
            let report = rollups.downsample_and_prune(start + five.ttl_ms() + five.bucket_ms())?;
            assert_eq!(report.pruned_5m, metrics);
            let rows = rollups.query(hour, None, start, start, metrics + 1)?;
            assert_eq!(rows.len(), metrics);
            for row in rows {
                assert_eq!((row.count, row.sum, row.min, row.max), (3, 105, 1, 99));
            }
            assert_eq!(
                rollups
                    .downsample_and_prune(start + hour.ttl_ms())?
                    .pruned_1h,
                metrics
            );
            let snap = rollups.store().snapshot()?;
            for prefix in [
                minute.prefix(),
                five.prefix(),
                hour.prefix(),
                PRUNED_5M_PREFIX,
                PRUNED_1H_PREFIX,
            ] {
                let page = snap.scan_prefix(prefix, None, 1)?;
                assert!(page.entries.is_empty());
                assert!(page.next_cursor.is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn largest_timestamp_downsamples_without_wrapping_slots() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        // Keep an unrelated row near zero: overflow must not read it as a
        // child of the final representable window.
        rollups.record_sample(TelemetrySample::point("m", 0, 100))?;
        rollups.record_sample(TelemetrySample::point("m", u64::MAX, 7))?;
        for now in [u64::MAX - 1, u64::MAX] {
            rollups.downsample_and_prune(now)?;
            for resolution in [
                RollupResolution::OneMinute,
                RollupResolution::FiveMinutes,
                RollupResolution::OneHour,
            ] {
                let start = resolution.align_ts(u64::MAX);
                assert_stats(&rollups, resolution, start, (1, 7, 7, 7))?;
                let rows = rollups.query(resolution, Some("m"), start, u64::MAX, 2)?;
                assert_eq!(rows[0].last_observed_at_ms, u64::MAX);
            }
        }
        Ok(())
    }

    #[test]
    fn first_pass_finalizes_retained_children_before_pruning() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let expiry = start + minute.ttl_ms();
        rollups.record_sample(TelemetrySample::point("m", start, 1))?;
        rollups.record_sample(TelemetrySample::point("m", start + minute.bucket_ms(), 99))?;

        // Even at the first child's TTL boundary, both rows are still on
        // disk. A missing destination must be built before either is pruned,
        // and the pruned child must remain folded on subsequent passes.
        assert_eq!(rollups.downsample_and_prune(expiry)?.pruned_1m, 1);
        assert_stats(&rollups, five, start, (2, 100, 1, 99))?;
        assert_stats(&rollups, hour, start, (2, 100, 1, 99))?;

        rollups.downsample_and_prune(expiry + 1)?;
        assert_stats(&rollups, five, start, (2, 100, 1, 99))?;
        assert_stats(&rollups, hour, start, (2, 100, 1, 99))?;
        Ok(())
    }

    #[test]
    fn delayed_writes_and_ring_replay_populate_absent_and_sparse_windows_after_boundary()
    -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let boundary = start + minute.ttl_ms();

        // Seed a sparse window for "sparse" (only minute 2) and an existing
        // partially-pruned window for "partial" (minute 0 + minute 2).
        // Metric "absent_direct" and "absent_replay" have no samples yet.
        rollups.record_sample(TelemetrySample::point(
            "sparse",
            start + 2 * minute.bucket_ms(),
            50,
        ))?;
        rollups.record_sample(TelemetrySample::point("partial", start, 1))?;
        rollups.record_sample(TelemetrySample::point(
            "partial",
            start + 2 * minute.bucket_ms(),
            99,
        ))?;
        assert_eq!(rollups.downsample_and_prune(boundary)?.pruned_1m, 1);

        // After the window start has crossed the 1m TTL boundary, deliver
        // delayed unexpired children via both direct flush and ring replay.
        rollups.record_sample(TelemetrySample::point(
            "absent_direct",
            start + minute.bucket_ms(),
            10,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "sparse",
            start + minute.bucket_ms(),
            20,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "partial",
            start + 3 * minute.bucket_ms(),
            40,
        ))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 3);

        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        rollups.record_sample(TelemetrySample::point(
            "absent_replay",
            start + minute.bucket_ms(),
            15,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "sparse",
            start + 3 * minute.bucket_ms(),
            80,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "partial",
            start + 4 * minute.bucket_ms(),
            60,
        ))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 3);

        rollups.downsample_and_prune(boundary + 1)?;
        for (metric, expected) in [
            ("absent_direct", (1, 10, 10, 10)),
            ("absent_replay", (1, 15, 15, 15)),
            ("sparse", (3, 150, 20, 80)),
            ("partial", (4, 200, 1, 99)),
        ] {
            for resolution in [five, hour] {
                let rows = rollups.query(resolution, Some(metric), start, start, 2)?;
                assert_eq!(rows.len(), 1, "missing {resolution:?} bucket for {metric}");
                let b = &rows[0];
                assert_eq!((b.count, b.sum, b.min, b.max), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn replay_backlog_exceeding_one_page_and_spill_backpressure_preserve_all_children() -> Result<()>
    {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let boundary = start + minute.ttl_ms();

        // Seed minute 0 durably in the Store, then spill > RING_REPLAY_SCAN_LIMIT
        // records so a valid unexpired minute-1 child for the same window sits
        // past the first replay page.
        rollups.record_sample(TelemetrySample::point("m", start, 1))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);

        let filler_count = super::RING_REPLAY_SCAN_LIMIT + 4;
        for i in 0..filler_count {
            let metric = format!("filler-{i}");
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point(&metric, start + five.bucket_ms(), 1))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        }
        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        rollups.record_sample(TelemetrySample::point("m", start + minute.bucket_ms(), 99))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);

        // Pass 1 at the first child's expiry replays only the first page (256)
        // and prunes minute 0; minute 1 for "m" is still waiting in the ring.
        let pass1 = rollups.downsample_and_prune(boundary)?;
        assert_eq!(pass1.flushed_1m, super::RING_REPLAY_SCAN_LIMIT);
        assert_eq!(pass1.pruned_1m, 1);
        assert_stats(&rollups, five, start, (1, 1, 1, 1))?;

        // Pass 2 replays the remaining backlog, plus a pending bucket that hits
        // backpressure and spills on pass 2 before replaying on pass 3.
        rollups.record_sample(TelemetrySample::point(
            "m",
            start + 2 * minute.bucket_ms(),
            50,
        ))?;
        let pass2 = rollups.downsample_and_prune(boundary + 1)?;
        assert!(pass2.flushed_1m >= 5);
        assert_stats(&rollups, five, start, (3, 150, 1, 99))?;
        assert_stats(&rollups, hour, start, (3, 150, 1, 99))?;

        // Transient refusal on a pending minute-3 sample at pass 3 spills it
        // while minute 1 expires; pass 4 replays and incorporates it cleanly.
        rollups.record_sample(TelemetrySample::point(
            "m",
            start + 3 * minute.bucket_ms(),
            25,
        ))?;
        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        let pass3 = rollups.downsample_and_prune(boundary + minute.bucket_ms())?;
        assert_eq!(pass3.spilled_to_ring, 1);
        assert_eq!(pass3.pruned_1m, 1);

        let pass4 = rollups.downsample_and_prune(boundary + minute.bucket_ms() + 1)?;
        assert_eq!(pass4.flushed_1m, 1);
        assert_stats(&rollups, five, start, (4, 175, 1, 99))?;
        assert_stats(&rollups, hour, start, (4, 175, 1, 99))?;
        Ok(())
    }

    #[test]
    fn concurrent_write_overlapping_prune_is_incorporated_without_double_counting() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let boundary = start + minute.ttl_ms();

        rollups.record_sample(TelemetrySample::point("m", start, 1))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);

        // Deterministically overlap a concurrent flush from a second handle
        // AFTER aggregate_resolution has snapshotted and written, and right
        // BEFORE prune_resolution deletes expired 1m rows. Include both an
        // expired minute-0 contribution and an unexpired minute-1 contribution.
        let writer =
            TelemetryRollupStore::new(Arc::clone(rollups.store()), Arc::clone(rollups.ring()));
        *rollups.test_before_prune.lock() = Some(Box::new(move || {
            writer
                .record_sample(TelemetrySample::point("m", start + 500, 19))
                .unwrap();
            writer
                .record_sample(TelemetrySample::point("m", start + minute.bucket_ms(), 80))
                .unwrap();
            assert_eq!(writer.flush_pending().unwrap().flushed_to_store, 2);
        }));

        let first = rollups.downsample_and_prune(boundary)?;
        assert_eq!(first.pruned_1m, 1);
        // Pruning atomically folded the latest minute-0 row (1 + 19) into
        // pruned/5m and recomputed 5m with live minute-1 (80).
        assert_stats(&rollups, five, start, (3, 100, 1, 80))?;

        // Next pass propagates the updated 5m bucket to 1h without
        // double-counting either the pruned minute-0 or live minute-1 rows.
        rollups.downsample_and_prune(boundary + 1)?;
        assert_stats(&rollups, five, start, (3, 100, 1, 80))?;
        assert_stats(&rollups, hour, start, (3, 100, 1, 80))?;
        Ok(())
    }

    #[test]
    fn finalization_stream_keeps_metric_groups_across_write_batches() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let metrics = rollups.merge_batch_limit(false) + 1;
        for index in 0..metrics {
            let metric = format!("batch-{index}");
            for (offset, value) in [(0, 1), (minute.bucket_ms(), 99), (five.bucket_ms(), 5)] {
                rollups.record_sample(TelemetrySample::point(&metric, start + offset, value))?;
            }
        }

        let first_expiry = start + minute.ttl_ms();
        let report = rollups.downsample_and_prune(first_expiry)?;
        assert_eq!(
            (report.written_5m, report.written_1h, report.pruned_1m),
            (2 * metrics, metrics, metrics)
        );
        rollups.downsample_and_prune(first_expiry + minute.bucket_ms())?;
        for (resolution, timestamp, expected) in [
            (five, start, (2, 100, 1, 99)),
            (five, start + five.bucket_ms(), (1, 5, 5, 5)),
            (hour, start, (3, 105, 1, 99)),
        ] {
            let rows = rollups.query(resolution, None, timestamp, timestamp, metrics + 1)?;
            assert_eq!(rows.len(), metrics);
            for row in rows {
                assert_eq!((row.count, row.sum, row.min, row.max), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn corrupt_ring_envelopes_are_counted_without_dropping_valid_spilled_buckets() -> Result<()> {
        let (_dir, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        let spilled = rollups.flush_pending()?;
        assert_eq!(spilled.spilled_to_ring, 1);

        // Append a corrupt ring payload and an unknown-kind envelope alongside the valid spilled bucket.
        rollups
            .ring()
            .try_append(61_000, b"not-a-valid-tre1-envelope")?;
        let bad_kind = super::encode_ring_envelope(&super::RingRollupEnvelope {
            kind: 99,
            bucket: super::RollupBucket::from_sample(
                RollupResolution::OneMinute,
                &TelemetrySample::point("m", 60_000, 5),
            ),
        })?;
        rollups.ring().try_append(62_000, &bad_kind)?;

        let replay = rollups.flush_pending()?;
        assert_eq!(replay.flushed_to_store, 1);
        assert_eq!(replay.corrupt_ring_envelopes, 2);
        assert_eq!(rollups.corrupt_ring_envelopes(), 2);
        assert_eq!(rollup_count(&rollups)?, 1);

        // Subsequent flush does not double-count already scanned ring entries.
        assert_eq!(rollups.flush_pending()?, Default::default());
        assert_eq!(rollups.corrupt_ring_envelopes(), 2);
        Ok(())
    }

    #[test]
    fn reopen_preserves_exact_totals_without_replaying_committed_ring_records() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");

        // Phase 1: spill two samples, flush them durably, then close both Pool and ring.
        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
            rollups.record_sample(TelemetrySample::point("m", 65_000, 15))?;
            let spilled = rollups.flush_pending()?;
            assert_eq!((spilled.flushed_to_store, spilled.spilled_to_ring), (0, 1));

            let replayed = rollups.flush_pending()?;
            assert_eq!(
                (replayed.flushed_to_store, replayed.spilled_to_ring),
                (1, 0)
            );
            assert_eq!(rollup_totals(&rollups)?, (2, 25));
        }

        // Phase 2: reopen from disk; committed ring records must not replay again.
        // Also spill a new sample without flushing before a second reopen.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            assert_eq!(rollup_totals(&rollups)?, (2, 25));

            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 70_000, 30))?;
            let spilled = rollups.flush_pending()?;
            assert_eq!(spilled.spilled_to_ring, 1);
        }

        // Phase 3: reopen again; only the uncommitted ring record replays, and a second
        // reopen observes zero replay and exact cumulative totals.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            let replayed = rollups.flush_pending()?;
            assert_eq!(
                (replayed.flushed_to_store, replayed.spilled_to_ring),
                (1, 0)
            );
            assert_eq!(rollup_totals(&rollups)?, (3, 55));
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            assert_eq!(rollup_totals(&rollups)?, (3, 55));
        }
        Ok(())
    }

    #[test]
    fn recovered_or_recreated_ring_replays_new_samples_exactly_once() -> Result<()> {
        for recreate in [false, true] {
            let dir = tempfile::tempdir()?;
            let img = dir.path().join("rollup.img");
            let ring_dir = dir.path().join("ring");
            let (ring_path, identity, prefix_len) = {
                let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
                let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
                let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
                let prefix_len = ring.file_len()?;
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 65_000, 15))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
                assert_eq!(rollups.flush_pending()?.flushed_to_store, 2);
                assert_eq!(rollup_totals(&rollups)?, (2, 25));
                assert_eq!(rollups.load_replay_checkpoint()?.unwrap().seq, 2);
                (ring.path().to_path_buf(), ring.identity(), prefix_len)
            };

            // Preserve the Store's checkpoint but lose either the whole ring
            // or only the committed tail, leaving record 1 and its header.
            if recreate {
                std::fs::remove_file(&ring_path)?;
            } else {
                let file = std::fs::OpenOptions::new().write(true).open(&ring_path)?;
                file.set_len(prefix_len)?;
                file.sync_all()?;
            }

            {
                let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
                let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
                let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
                if recreate {
                    assert_ne!(ring.identity(), identity);
                    assert_eq!(ring.next_seq()?, 1);
                } else {
                    assert_eq!(ring.identity(), identity);
                    assert_eq!(ring.next_seq()?, 3);
                    assert_eq!(ring.read_recent(10)?.len(), 1);
                }
                assert_eq!(rollups.flush_pending()?, Default::default());
                assert_eq!(rollup_totals(&rollups)?, (2, 25));
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 70_000, 30))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }

            // Reopen before replay to exercise both independently durable
            // files, including the new identity's lower sequence number.
            for expected_replayed in [1, 0] {
                let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
                let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
                let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
                assert_eq!(rollups.flush_pending()?.flushed_to_store, expected_replayed);
                assert_eq!(rollup_totals(&rollups)?, (3, 55));
                let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
                assert_eq!(checkpoint.ring_identity, ring.identity());
                assert_eq!(checkpoint.seq, if recreate { 1 } else { 3 });
            }
        }
        Ok(())
    }

    #[test]
    fn interrupted_ring_reservation_preserves_checkpoint_and_replay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        let identity = {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
            for (timestamp, value) in [(60_000, 10), (65_000, 15)] {
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 2);
            assert_eq!(rollup_totals(&rollups)?, (2, 25));
            let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
            assert_eq!(checkpoint.ring_identity, ring.identity());
            assert_eq!(checkpoint.seq, 2);

            // One durable record remains uncheckpointed. Interrupt the next
            // reservation before any of its record bytes can be written.
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 70_000, 30))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            assert_eq!(ring.next_seq()?, 4);
            ring.interrupt_reservation_for_test()?;
            ring.identity()
        };

        {
            // The same open path is used at agent startup. Neither the
            // incarnation nor the checkpoint may be reset after a torn slot.
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq()?, 4);
            assert_eq!(ring.read_recent(10)?.len(), 3);
            let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
            assert_eq!(checkpoint.ring_identity, identity);
            assert_eq!(checkpoint.seq, 2);
            assert_eq!(rollup_totals(&rollups)?, (2, 25));
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            assert_eq!(rollup_totals(&rollups)?, (3, 55));
            assert_eq!(rollups.flush_pending()?, Default::default());

            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 75_000, 40))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            assert_eq!(ring.next_seq()?, 5);
        }

        for expected_replayed in [1, 0] {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq()?, 5);
            assert_eq!(rollups.flush_pending()?.flushed_to_store, expected_replayed);
            assert_eq!(rollup_totals(&rollups)?, (4, 95));
            let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
            assert_eq!(checkpoint.ring_identity, identity);
            assert_eq!(checkpoint.seq, 4);
        }
        Ok(())
    }

    #[test]
    fn concurrent_flushes_preserve_exact_totals_across_shared_and_distinct_handles() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let rollups = Arc::new(rollups);

        // 1) Concurrent flushes on a single shared TelemetryRollupStore handle.
        for round in 0u64..4 {
            for i in 1u64..=4 {
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 60_000, round * 10 + i))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }
            let workers = 6usize;
            let barrier = Arc::new(std::sync::Barrier::new(workers));
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let r = Arc::clone(&rollups);
                    let b = Arc::clone(&barrier);
                    scope.spawn(move || {
                        b.wait();
                        r.flush_pending().unwrap();
                    });
                }
            });
            // Drain any transient backpressure left from contention.
            let _ = rollups.flush_pending()?;
        }
        let expected_count_1 = 16u64;
        let expected_sum_1: u64 = (0u64..4)
            .flat_map(|r| (1u64..=4).map(move |i| r * 10 + i))
            .sum();
        assert_eq!(rollup_totals(&rollups)?, (expected_count_1, expected_sum_1));

        // 2) Concurrent flushes across distinct TelemetryRollupStore handles sharing
        //    the same Store and TelemetryRingBuffer.
        let other = Arc::new(TelemetryRollupStore::new(
            Arc::clone(rollups.store()),
            Arc::clone(rollups.ring()),
        ));
        for v in [100u64, 200, 300, 400] {
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 60_000, v))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        }
        let barrier = Arc::new(std::sync::Barrier::new(4));
        std::thread::scope(|scope| {
            for handle in [
                Arc::clone(&rollups),
                Arc::clone(&other),
                Arc::clone(&rollups),
                Arc::clone(&other),
            ] {
                let b = Arc::clone(&barrier);
                scope.spawn(move || {
                    b.wait();
                    handle.flush_pending().unwrap();
                });
            }
        });
        let _ = rollups.flush_pending()?;
        assert_eq!(
            rollup_totals(&rollups)?,
            (expected_count_1 + 4, expected_sum_1 + 1000)
        );
        Ok(())
    }

    #[test]
    fn unknown_commit_recovery_preserves_exact_totals_for_ring_replay() -> Result<()> {
        for fault in [COMMIT_THEN_UNKNOWN, COMMIT_THEN_IO, ABORT_THEN_UNKNOWN] {
            let (_dir, rollups) = harness(REFUSE)?;
            rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);

            // Inject the ambiguous commit fault on replay while also holding a new pending sample.
            rollups.record_sample(TelemetrySample::point("m", 65_000, 25))?;
            rollups.test_fault.store(fault, Ordering::SeqCst);
            let disrupted = rollups.flush_pending()?;
            assert_eq!(disrupted.flushed_to_store, 0);
            assert_eq!(disrupted.spilled_to_ring, 1);

            // Recovery flush must replay uncommitted records and skip committed ones.
            let recovery = rollups.flush_pending()?;
            let expected_recovered = if fault == ABORT_THEN_UNKNOWN { 2 } else { 1 };
            assert_eq!(recovery.flushed_to_store, expected_recovered);
            assert_eq!(rollup_totals(&rollups)?, (2, 35));

            // Subsequent flush and fresh handle over the same store/ring must be no-ops.
            assert_eq!(rollups.flush_pending()?, Default::default());
            let reopened =
                TelemetryRollupStore::new(Arc::clone(rollups.store()), Arc::clone(rollups.ring()));
            assert_eq!(reopened.flush_pending()?, Default::default());
            assert_eq!(rollup_totals(&reopened)?, (2, 35));
        }
        Ok(())
    }

    #[test]
    fn backpressure_during_ring_replay_does_not_respill_or_double_count() -> Result<()> {
        let (_dir, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        assert_eq!(rollups.ring().read_recent(10)?.len(), 1);

        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        let refused = rollups.flush_pending()?;
        assert_eq!(refused, Default::default());
        assert_eq!(rollups.ring().read_recent(10)?.len(), 1);
        assert_eq!(rollup_totals(&rollups)?, (0, 0));

        let replayed = rollups.flush_pending()?;
        assert_eq!(replayed.flushed_to_store, 1);
        assert_eq!(rollup_totals(&rollups)?, (1, 10));
        assert_eq!(rollups.flush_pending()?, Default::default());
        Ok(())
    }

    #[test]
    fn corrupt_replay_checkpoint_fails_closed() -> Result<()> {
        use crate::telemetry_rollup::types::MAX_PENDING_BUCKETS;

        let (_dir, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        rollups
            .store()
            .transaction(|tx| tx.put(super::RING_REPLAY_CHECKPOINT_KEY, b"bad"))?;
        assert!(matches!(rollups.flush_pending(), Err(Error::Corruption(_))));

        for i in 0..MAX_PENDING_BUCKETS - 1 {
            rollups.record_sample(TelemetrySample::point("m", 120_000 + i as u64 * 60_000, 1))?;
        }
        let limit_sample =
            TelemetrySample::point("m", 120_000 + (MAX_PENDING_BUCKETS - 1) as u64 * 60_000, 1);
        assert!(matches!(
            rollups.record_sample(limit_sample.clone()),
            Err(Error::Corruption(_))
        ));
        assert_eq!(rollups.pending.lock().len(), MAX_PENDING_BUCKETS);

        for i in 0..32 {
            let new_sample =
                TelemetrySample::point("m", 120_000 + (MAX_PENDING_BUCKETS + i) as u64 * 60_000, 1);
            assert!(matches!(
                rollups.record_sample(new_sample),
                Err(Error::Corruption(_))
            ));
            assert!(matches!(
                rollups.record_sample(limit_sample.clone()),
                Err(Error::Corruption(_))
            ));
            assert!(matches!(rollups.flush_pending(), Err(Error::Corruption(_))));
            assert_eq!(rollups.pending.lock().len(), MAX_PENDING_BUCKETS);
        }
        let snap = rollups.store().snapshot()?;
        assert_eq!(
            snap.get_with(
                super::RING_REPLAY_CHECKPOINT_KEY,
                |bytes| Ok(bytes.to_vec())
            )?,
            Some(b"bad".to_vec())
        );
        assert_eq!(rollups.ring().read_recent(10)?.len(), 1);
        assert_eq!(rollup_totals(&rollups)?, (0, 0));
        Ok(())
    }

    #[test]
    fn replay_checkpoint_codec_contract() {
        model::binary::contract::assert_codec_contract(
            &super::ReplayCheckpoint {
                ring_identity: [42; 16],
                seq: 123,
            },
            |checkpoint| Ok(super::encode_replay_checkpoint(checkpoint)),
            super::decode_replay_checkpoint,
        );
        model::binary::contract::assert_rejects_legacy_json(super::decode_replay_checkpoint);
    }

    /// Prebuild a full-retention v2 store containing 24h of 1m buckets
    /// (`1,440` per metric) and 7d of 5m (`2,016` per metric) + 1h (`168` per
    /// metric) buckets with exact `pruned/{5m,1h}/` accounting baselines.
    /// Returns `(history_start, live_1m_start, active_start)`.
    fn seed_full_retention_history(
        rollups: &TelemetryRollupStore,
        metrics: &[&str],
    ) -> Result<(u64, u64, u64)> {
        use super::super::downsample::{Window, encode_pruned_key};

        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let history_start = 24 * hour.bucket_ms();
        let total_5m_windows = five.ttl_ms() / five.bucket_ms(); // 2,016 (7d)
        let total_1h_windows = five.ttl_ms() / hour.bucket_ms(); // 168 (7d)
        let active_start = history_start + total_5m_windows * five.bucket_ms();
        let live_1m_start = active_start - minute.ttl_ms(); // 1,440 1m buckets (24h)

        let mut all_ops: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (m_idx, metric) in metrics.iter().enumerate() {
            let value = 10 + m_idx as u64;

            // 24h of live 1m rows (1,440 per metric).
            let total_1m = minute.ttl_ms() / minute.bucket_ms();
            for slot in 0..total_1m {
                let ts = live_1m_start + slot * minute.bucket_ms();
                let bucket =
                    RollupBucket::from_sample(minute, &TelemetrySample::point(*metric, ts, value));
                all_ops.push((
                    encode_rollup_key(minute, ts, metric),
                    super::encode_bucket(&bucket)?,
                ));
            }

            // 7d of 5m rows (2,016 per metric) + exact pruned/5m bases.
            for win in 0..total_5m_windows {
                let win_start = history_start + win * five.bucket_ms();
                let bucket = RollupBucket {
                    metric: (*metric).to_owned(),
                    resolution: five,
                    bucket_start_ms: win_start,
                    count: 5,
                    sum: 5 * value,
                    min: value,
                    max: value,
                    last: value,
                    last_observed_at_ms: win_start + 4 * minute.bucket_ms(),
                };
                let base = if win_start < live_1m_start {
                    // Older 6 days whose 1m rows have already expired: full 5m bucket folded into base.
                    bucket.clone()
                } else {
                    Window {
                        source: minute,
                        target: five,
                        start: win_start,
                        metric,
                    }
                    .empty_base()
                };
                all_ops.push((
                    encode_rollup_key(five, win_start, metric),
                    super::encode_bucket(&bucket)?,
                ));
                all_ops.push((
                    encode_pruned_key(five, win_start, metric).unwrap(),
                    super::encode_bucket(&base)?,
                ));
            }

            // 7d of 1h rows (168 per metric) + empty pruned/1h bases (all 7d 5m rows are live).
            for h in 0..total_1h_windows {
                let h_start = history_start + h * hour.bucket_ms();
                let bucket = RollupBucket {
                    metric: (*metric).to_owned(),
                    resolution: hour,
                    bucket_start_ms: h_start,
                    count: 60,
                    sum: 60 * value,
                    min: value,
                    max: value,
                    last: value,
                    last_observed_at_ms: h_start + 59 * minute.bucket_ms(),
                };
                let base = Window {
                    source: five,
                    target: hour,
                    start: h_start,
                    metric,
                }
                .empty_base();
                all_ops.push((
                    encode_rollup_key(hour, h_start, metric),
                    super::encode_bucket(&bucket)?,
                ));
                all_ops.push((
                    encode_pruned_key(hour, h_start, metric).unwrap(),
                    super::encode_bucket(&base)?,
                ));
            }
        }
        // Sort by key so batched CoW B-tree bulk loads touch adjacent leaf pages.
        all_ops.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let store = rollups.store();
        for chunk in all_ops.chunks(512) {
            store.transaction(|tx| {
                for (k, v) in chunk {
                    tx.put(k, v)?;
                }
                Ok(())
            })?;
        }
        Ok((history_start, live_1m_start, active_start))
    }

    #[test]
    fn steady_state_full_retention_bounds_downsampling_and_avoids_physical_writer_admission()
    -> Result<()> {
        use super::super::downsample::{DIRTY_1H_PREFIX, DIRTY_5M_PREFIX};

        const AGENT_METRICS: [&str; 11] = [
            "agent.io.reads",
            "agent.io.writes",
            "agent.io.read_bytes",
            "agent.io.write_bytes",
            "agent.io.errors",
            "agent.memory.used_bytes",
            "agent.memory.cache_hits",
            "agent.store.transactions",
            "agent.disk.total_bytes",
            "agent.disk.used_bytes",
            "agent.disk.available_bytes",
        ];

        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup-retained.img");
        let ring_dir = dir.path().join("ring");
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;

        let (history_start, live_1m_start, active_start) = {
            let pool = Pool::create_image(&img, 128 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);

            // Seed full 24h 1m (15,840 rows) + full 7d 5m (22,176 rows) + 7d 1h (1,848 rows) history.
            let (history_start, live_1m_start, active_start) =
                seed_full_retention_history(&rollups, &AGENT_METRICS)?;
            let baseline_admissions = rollups.store().telemetry().commit.writer_admission.count;

            // Idle tick 1ms before boundary over full 24h/7d history must visit
            // zero windows/rows, perform zero writes, and acquire zero physical CoW writers.
            let idle = rollups.downsample_and_prune(active_start - 1)?;
            assert_eq!(
                (
                    idle.flushed_1m,
                    idle.visited_5m_windows,
                    idle.visited_1h_windows,
                    idle.visited_source_rows,
                    idle.written_5m,
                    idle.written_1h,
                    idle.pruned_1m,
                    idle.pruned_5m,
                    idle.pruned_1h,
                ),
                (0, 0, 0, 0, 0, 0, 0, 0, 0)
            );
            assert_eq!(
                rollups.store().telemetry().commit.writer_admission.count,
                baseline_admissions
            );

            // 10 steady-state 10-second ticks in the active window must only
            // visit/recompute the 11 changed metrics (5 + 12 = 17 source rows
            // per metric = 187 total), never the 15,840 retained 1m rows or
            // 22,176 retained 5m rows, and avoid physical CoW writer admission.
            for tick in 0..10u64 {
                let now_ms = active_start + tick * 10_000;
                for (idx, metric) in AGENT_METRICS.iter().enumerate() {
                    rollups.record_sample(TelemetrySample::point(
                        *metric,
                        now_ms,
                        100 + idx as u64 + tick,
                    ))?;
                }
                let report = rollups.downsample_and_prune(now_ms)?;
                assert_eq!(
                    (
                        report.flushed_1m,
                        report.visited_5m_windows,
                        report.visited_1h_windows,
                        report.visited_source_rows,
                        report.written_5m,
                        report.written_1h,
                    ),
                    (
                        AGENT_METRICS.len(),
                        AGENT_METRICS.len(),
                        AGENT_METRICS.len(),
                        AGENT_METRICS.len() * (5 + 12),
                        AGENT_METRICS.len(),
                        AGENT_METRICS.len(),
                    ),
                    "tick {tick} must only visit and downsample changed windows"
                );
                let expected_pruned = match tick {
                    0 => (AGENT_METRICS.len(), AGENT_METRICS.len()),
                    6 => (AGENT_METRICS.len(), 0),
                    _ => (0, 0),
                };
                assert_eq!(
                    (report.pruned_1m, report.pruned_5m),
                    expected_pruned,
                    "tick {tick} pruning must match exact 24h/7d retention boundaries"
                );
                assert_eq!(
                    rollups.store().telemetry().commit.writer_admission.count,
                    baseline_admissions,
                    "tick {tick} must stay on pure-KV WAL without physical writer admission"
                );
            }

            let snap = rollups.store().snapshot()?;
            for prefix in [DIRTY_5M_PREFIX, DIRTY_1H_PREFIX] {
                assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
            }
            (history_start, live_1m_start, active_start)
        };

        // Reopen and verify historical boundary-pruned windows AND active window integrity.
        let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        let boundary_5m = rollups.query(
            five,
            Some(AGENT_METRICS[0]),
            live_1m_start,
            live_1m_start,
            2,
        )?;
        assert_eq!(boundary_5m.len(), 1);
        assert_eq!((boundary_5m[0].count, boundary_5m[0].sum), (5, 50));
        let boundary_1h = rollups.query(
            hour,
            Some(AGENT_METRICS[0]),
            history_start,
            history_start,
            2,
        )?;
        assert_eq!(boundary_1h.len(), 1);
        assert_eq!((boundary_1h[0].count, boundary_1h[0].sum), (60, 600));
        let active_5m =
            rollups.query(five, Some(AGENT_METRICS[0]), active_start, active_start, 2)?;
        assert_eq!(active_5m.len(), 1);
        assert_eq!(
            (
                active_5m[0].count,
                active_5m[0].sum,
                active_5m[0].min,
                active_5m[0].max,
                active_5m[0].last,
                active_5m[0].last_observed_at_ms,
            ),
            (10, (100..110).sum(), 100, 109, 109, active_start + 90_000)
        );
        Ok(())
    }

    #[test]
    fn downsample_backlog_is_bounded_per_tick_and_cleans_expired_dirty_markers() -> Result<()> {
        use super::super::downsample::{
            DIRTY_1H_PREFIX, DIRTY_5M_PREFIX, MAX_DOWNSAMPLE_WINDOWS_PER_TICK,
        };

        let (_dir, rollups) = harness(0)?;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let total_metrics = MAX_DOWNSAMPLE_WINDOWS_PER_TICK + 40;

        for idx in 0..total_metrics {
            rollups.record_sample(TelemetrySample::point(
                format!("m-{idx:04}"),
                start,
                idx as u64 + 1,
            ))?;
        }
        assert_eq!(rollups.flush_pending()?.flushed_to_store, total_metrics);

        // First tick is capped at MAX_DOWNSAMPLE_WINDOWS_PER_TICK.
        let first = rollups.downsample_and_prune(start + five.bucket_ms())?;
        assert_eq!(first.written_5m, MAX_DOWNSAMPLE_WINDOWS_PER_TICK);
        assert_eq!(first.written_1h, MAX_DOWNSAMPLE_WINDOWS_PER_TICK);
        let remaining_dirty = rollups
            .store()
            .snapshot()?
            .scan_prefix(DIRTY_5M_PREFIX, None, 100)?
            .entries
            .len();
        assert_eq!(remaining_dirty, 40);

        // Second tick drains the remaining 40 dirty windows to exact zero residual.
        let second = rollups.downsample_and_prune(start + five.bucket_ms())?;
        assert_eq!((second.written_5m, second.written_1h), (40, 40));
        let snap = rollups.store().snapshot()?;
        for prefix in [DIRTY_5M_PREFIX, DIRTY_1H_PREFIX] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        drop(snap);

        // Expired dirty markers must be cleaned up without materializing an expired parent.
        let stale_start = start + 2 * hour.bucket_ms();
        rollups.record_sample(TelemetrySample::point("expired_metric", stale_start, 77))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
        let after_expiry = rollups.downsample_and_prune(stale_start + five.ttl_ms())?;
        assert_eq!(after_expiry.written_5m, 0);
        assert!(
            rollups
                .query(five, Some("expired_metric"), stale_start, stale_start, 2)?
                .is_empty()
        );
        let snap = rollups.store().snapshot()?;
        for prefix in [DIRTY_5M_PREFIX, DIRTY_1H_PREFIX] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        Ok(())
    }

    #[test]
    fn full_retention_downsampling_runs_alongside_concurrent_foreground_io() -> Result<()> {
        use super::super::downsample::{DIRTY_1H_PREFIX, DIRTY_5M_PREFIX};
        use std::sync::atomic::AtomicBool;

        let (_dir, rollups) = harness(0)?;
        let rollups = Arc::new(rollups);
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let metrics = ["fg.reads", "fg.writes", "fg.bytes", "fg.latency"];

        // Seed full 24h 1m (5,760 rows) + full 7d 5m (8,064 rows) + 7d 1h (672 rows) retention.
        let (history_start, live_1m_start, active_start) =
            seed_full_retention_history(&rollups, &metrics)?;
        let baseline_admissions = rollups.store().telemetry().commit.writer_admission.count;

        let stop = Arc::new(AtomicBool::new(false));
        let fg_store = Arc::clone(rollups.store());
        let fg_stop = Arc::clone(&stop);
        let fg_handle = std::thread::spawn(move || -> Result<usize> {
            let mut written = 0usize;
            while !fg_stop.load(Ordering::Relaxed) || written < 40 {
                let key = format!("fg/object/{written:06}");
                fg_store.put_kv(key.as_bytes(), b"payload")?;
                written += 1;
                if written >= 200 {
                    break;
                }
            }
            Ok(written)
        });

        let ticks = 12u64;
        let max_source_rows_per_tick = metrics.len() * (5 + 12);
        let mut total_visited_5m = 0usize;
        let mut total_visited_1h = 0usize;
        let mut total_visited_source = 0usize;
        for tick in 0..ticks {
            let now_ms = active_start + tick * 10_000;
            for metric in metrics {
                rollups.record_sample(TelemetrySample::point(metric, now_ms, 10 + tick))?;
            }
            let report = rollups.downsample_and_prune(now_ms)?;
            assert!(
                report.visited_5m_windows <= metrics.len(),
                "tick {tick} visited {} 5m windows (> {})",
                report.visited_5m_windows,
                metrics.len()
            );
            assert!(
                report.visited_1h_windows <= metrics.len(),
                "tick {tick} visited {} 1h windows (> {})",
                report.visited_1h_windows,
                metrics.len()
            );
            assert!(
                report.visited_source_rows <= max_source_rows_per_tick,
                "tick {tick} visited {} source rows (> {max_source_rows_per_tick}, retained 1m+5m = 13,824)",
                report.visited_source_rows
            );
            assert!(report.written_5m <= metrics.len());
            assert!(report.written_1h <= metrics.len());
            total_visited_5m += report.visited_5m_windows;
            total_visited_1h += report.visited_1h_windows;
            total_visited_source += report.visited_source_rows;
        }

        stop.store(true, Ordering::Relaxed);
        let fg_written = fg_handle.join().expect("foreground IO thread panicked")?;
        assert!(fg_written >= 40);

        // One final drain ensures any transiently spilled samples are replayed.
        let drain = rollups.downsample_and_prune(active_start + ticks * 10_000)?;
        assert!(drain.visited_5m_windows <= metrics.len());
        assert!(drain.visited_1h_windows <= metrics.len());
        assert!(drain.visited_source_rows <= max_source_rows_per_tick);
        // Active downsampling actually ran and stayed strictly bounded (vs 13,824 retained rows).
        assert!(total_visited_5m + drain.visited_5m_windows >= metrics.len());
        assert!(total_visited_1h + drain.visited_1h_windows >= metrics.len());
        assert!(
            total_visited_source + drain.visited_source_rows
                <= (ticks as usize + 1) * max_source_rows_per_tick
        );
        // Pure-KV WAL commits avoid physical CoW writer admission spikes during steady state.
        assert_eq!(
            rollups.store().telemetry().commit.writer_admission.count,
            baseline_admissions
        );

        let expected_sum: u64 = (0..ticks).map(|t| 10 + t).sum();
        for (m_idx, metric) in metrics.iter().enumerate() {
            let hist_val = 10 + m_idx as u64;
            for resolution in [five, hour] {
                let rows =
                    rollups.query(resolution, Some(metric), active_start, active_start, 2)?;
                assert_eq!(rows.len(), 1);
                assert_eq!(
                    (rows[0].count, rows[0].sum, rows[0].min, rows[0].max),
                    (ticks, expected_sum, 10, 10 + ticks - 1)
                );
            }
            // Boundary-pruned historical 5m and 1h windows retain exact totals.
            let hist_5m = rollups.query(five, Some(metric), live_1m_start, live_1m_start, 2)?;
            assert_eq!(hist_5m.len(), 1);
            assert_eq!((hist_5m[0].count, hist_5m[0].sum), (5, 5 * hist_val));
            let hist_1h = rollups.query(hour, Some(metric), history_start, history_start, 2)?;
            assert_eq!(hist_1h.len(), 1);
            assert_eq!((hist_1h[0].count, hist_1h[0].sum), (60, 60 * hist_val));
        }
        let snap = rollups.store().snapshot()?;
        for prefix in [DIRTY_5M_PREFIX, DIRTY_1H_PREFIX] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        Ok(())
    }

    #[test]
    fn concurrent_historical_baseline_staging_during_prune_leaves_zero_residual_metadata()
    -> Result<()> {
        use super::super::downsample::{DIRTY_1H_PREFIX, DIRTY_5M_PREFIX, encode_pruned_key};
        use std::sync::atomic::AtomicBool;

        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();

        // Case A: expiring historical 5m row (no own pruned/5m base) with a LIVE 1h parent.
        // Deterministically stage its historical `pruned/5m` baseline AFTER prune's snapshot
        // observed `pruned/5m` absent and RIGHT BEFORE prune's CAS commits.
        {
            let (_dir, rollups) = limited_harness(volume::Limits::default())?;
            let hist_5m = RollupBucket::from_sample(five, &TelemetrySample::point("m", start, 40));
            let hist_1h = RollupBucket::from_sample(hour, &TelemetrySample::point("m", start, 40));
            rollups.store().transaction(|tx| {
                tx.put(
                    &encode_rollup_key(five, start, "m"),
                    &super::encode_bucket(&hist_5m)?,
                )?;
                tx.put(
                    &encode_rollup_key(hour, start, "m"),
                    &super::encode_bucket(&hist_1h)?,
                )?;
                Ok(())
            })?;
            let own_base_key = encode_pruned_key(five, start, "m").unwrap();
            assert!(
                rollups
                    .store()
                    .snapshot()?
                    .get_with(&own_base_key, |_| Ok(()))?
                    .is_none()
            );

            let concurrent =
                TelemetryRollupStore::new(Arc::clone(rollups.store()), Arc::clone(rollups.ring()));
            let staged_observed = Arc::new(AtomicBool::new(false));
            let staged_flag = Arc::clone(&staged_observed);
            let own_base_check = own_base_key.clone();
            *rollups.test_before_prune_commit.lock() = Some(Box::new(move || {
                // Stage historical `pruned/5m` without modifying `5m` (exact late-1m-flush race).
                concurrent
                    .stage_historical_bases(minute, [(start, "m")])
                    .unwrap();
                let present = concurrent
                    .store()
                    .snapshot()
                    .unwrap()
                    .get_with(&own_base_check, |_| Ok(()))
                    .unwrap()
                    .is_some();
                staged_flag.store(present, Ordering::SeqCst);
            }));

            let report = rollups.downsample_and_prune(start + five.ttl_ms())?;
            assert!(
                staged_observed.load(Ordering::SeqCst),
                "concurrent baseline staging must have committed before prune CAS"
            );
            assert_eq!(report.pruned_5m, 1);
            assert_stats(&rollups, hour, start, (1, 40, 40, 40))?;
            let snap = rollups.store().snapshot()?;
            assert!(snap.scan_prefix(five.prefix(), None, 1)?.entries.is_empty());
            assert!(
                snap.scan_prefix(PRUNED_5M_PREFIX, None, 1)?
                    .entries
                    .is_empty()
            );
            assert!(
                snap.scan_prefix(DIRTY_5M_PREFIX, None, 1)?
                    .entries
                    .is_empty()
            );
        }

        // Case B: expiring historical 1h row (no own pruned/1h base) raced by concurrent
        // `stage_historical_bases(FiveMinutes, ...)` right before unconditional 1h delete.
        {
            let (_dir, rollups) = limited_harness(volume::Limits::default())?;
            let hist_1h = RollupBucket::from_sample(hour, &TelemetrySample::point("m", start, 55));
            rollups.store().transaction(|tx| {
                tx.put(
                    &encode_rollup_key(hour, start, "m"),
                    &super::encode_bucket(&hist_1h)?,
                )?;
                Ok(())
            })?;
            let own_base_key = encode_pruned_key(hour, start, "m").unwrap();
            let concurrent =
                TelemetryRollupStore::new(Arc::clone(rollups.store()), Arc::clone(rollups.ring()));
            let staged_observed = Arc::new(AtomicBool::new(false));
            let staged_flag = Arc::clone(&staged_observed);
            let own_base_check = own_base_key.clone();
            *rollups.test_before_prune_commit.lock() = Some(Box::new(move || {
                concurrent
                    .stage_historical_bases(five, [(start, "m")])
                    .unwrap();
                let present = concurrent
                    .store()
                    .snapshot()
                    .unwrap()
                    .get_with(&own_base_check, |_| Ok(()))
                    .unwrap()
                    .is_some();
                staged_flag.store(present, Ordering::SeqCst);
            }));

            let report = rollups.downsample_and_prune(start + hour.ttl_ms())?;
            assert!(staged_observed.load(Ordering::SeqCst));
            assert_eq!(report.pruned_1h, 1);
            let snap = rollups.store().snapshot()?;
            for prefix in [hour.prefix(), PRUNED_1H_PREFIX, DIRTY_1H_PREFIX] {
                assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
            }
        }

        // Case C: expiring historical 5m row whose 1h parent is ALSO expired (`expired_parent_rows`),
        // raced by concurrent `stage_historical_bases(OneMinute, ...)` right before prune commit.
        {
            let (_dir, rollups) = limited_harness(volume::Limits::default())?;
            let hist_5m = RollupBucket::from_sample(five, &TelemetrySample::point("m", start, 66));
            rollups.store().transaction(|tx| {
                tx.put(
                    &encode_rollup_key(five, start, "m"),
                    &super::encode_bucket(&hist_5m)?,
                )?;
                Ok(())
            })?;
            let own_base_key = encode_pruned_key(five, start, "m").unwrap();
            let concurrent =
                TelemetryRollupStore::new(Arc::clone(rollups.store()), Arc::clone(rollups.ring()));
            let staged_observed = Arc::new(AtomicBool::new(false));
            let staged_flag = Arc::clone(&staged_observed);
            let own_base_check = own_base_key.clone();
            *rollups.test_before_prune_commit.lock() = Some(Box::new(move || {
                concurrent
                    .stage_historical_bases(minute, [(start, "m")])
                    .unwrap();
                let present = concurrent
                    .store()
                    .snapshot()
                    .unwrap()
                    .get_with(&own_base_check, |_| Ok(()))
                    .unwrap()
                    .is_some();
                staged_flag.store(present, Ordering::SeqCst);
            }));

            let report = rollups.downsample_and_prune(start + hour.ttl_ms())?;
            assert!(staged_observed.load(Ordering::SeqCst));
            assert_eq!(report.pruned_5m, 1);
            let snap = rollups.store().snapshot()?;
            for prefix in [five.prefix(), PRUNED_5M_PREFIX, DIRTY_5M_PREFIX] {
                assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn low_budget_pruning_advances_past_non_bucket_keys_and_preserves_them() -> Result<()> {
        use super::super::downsample::{DIRTY_1H_PREFIX, DIRTY_5M_PREFIX};
        use super::super::prune::{MAX_PRUNE_SCAN_ROWS_PER_TICK, prune_cost};
        use super::super::types::encode_bucket;
        use std::time::Duration;
        use volume::{KvOp, budget::WriteCost};

        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();

        // Low write budget forces prune_batch_limit == 1 for both 1m and 5m.
        let (_dir, rollups) = limited_harness(volume::Limits {
            max_write_operations: 19,
            ..volume::Limits::default()
        })?;
        assert_eq!(
            rollups.rollup_batch_limit(prune_cost(minute), WriteCost::default()),
            1
        );
        assert_eq!(
            rollups.rollup_batch_limit(prune_cost(five), WriteCost::default()),
            1
        );

        // Seed a run of unrelated / malformed non-bucket keys exceeding the
        // per-tick scan budget that sort INSIDE the expired range BEFORE valid
        // buckets under both 1m/ and 5m/.
        let non_bucket_run_len = MAX_PRUNE_SCAN_ROWS_PER_TICK + 64;
        let mut non_bucket_keys: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for resolution in [minute, five] {
            let prefix = resolution.prefix();
            for (suffix, val) in [
                (0u64.to_be_bytes().to_vec(), b"ts-only-no-metric".as_slice()),
                (
                    [1u64.to_be_bytes().as_slice(), b"/"].concat(),
                    b"empty-metric",
                ),
                (
                    [2u64.to_be_bytes().as_slice(), b"!bad"].concat(),
                    b"bad-sep",
                ),
                (
                    [3u64.to_be_bytes().as_slice(), b"/\xff"].concat(),
                    b"bad-utf8",
                ),
                (b"!".to_vec(), b"short-unrelated"),
            ] {
                let mut key = prefix.to_vec();
                key.extend_from_slice(&suffix);
                non_bucket_keys.push((key, val.to_vec()));
            }
            for ts in 4..(non_bucket_run_len as u64) {
                let mut key = prefix.to_vec();
                key.extend_from_slice(&ts.to_be_bytes());
                key.extend_from_slice(b"!pad");
                non_bucket_keys.push((key, b"non-bucket-pad".to_vec()));
            }
        }
        for batch in non_bucket_keys.chunks(16) {
            rollups.store().transaction(|tx| {
                for (key, value) in batch {
                    tx.put(key, value)?;
                }
                Ok(())
            })?;
        }

        // Record valid samples behind the non-bucket key runs and materialize 5m & 1h.
        for (idx, metric) in ["alpha", "beta", "gamma"].iter().enumerate() {
            rollups.record_sample(TelemetrySample::point(*metric, start, 10 + idx as u64))?;
        }
        let init = rollups.downsample_and_prune(start + five.bucket_ms())?;
        assert_eq!(
            (init.flushed_1m, init.written_5m, init.written_1h),
            (3, 3, 3)
        );

        // At 1m TTL: tick 1 exhausts the per-tick scan budget on the non-bucket
        // prefix without reaching the valid 1m buckets.
        let r1_tick1 = rollups.downsample_and_prune(start + minute.ttl_ms())?;
        assert_eq!(r1_tick1.pruned_1m, 0);

        // Insert a newly expired older 1m bucket that sorts BEFORE the retained
        // cursor so we also verify wrap-around revisits older keys.
        let late_older_bucket =
            RollupBucket::from_sample(minute, &TelemetrySample::point("late", 0, 7));
        let late_older_key = encode_rollup_key(minute, 0, "late");
        let late_older_bytes = encode_bucket(&late_older_bucket)?;
        rollups.store().commit_kv_ops(
            &[KvOp::Put(&late_older_key, &late_older_bytes)],
            Duration::ZERO,
        )?;

        // Subsequent ticks resume from the retained cursor, prune all 3 expired
        // 1m buckets behind the run, and wrap around to prune the older bucket.
        let mut pruned_1m = r1_tick1.pruned_1m;
        for _ in 0..3 {
            pruned_1m += rollups
                .downsample_and_prune(start + minute.ttl_ms())?
                .pruned_1m;
            if pruned_1m == 4 {
                break;
            }
        }
        assert_eq!(pruned_1m, 4);
        assert!(
            rollups
                .query(minute, None, 0, start + minute.bucket_ms(), 10)?
                .is_empty()
        );

        // At 5m TTL: tick 1 prunes only the folded `ts = 0` ("late") 5m parent
        // before exhausting the scan budget on the non-bucket run; subsequent
        // tick(s) resume and prune all 3 expired 5m buckets at `start` while
        // preserving 1h totals.
        let r2_tick1 = rollups.downsample_and_prune(start + five.ttl_ms())?;
        assert_eq!(r2_tick1.pruned_5m, 1);
        let mut pruned_5m = r2_tick1.pruned_5m;
        for _ in 0..3 {
            pruned_5m += rollups
                .downsample_and_prune(start + five.ttl_ms())?
                .pruned_5m;
            if pruned_5m == 4 {
                break;
            }
        }
        assert_eq!(pruned_5m, 4);
        assert!(
            rollups
                .query(five, None, 0, start + five.bucket_ms(), 10)?
                .is_empty()
        );
        let hourly = rollups.query(hour, None, start, start, 10)?;
        assert_eq!(hourly.len(), 3);

        // At 1h TTL: prune all 4 1h rows ("late" at 0 plus 3 at `start`) and
        // verify all unrelated keys are intact with zero residual metadata.
        let r3 = rollups.downsample_and_prune(start + hour.ttl_ms())?;
        assert_eq!(r3.pruned_1h, 4);
        let snap = rollups.store().snapshot()?;
        for (key, expected) in &non_bucket_keys {
            assert_eq!(
                snap.get_with(key, |b| Ok(b.to_vec()))?,
                Some(expected.clone()),
                "non-bucket key {key:?} must be preserved"
            );
        }
        for prefix in [
            hour.prefix(),
            PRUNED_5M_PREFIX,
            PRUNED_1H_PREFIX,
            DIRTY_5M_PREFIX,
            DIRTY_1H_PREFIX,
        ] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
        Ok(())
    }

    #[test]
    fn restart_rejects_invalid_buckets_without_conversion_or_expiry() -> Result<()> {
        use super::super::types::{encode_bucket, version_one_frame_for_test};
        use model::binary::Magic;
        let minute = RollupResolution::OneMinute;
        let key = encode_rollup_key(minute, 60_000, "m");
        let sample = TelemetrySample::point("m", 60_000, 99);
        let current = encode_bucket(&RollupBucket::from_sample(minute, &sample))?;
        let old = version_one_frame_for_test(&current, &Magic::PoolTelemetryRollupBucket.as_4())?;
        for bytes in [old, current[..current.len() - 1].to_vec()] {
            let dir = tempfile::tempdir()?;
            let img = dir.path().join("invalid.img");
            {
                let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
                pool.raw_store().transaction(|tx| tx.put(&key, &bytes))?;
            }
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let store = pool.raw_store();
            let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
            let rollups = TelemetryRollupStore::new(store.clone(), ring);
            assert!(matches!(rollup_totals(&rollups), Err(Error::Corruption(_))));
            assert!(matches!(
                rollups.downsample_and_prune(40 * minute.ttl_ms()),
                Err(Error::Corruption(_))
            ));
            rollups.record_sample(TelemetrySample::point("m", 65_000, 4))?;
            assert!(matches!(rollups.flush_pending(), Err(Error::Corruption(_))));
            assert_eq!(
                store.snapshot()?.get_with(&key, |v| Ok(v.to_vec()))?,
                Some(bytes)
            );
        }
        Ok(())
    }
}
