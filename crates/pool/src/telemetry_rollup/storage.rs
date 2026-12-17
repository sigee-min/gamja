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
        self.store.commit_kv_ops(ops, Duration::ZERO)
    }

    pub(super) fn commit_kv_checked(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
    ) -> Result<bool> {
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

