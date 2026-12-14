//! Bounded durable BLAKE3-framed archive of the committed Tier 1 replicated log.
//!
//! The approval journal is the single authority of the replicated log; this archive is derived
//! from it (see [`crate::ReplicatedLog`]) and holds only committed entries, so it can serve
//! followers after the journal checkpointed them away. It never holds an entry the journal could
//! still truncate.
//!
//! Stores replicated batches in rotated `.clog` segment files capped at
//! `max_catchup_bytes` (default 64 MiB), tearing down incomplete tail frames cleanly
//! on reopen and failing closed with `Error::Conflict` if a lagging follower requests
//! orders older than `earliest_retained_order`.

mod backfill;
mod codec;
mod combiner;
#[cfg(test)]
mod hardening_tests;
mod log;
mod matching;
mod prefix;
mod retention;

pub use backfill::FetchSlice;

use codec::encode_frame_header;
use combiner::GroupCommitter;
use contracts::replication::{
    AuthorityTerm, MAX_BATCH_BYTES, ReplicatedBatch, codec::BatchEncoding,
};
use log::{Inner, OwnedEncodedFrame, SegmentAppendTarget, ensure_dir, load_segments_from_dir};
use model::{Error, Result};
use parking_lot::Mutex;
use retention::{
    PendingDeletions, evict_excess_segments, read_batch_at, segment_target_bytes,
    truncate_segments_from, validate_max_bytes,
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::Store;

/// Default maximum disk budget for the Tier 1 catch-up log (64 MiB).
pub const DEFAULT_MAX_CATCHUP_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const FRAME_MAGIC: &[u8; 8] = &model::binary::Magic::ReplicationCatchupFrame.as_8();
pub(super) const FRAME_HEADER_BYTES: usize = 8 + 8 + 8 + 8 + 32 + 4 + 32; // 100 bytes
pub(super) const MAX_FRAME_BODY_BYTES: usize = MAX_BATCH_BYTES + 256 * 1024;

/// Bounded durable segmented catch-up log backed by BLAKE3-sealed frames.
pub struct CatchupLog {
    dir: PathBuf,
    store: Arc<Store>,
    max_bytes: u64,
    segment_target_bytes: u64,
    syncs: Arc<AtomicU64>,
    inner: Mutex<Inner>,
    combiner: GroupCommitter,
}

impl CatchupLog {
    /// Leader-side `FetchLog` rejection: the requested cursor was already pruned from the
    /// retained catch-up log. Byte-identical wire marker.
    pub const CURSOR_PRUNED: &'static str = "predates earliest retained order";
    /// Follower-side catch-up rejection: the follower's durable order lags behind the leader's
    /// earliest retained order, so log catch-up cannot close the gap. Byte-identical marker.
    pub const FOLLOWER_LAGS_RETAINED: &'static str = "lags behind leader earliest retained order";

    pub(crate) fn cursor_pruned_error(after_order: u64, earliest_retained_order: u64) -> Error {
        Error::Conflict(
            format!(
                "FetchLog cursor {after_order} {} {earliest_retained_order}",
                Self::CURSOR_PRUNED
            )
            .into(),
        )
    }

    pub(crate) fn follower_lags_retained_error(
        durable_order: u64,
        earliest_retained_order: u64,
    ) -> Error {
        Error::Conflict(
            format!(
                "follower durable order {durable_order} {} {earliest_retained_order}",
                Self::FOLLOWER_LAGS_RETAINED
            )
            .into(),
        )
    }

    /// Returns `true` when `error` is the leader's pruned-cursor `FetchLog` rejection.
    pub fn is_cursor_pruned(error: &Error) -> bool {
        matches!(error, Error::Conflict(m) if m.contains(Self::CURSOR_PRUNED))
    }

    /// Returns `true` when `error` is the follower's lags-behind-retained-log rejection.
    pub fn is_follower_lags_retained(error: &Error) -> bool {
        matches!(error, Error::Conflict(m) if m.contains(Self::FOLLOWER_LAGS_RETAINED))
    }

    /// Returns `true` when log catch-up cannot close the gap because the leader's
    /// retained catch-up log has pruned past the follower's durable order (either
    /// rejected by the leader on `FetchLog` or detected by the follower).
    pub fn is_log_gap_pruned(error: &Error) -> bool {
        Self::is_cursor_pruned(error) || Self::is_follower_lags_retained(error)
    }

    /// Open or create a durable catch-up log in `dir` capped at `max_bytes`.
    pub fn open(dir: PathBuf, store: Arc<Store>, max_bytes: u64) -> Result<Self> {
        validate_max_bytes(max_bytes)?;
        ensure_dir(&dir)?;
        let segment_target_bytes = segment_target_bytes(max_bytes);
        let (segments, retained_bytes, active_file) = load_segments_from_dir(&dir, &store)?;
        let earliest_retained_order = segments.front().map_or(0, |s| s.first_order);
        let last_order = segments.back().map_or(0, |s| s.last_order);

        Ok(Self {
            dir,
            store,
            max_bytes,
            segment_target_bytes,
            syncs: Arc::new(AtomicU64::new(0)),
            inner: Mutex::new(Inner {
                segments,
                active_file,
                retained_bytes,
                pending_deletes: PendingDeletions::default(),
                earliest_retained_order,
                last_order,
            }),
            combiner: GroupCommitter::new(),
        })
    }

    fn append_target(&self, max_evictable_order: u64) -> SegmentAppendTarget<'_> {
        SegmentAppendTarget {
            dir: &self.dir,
            segment_target_bytes: self.segment_target_bytes,
            max_bytes: self.max_bytes,
            max_evictable_order,
            syncs: &self.syncs,
        }
    }

    /// Total durable data sync operations executed by this catch-up log since open.
    pub fn sync_count(&self) -> u64 {
        self.syncs.load(Ordering::Relaxed)
    }

    /// Share the lock-free durable sync counter (e.g. for wait-free store telemetry).
    pub fn sync_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.syncs)
    }

    /// Return `(last_order, last_entry_term)` of the newest retained frame in `O(1)`.
    pub fn last_cursor(&self) -> Option<(u64, AuthorityTerm)> {
        let guard = self.inner.lock();
        let last_frame = guard.segments.back()?.frames.last()?;
        Some((last_frame.last_order, last_frame.entry_term))
    }

    /// Read and BLAKE3-verify the single retained [`ReplicatedBatch`] containing `order`.
    pub fn get_batch(&self, order: u64) -> Result<Option<ReplicatedBatch>> {
        read_batch_at(self, order)
    }

    /// Durably truncate all uncommitted entries with `order >= from_order` (`from_order > committed_order`).
    pub fn truncate_from(&self, from_order: u64, committed_order: u64) -> Result<()> {
        let _barrier = self.combiner.acquire_exclusive();
        let mut inner = self.inner.lock();
        truncate_segments_from(
            &self.dir,
            &mut inner,
            from_order,
            committed_order,
            &self.syncs,
        )
    }

    pub fn earliest_retained_order(&self) -> u64 {
        self.inner.lock().earliest_retained_order
    }

    pub fn last_order(&self) -> u64 {
        self.inner.lock().last_order
    }

    pub fn total_bytes(&self) -> u64 {
        self.inner.lock().total_bytes()
    }

    /// Bytes of evicted segments whose unlink or directory sync has not yet durably completed.
    pub fn pending_delete_bytes(&self) -> u64 {
        self.inner.lock().pending_delete_bytes()
    }

    /// Number of evicted segments awaiting unlink retry or durable directory sync.
    pub fn pending_delete_count(&self) -> usize {
        self.inner.lock().pending_delete_count()
    }

    /// Retry any pending catch-up segment deletions or directory syncs left behind
    /// by an earlier filesystem error.
    pub fn retry_pending_deletes(&self) -> Result<()> {
        let _barrier = self.combiner.acquire_exclusive();
        let max_evictable_order = {
            let inner = self.inner.lock();
            if !inner.pending_deletes.needs_dir_sync && !inner.has_pending_unlinks() {
                return Ok(());
            }
            inner.pending_deletes.retry_evictable_order
        };
        evict_excess_segments(&self.dir, &self.inner, self.max_bytes, max_evictable_order)
    }

    #[cfg(test)]
    pub(crate) fn inject_next_unlink_failures(&self, count: usize) {
        self.inner.lock().pending_deletes.faults.fail_next_unlinks = count;
    }

    #[cfg(test)]
    pub(crate) fn inject_next_dir_sync_failures(&self, count: usize) {
        self.inner.lock().pending_deletes.faults.fail_next_dir_syncs = count;
    }

    #[cfg(test)]
    pub(crate) fn inject_next_tail_truncation_failure(&self, after_set_len: bool) {
        let faults = &mut self.inner.lock().pending_deletes.faults;
        if after_set_len {
            faults.fail_next_tail_syncs = 1;
        } else {
            faults.fail_next_tail_cuts = 1;
        }
    }

    #[cfg(test)]
    pub(crate) fn retention_fault_attempts(&self) -> (usize, usize) {
        let inner = self.inner.lock();
        (
            inner.pending_deletes.faults.unlink_attempts,
            inner.pending_deletes.faults.dir_sync_attempts,
        )
    }

    /// Creation term of the archived entry at `order`, if a retained frame holds it.
    pub fn term_at(&self, order: u64) -> Option<AuthorityTerm> {
        let guard = self.inner.lock();
        let segment = guard
            .segments
            .iter()
            .find(|seg| seg.first_order <= order && order <= seg.last_order)?;
        let position = segment
            .frames
            .partition_point(|frame| frame.last_order < order);
        segment
            .frames
            .get(position)
            .filter(|frame| frame.first_order <= order)
            .map(|frame| frame.entry_term)
    }

    /// Look up the recorded `batch_digest` for an exact `[first_order..=last_order]` batch.
    ///
    /// Retention probe for tests only: overlap verification goes through `append`.
    #[cfg(test)]
    pub(crate) fn lookup_digest(
        &self,
        first_order: u64,
        last_order: u64,
    ) -> Option<model::ChunkId> {
        let guard = self.inner.lock();
        for seg in guard.segments.iter().rev() {
            if last_order < seg.first_order || first_order > seg.last_order {
                continue;
            }
            if let Ok(pos) = seg
                .frames
                .binary_search_by_key(&first_order, |f| f.first_order)
            {
                let frame = &seg.frames[pos];
                if frame.last_order == last_order {
                    return Some(frame.digest);
                }
            }
        }
        None
    }

    /// Durably append one validated [`ReplicatedBatch`] to the catch-up log.
    /// Idempotent if the exact `[first_order..=last_order]` batch with identical digest is already present.
    pub fn append(&self, batch: &ReplicatedBatch) -> Result<()> {
        self.append_with_commit_floor(batch, u64::MAX)
    }

    /// Durably append one validated [`ReplicatedBatch`] while ensuring segment eviction never
    /// unlinks any segment containing entries above `committed_order`.
    pub fn append_with_commit_floor(
        &self,
        batch: &ReplicatedBatch,
        committed_order: u64,
    ) -> Result<()> {
        let frame = self.encode_frame(batch)?;
        self.combiner.submit(self, frame, committed_order)
    }

    fn encode_frame(&self, batch: &ReplicatedBatch) -> Result<OwnedEncodedFrame> {
        let encoding = BatchEncoding::new(batch)?;
        let body_len = encoding.encoded_len();
        if body_len > MAX_FRAME_BODY_BYTES {
            return Err(Error::InvalidArgument(
                "encoded replicated batch exceeds catchup frame bound".into(),
            ));
        }
        let memory = self.store.reserve_memory(FRAME_HEADER_BYTES + body_len)?;
        let first_order = batch.first_order();
        let last_order = batch.last_order();
        let digest = batch.batch_digest();

        #[cfg(test)]
        tests::FRAME_ENCODING_USED_BYTES.set(Some(self.store.budget_stats().used_bytes));
        let body = encoding.encode();
        let header = encode_frame_header(first_order, last_order, batch.entry_term, digest, &body)?;
        Ok(OwnedEncodedFrame {
            prefixes: prefix::Prefixes::new(batch, &header, &body),
            first_order,
            last_order,
            entry_term: batch.entry_term,
            digest,
            header,
            body,
            _memory: memory,
        })
    }

    /// Fetch committed batches strictly after `after_order` within `max_entries` and `max_bytes`.
    ///
    /// Fails closed with `Error::Conflict` if `after_order + 1 < earliest_retained_order`.
    pub fn fetch(
        &self,
        after_order: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<FetchSlice> {
        self.fetch_through(after_order, u64::MAX, max_entries, max_bytes)
    }

    pub(crate) fn fetch_through(
        &self,
        after_order: u64,
        through: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<FetchSlice> {
        backfill::fetch_slice(self, after_order, through, max_entries, max_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::retention::MIN_CATCHUP_BYTES;
    use super::*;

    #[test]
    fn pruned_sentinels_keep_their_wire_text_and_classify_apart() {
        let cursor = CatchupLog::cursor_pruned_error(3, 10);
        assert_eq!(
            cursor.message(),
            Some("FetchLog cursor 3 predates earliest retained order 10")
        );
        let lag = CatchupLog::follower_lags_retained_error(4, 11);
        assert_eq!(
            lag.message(),
            Some("follower durable order 4 lags behind leader earliest retained order 11")
        );
        assert!(
            CatchupLog::is_cursor_pruned(&cursor)
                && !CatchupLog::is_follower_lags_retained(&cursor)
                && CatchupLog::is_log_gap_pruned(&cursor)
        );
        assert!(
            CatchupLog::is_follower_lags_retained(&lag)
                && !CatchupLog::is_cursor_pruned(&lag)
                && CatchupLog::is_log_gap_pruned(&lag)
        );
        assert!(!CatchupLog::is_follower_lags_retained(
            &Error::InvalidArgument(CatchupLog::FOLLOWER_LAGS_RETAINED.into())
        ));
        assert!(!CatchupLog::is_log_gap_pruned(&Error::InvalidArgument(
            CatchupLog::CURSOR_PRUNED.into()
        )));
    }
    use crate::test_support::{create_store, dummy_batch, grp_id};
    use bytes::Bytes;
    use std::{fs, path::Path, thread};
    use volume::Limits;

    fn test_batch(order: u64, payload_bytes: usize) -> ReplicatedBatch {
        dummy_batch(
            grp_id(7),
            1,
            order,
            u64::from(order > 1),
            Bytes::from(vec![(order & 0xff) as u8; payload_bytes]),
        )
    }

    thread_local! {
        pub(super) static FRAME_ENCODING_USED_BYTES: std::cell::Cell<Option<usize>> =
            const { std::cell::Cell::new(None) };
    }

    fn observe_frame_append(
        log: &CatchupLog,
        batch: &ReplicatedBatch,
        queued: bool,
    ) -> (Result<()>, Option<usize>, [Option<usize>; 2]) {
        thread::scope(|scope| {
            let leader = queued.then(|| log.combiner.acquire_exclusive());
            let inner = log.inner.lock();
            let worker = scope.spawn(|| (log.append(batch), FRAME_ENCODING_USED_BYTES.get()));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let while_submitting = loop {
                let blocked = if queued {
                    log.combiner.queued_len() == 1
                } else {
                    log.combiner.is_leader_active()
                };
                if blocked {
                    break Some(log.store.budget_stats().used_bytes);
                }
                if worker.is_finished() || std::time::Instant::now() >= deadline {
                    break None;
                }
                thread::yield_now();
            };
            drop(leader);
            // Let the queued worker take ownership while the inner lock still blocks the write.
            let after_dequeue = if queued && while_submitting.is_some() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    if log.combiner.is_leader_active() && log.combiner.queued_len() == 0 {
                        break Some(log.store.budget_stats().used_bytes);
                    }
                    if worker.is_finished() || std::time::Instant::now() >= deadline {
                        break None;
                    }
                    thread::yield_now();
                }
            } else {
                while_submitting
            };
            drop(inner);
            let (result, at_encoding) = worker.join().expect("catch-up append worker panicked");
            (result, at_encoding, [while_submitting, after_dequeue])
        })
    }

    #[test]
    fn frame_memory_admission_and_release_on_both_submit_paths() -> Result<()> {
        const BUDGET: usize = 32 << 20;
        let batch = test_batch(1, MAX_BATCH_BYTES);
        let frame_len = FRAME_HEADER_BYTES + BatchEncoding::new(&batch)?.encoded_len();

        for queued in [false, true] {
            for fail_io in [false, true] {
                let dir = tempfile::tempdir()?;
                let store = create_store(
                    dir.path(),
                    "store.img",
                    64 << 20,
                    Limits::for_memory_budget(BUDGET)?,
                )?;
                let clog_dir = dir.path().join("clog");
                let log =
                    CatchupLog::open(clog_dir.clone(), store.clone(), DEFAULT_MAX_CATCHUP_BYTES)?;
                let baseline = store.budget_stats().used_bytes;
                // Leave exactly one byte less than the complete frame needs.
                let occupied = store.reserve_memory(BUDGET - baseline - frame_len + 1)?;
                let before = store.budget_stats().used_bytes;
                let (rejected, at_encoding, while_submitting) =
                    observe_frame_append(&log, &batch, queued);
                assert!(matches!(rejected, Err(Error::ResourceExhausted(_))));
                assert_eq!(at_encoding, None);
                assert_eq!(while_submitting, [None; 2]);
                assert_eq!(store.budget_stats().used_bytes, before);
                assert_eq!(log.total_bytes(), 0);

                drop(occupied);
                let occupied = store.reserve_memory(BUDGET - baseline - frame_len)?;
                if fail_io {
                    fs::remove_dir(&clog_dir)?;
                }
                let (result, at_encoding, while_submitting) =
                    observe_frame_append(&log, &batch, queued);
                assert_eq!(at_encoding, Some(BUDGET));
                assert_eq!(while_submitting, [Some(BUDGET); 2]);
                assert_eq!(store.budget_stats().used_bytes, BUDGET - frame_len);
                drop(occupied);
                assert_eq!(store.budget_stats().used_bytes, baseline);

                if fail_io {
                    assert!(matches!(result, Err(Error::Io(_))));
                    assert_eq!(log.total_bytes(), 0);
                    assert_eq!(log.last_order(), 0);
                } else {
                    result?;
                    assert_eq!(log.total_bytes(), frame_len as u64);
                    assert_eq!(log.last_order(), 1);
                    assert_eq!(log.get_batch(1)?.as_ref(), Some(&batch));
                }
            }
        }
        Ok(())
    }

    fn segment_orders_on_disk(dir: &Path) -> Result<Vec<u64>> {
        let mut orders: Vec<u64> = fs::read_dir(dir)?
            .filter_map(|e| {
                e.ok()?
                    .file_name()
                    .to_str()?
                    .strip_prefix("seg-")?
                    .strip_suffix(".clog")?
                    .parse()
                    .ok()
            })
            .collect();
        orders.sort_unstable();
        Ok(orders)
    }

    #[test]
    fn eviction_dequeues_oldest_segments_in_order_and_unlinks_from_disk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        let mut digests = Vec::new();
        for order in 1..=12u64 {
            let batch = test_batch(order, 20 * 1024);
            digests.push((order, batch.batch_digest()));
            log.append(&batch)?;
            assert!(log.total_bytes() <= MIN_CATCHUP_BYTES);
        }

        let earliest = log.earliest_retained_order();
        assert!(earliest > 1 && log.last_order() == 12);
        assert_eq!(segment_orders_on_disk(&clog_dir)?[0], earliest);
        assert!(!clog_dir.join("seg-00000000000000000001.clog").exists());

        for &(order, digest) in &digests {
            assert_eq!(
                log.lookup_digest(order, order),
                (order >= earliest).then_some(digest)
            );
        }
        assert!(matches!(log.fetch(0, 16, 1 << 20), Err(Error::Conflict(_))));
        let slice = log.fetch(earliest - 1, 64, 1 << 20)?;
        assert_eq!(slice.earliest_retained_order, earliest);
        assert!(!slice.has_more);
        assert_eq!(
            slice
                .batches
                .iter()
                .map(|b| b.first_order())
                .collect::<Vec<_>>(),
            (earliest..=12).collect::<Vec<_>>()
        );

        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(
            (
                reopened.earliest_retained_order(),
                reopened.last_order(),
                reopened.total_bytes()
            ),
            (earliest, 12, log.total_bytes())
        );
        Ok(())
    }

    #[test]
    fn concurrent_fetch_during_eviction_preserves_state_and_never_corrupts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-concurrent");
        let log = Arc::new(CatchupLog::open(
            clog_dir.clone(),
            store.clone(),
            MIN_CATCHUP_BYTES,
        )?);
        for order in 1..=4u64 {
            log.append(&test_batch(order, 20 * 1024))?;
        }

        let target_order = 40u64;
        thread::scope(|scope| -> Result<()> {
            let w_log = Arc::clone(&log);
            let writer = scope.spawn(move || -> Result<()> {
                for order in 5..=target_order {
                    w_log.append(&test_batch(order, 20 * 1024))?;
                    assert!(w_log.total_bytes() <= MIN_CATCHUP_BYTES);
                }
                Ok(())
            });
            let readers: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn({
                        let r_log = Arc::clone(&log);
                        move || -> Result<()> {
                            let mut cursor = 0u64;
                            while cursor < target_order {
                                match r_log.fetch(cursor, 4, 256 * 1024) {
                                    Ok(slice) => {
                                        for b in &slice.batches {
                                            assert_eq!(b.first_order(), cursor + 1);
                                            cursor = b.last_order();
                                            let _ = r_log.lookup_digest(cursor, cursor);
                                        }
                                        if slice.batches.is_empty()
                                            && r_log.last_order() == target_order
                                        {
                                            break;
                                        }
                                    }
                                    Err(Error::Conflict(_)) => {
                                        cursor = r_log.earliest_retained_order().saturating_sub(1)
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                            Ok(())
                        }
                    })
                })
                .collect();
            writer.join().expect("catchup writer panicked")?;
            for r in readers {
                r.join().expect("catchup reader panicked")?;
            }
            Ok(())
        })?;

        assert!(log.last_order() == target_order && log.total_bytes() <= MIN_CATCHUP_BYTES);
        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(
            (reopened.last_order(), reopened.earliest_retained_order()),
            (target_order, log.earliest_retained_order())
        );
        Ok(())
    }

    #[test]
    fn tail_recovery_policy_enforces_strict_sealed_vs_torn_tail_truncation() -> Result<()> {
        use log::recover_segment;
        use model::binary::frame::TailPolicy;
        use std::io::Write;

        assert_eq!(TailPolicy::for_segment_position(0, 2), TailPolicy::Strict);
        assert_eq!(TailPolicy::for_segment_position(1, 2), TailPolicy::Truncate);

        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-tail");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;
        log.append(&test_batch(1, 1024))?;
        drop(log);

        let seg_path = clog_dir.join("seg-00000000000000000001.clog");
        let mut f = fs::OpenOptions::new().append(true).open(&seg_path)?;
        f.write_all(&[0xde, 0xad, 0xbe, 0xef])?;
        f.sync_data()?;
        drop(f);

        assert!(matches!(
            recover_segment(&seg_path, &store, TailPolicy::Strict),
            Err(Error::Corruption(_))
        ));

        let recovered = recover_segment(&seg_path, &store, TailPolicy::Truncate)?;
        assert_eq!(recovered.frames.len(), 1);
        assert_eq!(recovered.first_order, 1);
        assert_eq!(recovered.last_order, 1);
        Ok(())
    }

    #[test]
    fn concurrent_group_commit_preserves_order_rollover_and_reopen_recovery() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-group-commit");
        let max_bytes = 256 * 1024;
        let log = Arc::new(CatchupLog::open(
            clog_dir.clone(),
            store.clone(),
            max_bytes,
        )?);

        let batch_1 = test_batch(1, 8 * 1024);
        let mut expected = vec![(1u64, batch_1.batch_digest())];
        log.append(&batch_1)?;

        // 48 concurrent writers exceed `MAX_GROUP_COMMIT_BATCHES = 32` to exercise both
        // bounded queue backpressure (`space_cv`) and multi-segment rollover.
        let total_batches = 49u64;
        let batches: Vec<(u64, ReplicatedBatch)> = (2..=total_batches)
            .map(|order| {
                let b = test_batch(order, 12 * 1024);
                expected.push((order, b.batch_digest()));
                (order, b)
            })
            .collect();

        let barrier = Arc::new(std::sync::Barrier::new(batches.len()));
        thread::scope(|scope| -> Result<()> {
            let handles: Vec<_> = batches
                .into_iter()
                .map(|(order, batch)| {
                    let log = Arc::clone(&log);
                    let barrier = Arc::clone(&barrier);
                    scope.spawn(move || -> Result<()> {
                        barrier.wait();
                        loop {
                            match log.append(&batch) {
                                Ok(()) => return Ok(()),
                                Err(Error::Conflict(_)) => {
                                    // Another out-of-order thread beat an earlier order as leader;
                                    // wait briefly for earlier orders to commit and retry.
                                    while log.last_order() + 1 < order {
                                        thread::yield_now();
                                    }
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    })
                })
                .collect();

            for handle in handles {
                handle.join().expect("group-commit worker panicked")?;
            }
            Ok(())
        })?;

        let earliest = log.earliest_retained_order();
        assert!(
            earliest > 1,
            "expected rollover + eviction under concurrency"
        );
        assert_eq!(log.last_order(), total_batches);
        assert!(log.total_bytes() <= max_bytes);

        let segs_on_disk = segment_orders_on_disk(&clog_dir)?;
        assert!(segs_on_disk.len() >= 2);
        assert_eq!(segs_on_disk[0], earliest);

        for (order, digest) in &expected {
            assert_eq!(
                log.lookup_digest(*order, *order),
                (*order >= earliest).then_some(*digest)
            );
        }

        // Verify contiguous replay via fetch and after reopen with torn tail bytes.
        let slice = log.fetch(earliest - 1, 128, 4 << 20)?;
        let fetched_orders: Vec<u64> = slice.batches.iter().map(|b| b.first_order()).collect();
        assert_eq!(
            fetched_orders,
            (earliest..=total_batches).collect::<Vec<_>>()
        );

        let last_seg = clog_dir.join(format!("seg-{:020}.clog", segs_on_disk.last().unwrap()));
        drop(log);
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&last_seg)?;
        f.write_all(&[0xaa, 0xbb, 0xcc, 0xdd])?;
        f.sync_data()?;
        drop(f);

        let reopened = CatchupLog::open(clog_dir, store, max_bytes)?;
        assert_eq!(reopened.earliest_retained_order(), earliest);
        assert_eq!(reopened.last_order(), total_batches);
        let replayed = reopened.fetch(earliest - 1, 128, 4 << 20)?;
        assert_eq!(
            replayed
                .batches
                .iter()
                .map(|b| (b.first_order(), b.batch_digest()))
                .collect::<Vec<_>>(),
            expected
                .into_iter()
                .filter(|(o, _)| *o >= earliest)
                .collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn leader_panic_releases_combiner_and_wakes_waiters_with_outcome_unknown() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-panic");
        let log = Arc::new(CatchupLog::open(
            clog_dir.clone(),
            store.clone(),
            MIN_CATCHUP_BYTES,
        )?);

        log.append(&test_batch(1, 1024))?;

        // Hold `inner` briefly while one worker occupies fast-path leadership? Even simpler:
        // hold `log.inner` on main thread while worker 1 enters fast path (blocked on `inner`),
        // worker 2 & 3 queue into the combiner, then arm panic for the coalesced leader!
        let inner_hold = log.inner.lock();
        let w1_log = Arc::clone(&log);
        let w1 = thread::spawn(move || w1_log.append(&test_batch(2, 1024)));
        while !log.combiner.is_leader_active() {
            thread::yield_now();
        }

        log.combiner.inject_next_coalesced_leader_panic();
        let w2_log = Arc::clone(&log);
        let w2 = thread::spawn(move || w2_log.append(&test_batch(3, 1024)));
        let w3_log = Arc::clone(&log);
        let w3 = thread::spawn(move || w3_log.append(&test_batch(4, 1024)));
        while log.combiner.queued_len() < 2 {
            thread::yield_now();
        }
        drop(inner_hold);

        w1.join().expect("fast-path worker must not panic")?;

        // Exactly one of w2/w3 became coalesced leader and panicked; the other waited
        // and must wake cleanly with `Error::OutcomeUnknown` rather than wedging!
        let r2 = w2.join();
        let r3 = w3.join();
        let (panic_count, err_res) = match (r2, r3) {
            (Err(_), Ok(res)) => (1, res),
            (Ok(res), Err(_)) => (1, res),
            (other2, other3) => {
                panic!("expected 1 panic and 1 OutcomeUnknown, got {other2:?} / {other3:?}")
            }
        };
        assert_eq!(panic_count, 1);
        assert!(matches!(err_res, Err(Error::OutcomeUnknown(_))));
        assert!(!log.combiner.is_leader_active());

        // Subsequent append succeeds cleanly after leader panic recovery.
        log.append(&test_batch(3, 1024))?;
        assert_eq!(log.last_order(), 3);
        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened.last_order(), 3);
        Ok(())
    }

    #[test]
    fn truncate_from_commit_floor_and_get_batch_preserve_raft_safety() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-truncate");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        for order in 1..=6u64 {
            // Keep committed_order = 2 so segments containing orders > 2 are never evicted.
            log.append_with_commit_floor(&test_batch(order, 16 * 1024), 2)?;
        }
        assert!(log.sync_count() >= 6);
        assert_eq!(log.last_cursor(), Some((6, AuthorityTerm(1))));
        assert_eq!(log.get_batch(4)?.unwrap().last_order(), 4);

        // Truncating committed orders must fail closed.
        assert!(matches!(log.truncate_from(2, 2), Err(Error::Conflict(_))));
        // Truncate uncommitted suffix [4..=6].
        log.truncate_from(4, 2)?;
        assert_eq!(log.last_order(), 3);
        assert!(log.get_batch(4)?.is_none());
        assert_eq!(log.get_batch(3)?.unwrap().last_order(), 3);

        // Append replacement entry at order 4 in higher term 2.
        let mut replacement = test_batch(4, 2048);
        replacement.term = AuthorityTerm(2);
        replacement.entry_term = AuthorityTerm(2);
        replacement.prev_term = AuthorityTerm(1);
        log.append_with_commit_floor(&replacement, 2)?;
        assert_eq!(log.last_cursor(), Some((4, AuthorityTerm(2))));

        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened.last_cursor(), Some((4, AuthorityTerm(2))));
        assert_eq!(reopened.get_batch(4)?.unwrap().entry_term, AuthorityTerm(2));
        Ok(())
    }

    fn disk_segment_bytes(dir: &std::path::Path) -> Result<u64> {
        let mut total = 0u64;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with("seg-") && name.ends_with(".clog") {
                total = total.saturating_add(entry.metadata()?.len());
            }
        }
        Ok(total)
    }

    #[test]
    fn failed_unlink_keeps_segment_in_accounting_cursor_and_recovers_on_retry_and_reopen()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-failed-unlink");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        // MIN_CATCHUP_BYTES = 64 KiB -> segment_target_bytes = 32 KiB.
        // Orders 1..=2 fill seg-1 (~40 KiB, rotated), order 3 opens seg-2 (~20 KiB, total ~60 KiB <= 64 KiB).
        for order in 1..=3u64 {
            log.append(&test_batch(order, 20 * 1024))?;
        }
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![1, 3]);
        assert_eq!(log.earliest_retained_order(), 1);
        assert_eq!(log.total_bytes(), disk_segment_bytes(&clog_dir)?);
        assert!(log.total_bytes() <= MIN_CATCHUP_BYTES);
        assert_eq!(log.pending_delete_bytes(), 0);

        let seg1_path = clog_dir.join("seg-00000000000000000001.clog");
        let seg1_len = fs::metadata(&seg1_path)?.len();

        // Inject unlink failure on the append that pushes total_bytes past 64 KiB.
        log.inject_next_unlink_failures(1);
        log.append(&test_batch(4, 20 * 1024))?;

        // Already-synced append must succeed, while failed deletion stays visible to accounting,
        // live cursor, readers, and reopen.
        let disk_after_fail = disk_segment_bytes(&clog_dir)?;
        assert_eq!(log.last_order(), 4);
        assert!(seg1_path.exists());
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![1, 3]);
        assert_eq!(log.earliest_retained_order(), 1);
        assert_eq!(log.total_bytes(), disk_after_fail);
        assert!(log.total_bytes() > MIN_CATCHUP_BYTES);
        assert_eq!(log.pending_delete_bytes(), seg1_len);
        assert_eq!(log.pending_delete_count(), 1);

        let slice_before_retry = log.fetch(0, 16, 1 << 20)?;
        assert_eq!(slice_before_retry.earliest_retained_order, 1);
        assert_eq!(
            slice_before_retry
                .batches
                .iter()
                .map(|b| b.first_order())
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );

        let reopened_before_retry =
            CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened_before_retry.earliest_retained_order(), 1);
        assert_eq!(reopened_before_retry.last_order(), 4);
        assert_eq!(reopened_before_retry.total_bytes(), log.total_bytes());
        assert_eq!(reopened_before_retry.total_bytes(), disk_after_fail);
        drop(reopened_before_retry);

        // Retry while another unlink failure is still active: must surface Err and keep state intact.
        log.inject_next_unlink_failures(1);
        assert!(matches!(log.retry_pending_deletes(), Err(Error::Io(_))));
        assert!(seg1_path.exists());
        assert_eq!(log.earliest_retained_order(), 1);
        assert_eq!(log.total_bytes(), disk_after_fail);
        assert_eq!(log.pending_delete_bytes(), seg1_len);
        assert_eq!(log.pending_delete_count(), 1);

        // Now allow retry to succeed and verify cursor, accounting, disk, and reopen all converge.
        log.retry_pending_deletes()?;
        let disk_after_retry = disk_segment_bytes(&clog_dir)?;
        assert!(!seg1_path.exists());
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![3]);
        assert_eq!(log.earliest_retained_order(), 3);
        assert_eq!(log.last_order(), 4);
        assert_eq!(log.total_bytes(), disk_after_retry);
        assert!(log.total_bytes() <= MIN_CATCHUP_BYTES);
        assert_eq!(log.pending_delete_bytes(), 0);
        assert_eq!(log.pending_delete_count(), 0);
        assert!(matches!(
            log.fetch(0, 16, 1 << 20),
            Err(ref err) if CatchupLog::is_cursor_pruned(err)
        ));
        let slice_after_retry = log.fetch(2, 16, 1 << 20)?;
        assert_eq!(slice_after_retry.earliest_retained_order, 3);
        assert_eq!(
            slice_after_retry
                .batches
                .iter()
                .map(|b| b.first_order())
                .collect::<Vec<_>>(),
            vec![3, 4]
        );

        let reopened_after_retry = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened_after_retry.earliest_retained_order(), 3);
        assert_eq!(reopened_after_retry.last_order(), 4);
        assert_eq!(reopened_after_retry.total_bytes(), disk_after_retry);
        assert_eq!(reopened_after_retry.total_bytes(), log.total_bytes());
        Ok(())
    }

    #[test]
    fn failed_unlink_retries_automatically_on_next_append_without_creating_log_holes() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-auto-retry");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        for order in 1..=3u64 {
            log.append(&test_batch(order, 20 * 1024))?;
        }
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![1, 3]);

        // Fail unlink across two rotations so seg-1, seg-3, and seg-5 all coexist without any hole.
        log.inject_next_unlink_failures(2);
        log.append(&test_batch(4, 20 * 1024))?;
        log.append(&test_batch(5, 20 * 1024))?;
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![1, 3, 5]);
        assert_eq!(log.earliest_retained_order(), 1);
        assert_eq!(log.total_bytes(), disk_segment_bytes(&clog_dir)?);
        assert_eq!(log.pending_delete_count(), 1);

        // Next append clears the backlog automatically (evicting seg-1 and seg-3 in order).
        log.append(&test_batch(6, 20 * 1024))?;
        let disk_bytes = disk_segment_bytes(&clog_dir)?;
        let orders_on_disk = segment_orders_on_disk(&clog_dir)?;
        assert_eq!(orders_on_disk, vec![5]);
        assert_eq!(log.earliest_retained_order(), 5);
        assert_eq!(log.last_order(), 6);
        assert_eq!(log.total_bytes(), disk_bytes);
        assert!(log.total_bytes() <= MIN_CATCHUP_BYTES);
        assert_eq!(log.pending_delete_bytes(), 0);
        assert_eq!(log.pending_delete_count(), 0);

        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened.earliest_retained_order(), 5);
        assert_eq!(reopened.last_order(), 6);
        assert_eq!(reopened.total_bytes(), disk_bytes);
        Ok(())
    }

    #[test]
    fn failed_dir_sync_keeps_unlinked_bytes_accounted_until_durable_retry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-failed-dir-sync");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        for order in 1..=3u64 {
            log.append(&test_batch(order, 20 * 1024))?;
        }
        let seg1_path = clog_dir.join("seg-00000000000000000001.clog");
        let seg1_len = fs::metadata(&seg1_path)?.len();

        // Allow unlink of seg-1 to succeed, then fail the trailing directory sync.
        log.inject_next_dir_sync_failures(1);
        log.append(&test_batch(4, 20 * 1024))?;

        let disk_after_unlink = disk_segment_bytes(&clog_dir)?;
        assert!(!seg1_path.exists());
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![3]);
        assert_eq!(log.earliest_retained_order(), 3);
        assert_eq!(log.pending_delete_bytes(), seg1_len);
        assert_eq!(log.pending_delete_count(), 1);
        assert_eq!(log.total_bytes(), disk_after_unlink + seg1_len);
        let (unlink_attempts_before, dir_sync_attempts_before) = log.retention_fault_attempts();
        assert_eq!(unlink_attempts_before, 1);
        assert_eq!(dir_sync_attempts_before, 1);

        // Retrying finishes sync_dir durably without over-evicting seg-3.
        log.retry_pending_deletes()?;
        let (unlink_attempts_after, dir_sync_attempts_after) = log.retention_fault_attempts();
        assert_eq!(unlink_attempts_after, 1);
        assert_eq!(dir_sync_attempts_after, 2);
        assert_eq!(log.earliest_retained_order(), 3);
        assert_eq!(log.pending_delete_bytes(), 0);
        assert_eq!(log.pending_delete_count(), 0);
        assert_eq!(log.total_bytes(), disk_after_unlink);
        assert!(log.total_bytes() <= MIN_CATCHUP_BYTES);

        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened.earliest_retained_order(), 3);
        assert_eq!(reopened.last_order(), 4);
        assert_eq!(reopened.total_bytes(), disk_after_unlink);
        Ok(())
    }

    #[test]
    fn truncate_from_fails_closed_on_unlink_error_and_preserves_disk_accounting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-truncate-unlink-fail");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        for order in 1..=4u64 {
            log.append_with_commit_floor(&test_batch(order, 20 * 1024), 1)?;
        }
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![1, 3]);
        let disk_before = disk_segment_bytes(&clog_dir)?;
        assert_eq!(log.total_bytes(), disk_before);

        log.inject_next_unlink_failures(1);
        assert!(matches!(log.truncate_from(3, 1), Err(Error::Io(_))));
        assert_eq!(log.last_order(), 4);
        assert_eq!(log.total_bytes(), disk_before);
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![1, 3]);

        let reopened_after_fail =
            CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened_after_fail.last_order(), 4);
        assert_eq!(reopened_after_fail.total_bytes(), disk_before);
        drop(reopened_after_fail);

        log.truncate_from(3, 1)?;
        let disk_after = disk_segment_bytes(&clog_dir)?;
        assert_eq!(log.last_order(), 2);
        assert_eq!(log.total_bytes(), disk_after);
        assert_eq!(log.pending_delete_bytes(), 0);
        assert_eq!(segment_orders_on_disk(&clog_dir)?, vec![1]);

        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened.last_order(), 2);
        assert_eq!(reopened.total_bytes(), disk_after);
        Ok(())
    }
}
