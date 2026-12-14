//! Retention bounds, segment sizing, oldest-segment eviction, single-batch read, and tail truncation.

use super::{
    CatchupLog,
    log::{Inner, read_verified_frame_from_file, sync_dir},
};
use contracts::replication::ReplicatedBatch;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) const MIN_CATCHUP_BYTES: u64 = 64 * 1024;

#[cfg(test)]
#[derive(Default)]
pub(super) struct RetentionFaults {
    pub(super) fail_next_unlinks: usize,
    pub(super) fail_next_dir_syncs: usize,
    pub(super) unlink_attempts: usize,
    pub(super) dir_sync_attempts: usize,
    /// Fail the next tail `set_len` calls (the file keeps its full length).
    pub(super) fail_next_tail_cuts: usize,
    /// Fail the next tail `sync_all` calls after a successful `set_len`.
    pub(super) fail_next_tail_syncs: usize,
}

/// Tracks catch-up filesystem mutations (segment unlinks and tail cuts) that are visible but
/// not yet durably known on disk.
#[derive(Default)]
pub(super) struct PendingDeletions {
    /// Bytes of already-unlinked segments awaiting a durable `sync_dir(dir)`.
    pub(super) unlinked_bytes: u64,
    /// Number of already-unlinked segments awaiting a durable `sync_dir(dir)`.
    pub(super) unlinked_count: usize,
    /// True whenever an unlink has occurred since the last durable `sync_dir(dir)`.
    pub(super) needs_dir_sync: bool,
    /// Tail segment shortened by a truncation whose `sync_all` has not yet succeeded.
    pub(super) tail_sync: Option<PathBuf>,
    /// Highest `max_evictable_order` authorized by a retention pass that left pending work.
    pub(super) retry_evictable_order: u64,
    #[cfg(test)]
    pub(super) faults: RetentionFaults,
}

impl PendingDeletions {
    pub(super) fn record_unlinked(&mut self, file_len: u64) {
        self.unlinked_bytes = self.unlinked_bytes.saturating_add(file_len);
        self.unlinked_count = self.unlinked_count.saturating_add(1);
        self.needs_dir_sync = true;
    }

    pub(super) fn clear_dir_sync(&mut self) {
        self.unlinked_bytes = 0;
        self.unlinked_count = 0;
        self.needs_dir_sync = false;
    }

    pub(super) fn note_retry_evictable_order(&mut self, max_evictable_order: u64) {
        self.retry_evictable_order = self.retry_evictable_order.max(max_evictable_order);
    }
}

impl Inner {
    pub(super) fn total_bytes(&self) -> u64 {
        self.retained_bytes
            .saturating_add(self.pending_deletes.unlinked_bytes)
    }

    pub(super) fn pending_delete_bytes(&self) -> u64 {
        let failed_unlink_bytes = self
            .segments
            .iter()
            .filter(|seg| seg.eviction_pending)
            .map(|seg| seg.file_len)
            .fold(0u64, u64::saturating_add);
        failed_unlink_bytes.saturating_add(self.pending_deletes.unlinked_bytes)
    }

    pub(super) fn pending_delete_count(&self) -> usize {
        let failed_unlink_count = self
            .segments
            .iter()
            .filter(|seg| seg.eviction_pending)
            .count();
        failed_unlink_count.saturating_add(self.pending_deletes.unlinked_count)
    }

    pub(super) fn has_pending_unlinks(&self) -> bool {
        self.segments.iter().any(|seg| seg.eviction_pending)
    }
}

pub(super) fn validate_max_bytes(max_bytes: u64) -> Result<()> {
    if max_bytes < MIN_CATCHUP_BYTES {
        return Err(Error::InvalidArgument(
            "catchup log max_bytes must be at least 64 KiB".into(),
        ));
    }
    Ok(())
}

pub(super) fn segment_target_bytes(max_bytes: u64) -> u64 {
    (max_bytes / 4).clamp(MIN_CATCHUP_BYTES / 2, 4 * 1024 * 1024)
}

fn unlink_segment_file(path: &Path, pending: &mut PendingDeletions) -> Result<()> {
    #[cfg(test)]
    {
        pending.faults.unlink_attempts = pending.faults.unlink_attempts.saturating_add(1);
        if pending.faults.fail_next_unlinks > 0 {
            pending.faults.fail_next_unlinks -= 1;
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected catchup segment unlink failure",
            )));
        }
    }
    #[cfg(not(test))]
    let _ = pending;

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::Io(err)),
    }
}

fn check_dir_sync_fault(pending: &mut PendingDeletions) -> Result<()> {
    #[cfg(test)]
    {
        pending.faults.dir_sync_attempts = pending.faults.dir_sync_attempts.saturating_add(1);
        if pending.faults.fail_next_dir_syncs > 0 {
            pending.faults.fail_next_dir_syncs -= 1;
            return Err(Error::Io(std::io::Error::other(
                "injected catchup retention dir sync failure",
            )));
        }
    }
    #[cfg(not(test))]
    let _ = pending;
    Ok(())
}

fn sync_retention_dir(dir: &Path, inner_mutex: &Mutex<Inner>) -> Result<()> {
    check_dir_sync_fault(&mut inner_mutex.lock().pending_deletes)?;
    sync_dir(dir)?;
    inner_mutex.lock().pending_deletes.clear_dir_sync();
    Ok(())
}

/// Evict oldest closed segments whose `last_order <= max_evictable_order` until
/// `retained_bytes <= max_bytes` (always retaining >= 1 segment), keeping failed
/// unlinks in `inner.segments` + accounting and retaining unlinked bytes until
/// `sync_dir(dir)` durably succeeds.
pub(super) fn evict_excess_segments(
    dir: &Path,
    inner_mutex: &Mutex<Inner>,
    max_bytes: u64,
    max_evictable_order: u64,
) -> Result<()> {
    // Finish any previously failed directory sync before deciding whether more
    // segments must be unlinked.
    if inner_mutex.lock().pending_deletes.needs_dir_sync
        && let Err(err) = sync_retention_dir(dir, inner_mutex)
    {
        let mut inner = inner_mutex.lock();
        if inner.retained_bytes > max_bytes
            && inner.segments.len() > 1
            && inner
                .segments
                .front()
                .is_some_and(|oldest| oldest.last_order <= max_evictable_order)
        {
            inner
                .pending_deletes
                .note_retry_evictable_order(max_evictable_order);
        }
        return Err(err);
    }

    let (unlink_err, needs_dir_sync) = {
        let mut inner = inner_mutex.lock();
        let mut unlink_err = None;
        while inner.segments.len() > 1 {
            let Some(oldest) = inner.segments.front() else {
                break;
            };
            let should_evict = inner.retained_bytes > max_bytes || oldest.eviction_pending;
            if !should_evict || oldest.last_order > max_evictable_order {
                break;
            }
            let path = oldest.path.clone();
            match unlink_segment_file(&path, &mut inner.pending_deletes) {
                Ok(()) => {
                    if let Some(evicted) = inner.segments.pop_front() {
                        inner.retained_bytes =
                            inner.retained_bytes.saturating_sub(evicted.file_len);
                        inner.pending_deletes.record_unlinked(evicted.file_len);
                    }
                    inner.earliest_retained_order =
                        inner.segments.front().map_or(0, |s| s.first_order);
                }
                Err(err) => {
                    if let Some(front) = inner.segments.front_mut() {
                        front.eviction_pending = true;
                    }
                    inner
                        .pending_deletes
                        .note_retry_evictable_order(max_evictable_order);
                    unlink_err = Some(err);
                    // Stop oldest-first eviction on the first unlink failure so we
                    // never delete a newer segment and create a hole in retained orders.
                    break;
                }
            }
        }
        if unlink_err.is_none() && !inner.has_pending_unlinks() {
            inner.pending_deletes.retry_evictable_order = 0;
        }
        (unlink_err, inner.pending_deletes.needs_dir_sync)
    };

    let dir_sync_err = if needs_dir_sync {
        sync_retention_dir(dir, inner_mutex).err()
    } else {
        None
    };

    if let Some(err) = dir_sync_err {
        return Err(err);
    }
    if let Some(err) = unlink_err {
        return Err(err);
    }
    Ok(())
}

/// Read and verify the retained [`ReplicatedBatch`] containing `order`, if present.
pub(super) fn read_batch_at(log: &CatchupLog, order: u64) -> Result<Option<ReplicatedBatch>> {
    let target = {
        let guard = log.inner.lock();
        let seg_pos = guard.segments.partition_point(|seg| seg.last_order < order);
        let Some(seg) = guard.segments.get(seg_pos) else {
            return Ok(None);
        };
        if order < seg.first_order {
            return Ok(None);
        }
        let frame_pos = seg.frames.partition_point(|f| f.last_order < order);
        seg.frames
            .get(frame_pos)
            .filter(|f| f.first_order <= order && order <= f.last_order)
            .map(|f| (seg.path.clone(), f.clone()))
    };
    let Some((path, frame_idx)) = target else {
        return Ok(None);
    };
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if frame_idx.last_order < log.earliest_retained_order() {
                return Ok(None);
            }
            return Err(Error::Io(err));
        }
        Err(err) => return Err(Error::Io(err)),
    };
    Ok(Some(read_verified_frame_from_file(
        u64::MAX,
        &mut file,
        &frame_idx,
        &log.store,
    )?))
}

/// Validated, side-effect-free plan for cutting the uncommitted catch-up suffix.
struct TruncationPlan {
    /// Whole newest segments whose every order is `>= from_order`, unlinked newest first.
    drop_segments: usize,
    /// Cut inside the surviving tail segment: `(frames kept, new file length)`.
    tail_cut: Option<(usize, u64)>,
}

/// Preflight every truncation rule against the live index without touching it or the disk.
fn plan_truncation(inner: &Inner, from_order: u64) -> Result<TruncationPlan> {
    let split_pos = inner
        .segments
        .partition_point(|seg| seg.last_order < from_order);
    let mut drop_segments = inner.segments.len() - split_pos;
    let mut tail_cut = None;
    if let Some(seg) = inner.segments.get(split_pos)
        && seg.first_order < from_order
    {
        let keep = seg.frames.partition_point(|f| f.last_order < from_order);
        let cut = seg.frames.get(keep).ok_or_else(|| {
            Error::Corruption("catchup segment bounds disagree with its frame index".into())
        })?;
        // `keep == 0` implies `cut.first_order == seg.first_order < from_order`, so every
        // accepted cut keeps at least one frame and lands exactly on a frame boundary.
        if cut.first_order < from_order {
            return Err(Error::Conflict(
                "cannot truncate inside a multi-entry catchup frame".into(),
            ));
        }
        drop_segments -= 1;
        tail_cut = Some((keep, cut.offset));
    }
    Ok(TruncationPlan {
        drop_segments,
        tail_cut,
    })
}

/// Make every visible-but-unsynced truncation mutation durable: first the directory (unlinked
/// suffix segments), then the shortened tail file. Each step clears its pending state only on
/// success, so a failure keeps it pending for the next truncation replay.
fn flush_pending_durability(dir: &Path, inner: &mut Inner, syncs: &AtomicU64) -> Result<()> {
    if inner.pending_deletes.needs_dir_sync {
        check_dir_sync_fault(&mut inner.pending_deletes)?;
        sync_dir(dir)?;
        inner.pending_deletes.clear_dir_sync();
    }
    if let Some(path) = inner.pending_deletes.tail_sync.clone() {
        check_tail_fault(&mut inner.pending_deletes, TailFault::Sync)?;
        match OpenOptions::new().write(true).open(&path) {
            Ok(file) => {
                file.sync_all()?;
                syncs.fetch_add(1, Ordering::Relaxed);
            }
            // A later truncation unlinked the segment and the directory sync above made that
            // durable, so no shortened tail remains to sync.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(Error::Io(err)),
        }
        inner.pending_deletes.tail_sync = None;
    }
    Ok(())
}

/// Shorten the tail segment file, publishing the index cut exactly when the file shrinks.
///
/// A failed `set_len` leaves file and index untouched. Once `set_len` succeeds the cut frames
/// are gone from the visible file, so the index is cut and the tail is recorded as pending
/// durability before `sync_all`; a failed sync then reports the error with index and visible
/// file agreeing, and the replayed truncation flushes the pending sync before anything else.
fn cut_tail_segment(
    dir: &Path,
    inner: &mut Inner,
    keep: usize,
    new_len: u64,
    syncs: &AtomicU64,
) -> Result<()> {
    let tail = inner
        .segments
        .back()
        .ok_or_else(|| Error::Corruption("missing tail catchup segment".into()))?;
    let file = OpenOptions::new().read(true).write(true).open(&tail.path)?;
    check_tail_fault(&mut inner.pending_deletes, TailFault::Cut)?;
    file.set_len(new_len)?;

    let tail = inner
        .segments
        .back_mut()
        .ok_or_else(|| Error::Corruption("missing tail catchup segment".into()))?;
    let removed_bytes = tail.file_len.saturating_sub(new_len);
    tail.frames.truncate(keep);
    tail.file_len = new_len;
    tail.last_order = tail.frames.last().map_or(0, |f| f.last_order);
    inner.retained_bytes = inner.retained_bytes.saturating_sub(removed_bytes);
    inner.last_order = tail.last_order;
    inner.pending_deletes.tail_sync = Some(tail.path.clone());
    drop(file);

    flush_pending_durability(dir, inner, syncs)
}

#[derive(Clone, Copy)]
enum TailFault {
    Cut,
    Sync,
}

fn check_tail_fault(pending: &mut PendingDeletions, fault: TailFault) -> Result<()> {
    #[cfg(test)]
    {
        let budget = match fault {
            TailFault::Cut => &mut pending.faults.fail_next_tail_cuts,
            TailFault::Sync => &mut pending.faults.fail_next_tail_syncs,
        };
        if *budget > 0 {
            *budget -= 1;
            return Err(Error::Io(std::io::Error::other(
                "injected catchup tail truncation failure",
            )));
        }
    }
    #[cfg(not(test))]
    let _ = (pending, fault);
    Ok(())
}

/// Durably truncate all uncommitted frames with `order >= from_order` (`from_order > committed_order`).
///
/// Ordering is crash- and failure-atomic per step:
/// 1. Every rule is preflighted by [`plan_truncation`]; a rejected cut changes nothing.
/// 2. Whole suffix segments are unlinked newest first; each leaves the index only after its
///    file is unlinked, so a failed unlink never hides data that still exists.
/// 3. The directory is synced before the tail is shortened, so a crash can never resurrect a
///    newer segment above a shortened tail and open an order gap on reopen.
/// 4. The tail cut is published by [`cut_tail_segment`] exactly when the file shrinks.
///
/// Every step is idempotent, and any directory or tail sync left pending by an earlier failure
/// is flushed by [`flush_pending_durability`] before anything else (including the no-op early
/// return), so a replayed truncation is either durable or returns the error.
pub(super) fn truncate_segments_from(
    dir: &Path,
    inner: &mut Inner,
    from_order: u64,
    committed_order: u64,
    syncs: &AtomicU64,
) -> Result<()> {
    if from_order <= committed_order {
        return Err(Error::Conflict(
            "cannot truncate committed Raft log entries".into(),
        ));
    }
    flush_pending_durability(dir, inner, syncs)?;
    if inner.last_order < from_order {
        return Ok(());
    }
    let plan = plan_truncation(inner, from_order)?;

    inner.active_file = None;
    for _ in 0..plan.drop_segments {
        let Some(path) = inner.segments.back().map(|seg| seg.path.clone()) else {
            break;
        };
        unlink_segment_file(&path, &mut inner.pending_deletes)?;
        if let Some(seg) = inner.segments.pop_back() {
            inner.retained_bytes = inner.retained_bytes.saturating_sub(seg.file_len);
            inner.pending_deletes.record_unlinked(seg.file_len);
        }
        inner.earliest_retained_order = inner.segments.front().map_or(0, |s| s.first_order);
        inner.last_order = inner.segments.back().map_or(0, |s| s.last_order);
    }

    flush_pending_durability(dir, inner, syncs)?;

    if let Some((keep, new_len)) = plan.tail_cut {
        cut_tail_segment(dir, inner, keep, new_len, syncs)?;
    }

    inner.pending_deletes.retry_evictable_order = inner
        .pending_deletes
        .retry_evictable_order
        .min(committed_order);
    if inner.segments.len() <= 1 {
        for seg in &mut inner.segments {
            seg.eviction_pending = false;
        }
    }
    Ok(())
}
