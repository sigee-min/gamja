//! `Store` write-admission, WAL epoch commit, and watermark-triggered flush orchestration.

use std::{
    path::PathBuf,
    sync::{Arc, Weak, atomic::Ordering},
    time::{Duration, Instant},
};

use model::OrderedMutexGuard;

use super::{
    DEFAULT_KV_COMMIT_TIMEOUT, DeltaOverlayState, KvCommitFailure, KvGuard, KvOp, group_commit,
    guard::validate_and_measure_ops, soft_flush_watermark_bytes, state::FlushingEpoch,
};
use crate::{
    Error, Limits, Result,
    device::Group,
    fault::{WritePhase, must_fence},
    transaction::{
        LOCK_LEVEL_DELTA_OVERLAY, OverlayWriteGuard, Snapshot, Store, Transaction, fenced,
        lock_error, overlay_wal, read::CommittedPageReader,
    },
    tree::demand::{self, Demand, Plan, Walked},
};

impl Snapshot {
    /// Evaluate predicates against this exact ordered projection.
    pub fn kv_guards_hold(&self, guards: &[KvGuard<'_>]) -> Result<bool> {
        evaluate_guards_snapshot(self, guards)
    }
}

pub(super) fn evaluate_guards_snapshot(snap: &Snapshot, guards: &[KvGuard<'_>]) -> Result<bool> {
    for &guard in guards {
        let ok = match guard {
            KvGuard::Absent(key) => snap.get_with(key, |_| Ok(()))?.is_none(),
            KvGuard::Equal(key, expected) => {
                snap.get_with(key, |v| Ok(v == expected))? == Some(true)
            }
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn evaluate_guards_tx(tx: &mut Transaction<'_>, guards: &[KvGuard<'_>]) -> Result<bool> {
    for &guard in guards {
        let ok = match guard {
            KvGuard::Absent(key) => tx.get(key)?.is_none(),
            KvGuard::Equal(key, expected) => tx.get(key)?.as_deref() == Some(expected),
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) enum EpochBatch<'a> {
    Borrowed(&'a [KvOp<'a>]),
    /// Accepted earlier with its pages claimed: what is free now cannot refuse it.
    Accepted(&'a [KvOp<'a>]),
    Arena {
        batch: group_commit::ArenaBatch,
        wal_bytes: usize,
    },
}

impl EpochBatch<'_> {
    fn op_count(&self) -> usize {
        match self {
            Self::Borrowed(ops) | Self::Accepted(ops) => ops.len(),
            Self::Arena { batch, .. } => batch.op_count(),
        }
    }

    fn wal_bytes(&self) -> usize {
        match self {
            Self::Borrowed(ops) | Self::Accepted(ops) => ops
                .iter()
                .filter_map(|&op| overlay_wal::wal_op_bytes(op))
                .sum(),
            Self::Arena { wal_bytes, .. } => *wal_bytes,
        }
    }

    /// The edits as `(key, value length)` in key order, the last one of each key.
    fn edits(&self) -> Vec<(&[u8], Option<usize>)> {
        fn edit(op: KvOp<'_>) -> (&[u8], Option<usize>) {
            (op.key(), op.value().map(<[u8]>::len))
        }
        let mut edits: Vec<_> = match self {
            Self::Borrowed(ops) | Self::Accepted(ops) => ops.iter().map(|&op| edit(op)).collect(),
            Self::Arena { batch, .. } => batch.iter_ops().map(edit).collect(),
        };
        demand::coalesce(&mut edits);
        edits
    }
}

/// When a writer that may wait `timeout` stops waiting.
pub(super) fn deadline_after(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or(Error::InvalidArgument(
            "overlay writer timeout overflow".into(),
        ))
}

/// What making room found the batch to cost. The count in the state keeps the batch only
/// once it is appended.
pub(super) struct Room {
    pages: u64,
    /// Removals alone, with nothing pending before them.
    removal: bool,
}

/// The tree's side of a batch.
enum Counted {
    /// What it meets, to be added to what is pending.
    Plan(Plan),
    /// Its pages with nothing else pending, where memory does not allow the former.
    Alone(u64),
}

/// What a batch looked up in the tree, holding no overlay lock.
struct Looked {
    count: Counted,
    generation: u64,
    /// The epoch that was frozen when the lookup began.
    epoch: Option<Weak<FlushingEpoch>>,
}

impl Looked {
    /// Whether it still describes what `state` writes into. While one epoch is frozen
    /// only the height counts, which that epoch raises by a bounded number of levels.
    fn current(&self, state: &DeltaOverlayState, generation: Option<u64>) -> bool {
        generation == Some(self.generation)
            || matches!((&self.epoch, &state.flushing), (Some(seen), Some(now))
                if std::ptr::eq(seen.as_ptr(), Arc::as_ptr(now)))
    }
}

impl Store {
    /// Open an existing `Group` and replay any un-checkpointed embedded `RingLane::OverlayWal` records (RPO=0).
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::new(Group::open(paths)?, limits)
    }

    pub fn set_wal_group_commit_max(&self, max_ops: usize) -> Result<()> {
        if max_ops == 0 {
            return Err(Error::InvalidArgument(
                "wal_group_commit_max must be nonzero".into(),
            ));
        }
        self.inner
            .delta_overlay
            .group_committer
            .set_max_group_ops(max_ops);
        Ok(())
    }

    pub fn wal_group_commit_max(&self) -> usize {
        self.inner.delta_overlay.group_committer.max_group_ops()
    }

    pub fn overlay_flush_threshold_bytes(&self) -> usize {
        self.inner
            .delta_overlay
            .flush_threshold_bytes
            .load(Ordering::Relaxed)
    }

    pub fn overlay_soft_watermark_bytes(&self) -> usize {
        soft_flush_watermark_bytes(self.overlay_flush_threshold_bytes())
    }

    pub fn set_overlay_flush_threshold_bytes(&self, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Err(Error::InvalidArgument(
                "overlay flush threshold must be nonzero".into(),
            ));
        }
        self.inner
            .delta_overlay
            .flush_threshold_bytes
            .store(bytes, Ordering::Relaxed);
        Ok(())
    }

    pub fn overlay_pending_ops(&self) -> usize {
        self.inner
            .delta_overlay
            .pending_count
            .load(Ordering::Acquire)
    }

    pub fn overlay_pending_bytes(&self) -> usize {
        self.inner
            .delta_overlay
            .pending_bytes
            .load(Ordering::Acquire)
    }

    /// Commit a single key-value put through the canonical [`Store::commit_kv_ops`] path.
    pub fn put_kv(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.commit_kv_ops(&[KvOp::Put(key, value)], DEFAULT_KV_COMMIT_TIMEOUT)
    }

    /// Commit a single key deletion through the canonical [`Store::commit_kv_ops`] path.
    pub fn delete_kv(&self, key: &[u8]) -> Result<()> {
        self.commit_kv_ops(&[KvOp::Delete(key)], DEFAULT_KV_COMMIT_TIMEOUT)
    }

    /// Acquires a shared WAL overlay session guard, waiting while an exclusive CoW
    /// `Transaction` writer is active or waiting so WAL overlay sessions never starve CoW
    /// writers or race with them.
    pub fn begin_overlay_write_wait(&self, timeout: Duration) -> Result<OverlayWriteGuard<'_>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        // Every overlay writer passes here, holding nothing yet.
        self.reclaim_pages_if_short()?;
        let deadline = deadline_after(timeout)?;
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        if !admission.exclusive_cow_writer && admission.cow_waiters == 0 {
            admission.overlay_writers += 1;
            return Ok(OverlayWriteGuard {
                store: self,
                active: true,
            });
        }
        admission.overlay_waiters += 1;
        loop {
            let error = if admission.is_closed() {
                Some(Error::ResourceExhausted("raw store is draining".into()))
            } else if self.is_fenced() {
                Some(fenced())
            } else {
                None
            };
            if let Some(error) = error {
                admission.overlay_waiters -= 1;
                if admission.draining {
                    self.inner.changed.notify_all();
                }
                return Err(error);
            }
            if !admission.exclusive_cow_writer && admission.cow_waiters == 0 {
                admission.overlay_waiters -= 1;
                admission.overlay_writers += 1;
                return Ok(OverlayWriteGuard {
                    store: self,
                    active: true,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                admission.overlay_waiters -= 1;
                if admission.draining {
                    self.inner.changed.notify_all();
                }
                return Err(Self::raw_writer_contention(Self::RAW_WRITER_WAIT_TIMED_OUT));
            }
            let waited = admission
                .wait_timeout(&self.inner.changed, remaining)
                .map_err(|_| {
                    self.inner.fenced.store(true, Ordering::Release);
                    lock_error()
                })?;
            admission = waited.0;
        }
    }

    /// Commits pure KV mutations under a caller-held [`OverlayWriteGuard`] without re-waiting
    /// on queued CoW writers.
    pub fn commit_kv_ops_with_guard(
        &self,
        guard: &OverlayWriteGuard<'_>,
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> Result<()> {
        if !guard.active || !std::ptr::eq(guard.store.inner.as_ref(), self.inner.as_ref()) {
            return Err(Error::InvalidArgument(
                "overlay write guard belongs to another owner or is inactive".into(),
            ));
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        if ops.is_empty() {
            return Ok(());
        }
        let (added_bytes, wal_bytes) =
            validate_and_measure_ops(ops, self.overlay_wal_body_limit())?;
        let Some(wal_bytes) = wal_bytes else {
            return Err(Error::InvalidArgument(
                "oversized WAL batch requires OverlayWriteGuard::commit_kv_ops".into(),
            ));
        };
        self.inner
            .delta_overlay
            .group_committer
            .submit(self, ops, added_bytes, wal_bytes, deadline_after(timeout)?)
            .map(drop)
            .map_err(KvCommitFailure::into_error)
    }

    pub(super) fn publish_overlay_state(&self, state: &DeltaOverlayState) {
        if state.is_empty() {
            // The tree holds every accepted write now.
            self.inner
                .delta_overlay
                .claims
                .release(state.claimed_pages.swap(0, Ordering::SeqCst));
        }
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        // Publish pending_bytes before pending_count so readers observing pending_ops == 0
        // (Acquire) are guaranteed to observe pending_bytes == 0.
        self.inner
            .delta_overlay
            .pending_bytes
            .store(state.charged(), Ordering::Release);
        self.inner
            .delta_overlay
            .pending_count
            .store(state.pending_ops(), Ordering::Release);
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub fn inject_overlay_wal_sync_failure_after_write(&self) -> Result<()> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        state.wal.inject_next_sync_failure_after_write();
        Ok(())
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub fn inject_overlay_wal_checkpoint_failure(&self) -> Result<()> {
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        state.wal.inject_next_checkpoint_failure();
        Ok(())
    }

    /// Largest encoded KV batch body routed to the overlay WAL; larger batches commit via CoW.
    pub(super) fn overlay_wal_body_limit(&self) -> usize {
        overlay_wal::max_batch_body_len(self.block_container())
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub fn overlay_wal_ring_capacity(&self) -> Result<u64> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        Ok(state.wal.ring_capacity())
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub fn overlay_wal_used_bytes(&self) -> Result<u64> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        Ok(state.wal.ring_used_bytes())
    }

    pub(super) fn commit_overlay_epoch(
        &self,
        ops: &[KvOp<'_>],
        added_bytes: usize,
        deadline: Instant,
    ) -> std::result::Result<u64, KvCommitFailure> {
        self.commit_overlay_epoch_inner(EpochBatch::Borrowed(ops), added_bytes, deadline)
    }

    pub(super) fn commit_arena_overlay_epoch(
        &self,
        batch: group_commit::ArenaBatch,
        added_bytes: usize,
        wal_bytes: usize,
        deadline: Instant,
    ) -> std::result::Result<u64, KvCommitFailure> {
        let batch = EpochBatch::Arena { batch, wal_bytes };
        self.commit_overlay_epoch_inner(batch, added_bytes, deadline)
    }

    /// Make room for `batch`, or for any part of it appended instead: staging, ring
    /// space and page claims. The lock is dropped to read the tree and to wait, so
    /// callers decide their guards after this returns and keep the lock until the
    /// append.
    pub(super) fn ensure_epoch_lease<'a>(
        &'a self,
        mut state: OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
        batch: &EpochBatch<'_>,
        added_bytes: usize,
        deadline: Instant,
    ) -> Result<(
        OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
        Room,
    )> {
        let (op_count, wal_bytes, edits) = (batch.op_count(), batch.wal_bytes(), batch.edits());
        let removals = edits.iter().all(|(_, value)| value.is_none());
        let overlay = &self.inner.delta_overlay;
        let timed_out = || Self::raw_writer_contention(Self::RAW_WRITER_WAIT_TIMED_OUT);
        let mut looked: Option<Looked> = None;
        let mut pause = None;
        let (mut read, mut flushed, mut retried, mut alone) = (false, false, false, false);
        loop {
            if self.is_fenced() {
                return Err(fenced());
            }
            let generation = self.published_generation();
            let Some(tree) = looked
                .as_mut()
                .filter(|looked| looked.current(&state, generation))
            else {
                // What was read is out of date; only the first retry is free of the deadline.
                if read && Instant::now() >= deadline {
                    return Err(timed_out());
                }
                let epoch = state.flushing.as_ref().map(Arc::downgrade);
                let pending = !state.active_is_empty();
                let walked = state
                    .demand
                    .as_mut()
                    .filter(|_| pending)
                    .map(Demand::take_walked)
                    .unwrap_or_default();
                drop(state);
                let found = self.look_up(&edits, walked, epoch, alone);
                read = true;
                state = overlay.lock_state(&self.inner)?;
                match found {
                    Ok(found) => looked = found,
                    // What is pending may hold the memory the lookup lacks.
                    Err(Error::ResourceExhausted(_)) if !flushed && !state.is_empty() => {
                        if state.flushing.is_some() && pause.is_none() {
                            drop(state);
                            pause = Some(overlay.bg_flush.pause_and_wait(&self.inner)?);
                            state = overlay.lock_state(&self.inner)?;
                        }
                        self.flush_overlay_state(&mut state)?;
                        (flushed, read) = (true, false);
                    }
                    Err(Error::ResourceExhausted(_)) if !alone && state.is_empty() => {
                        (alone, read) = (true, false);
                    }
                    Err(error) => return Err(error),
                }
                continue;
            };
            let removal = removals && state.is_empty();
            let pages = self.room_for(&mut state, &mut tree.count, &edits)?;
            if pages.is_none() && !alone && state.is_empty() {
                (alone, looked, read) = (true, None, false);
                continue;
            }
            let fits = pages.is_some_and(|pages| {
                if matches!(batch, EpochBatch::Accepted(_)) {
                    overlay
                        .claims
                        .reserve_projection_room(pages, state.flushing.is_some())
                } else {
                    overlay.claims.fits(pages, removal)
                }
            });
            // Flushing writes shared leaves once, so it returns most of what is claimed.
            let accepted = matches!(batch, EpochBatch::Accepted(_));
            let credit = if accepted {
                super::PageReserve::with_projection(&overlay.claims, |p| p.map_or(0, |p| p.bytes))
            } else {
                0
            };
            let full = state.wal.needs_ring_flush(wal_bytes, credit) || !fits;
            let needed = state.staging_bytes_for_batch(op_count, added_bytes)?;
            if let Some(pages) = pages
                && fits
                && !full
                && state
                    .prepare_staging(&overlay.claims, accepted, added_bytes, needed)
                    .is_ok()
            {
                return Ok((state, Room { pages, removal }));
            }
            // Release incoming staging so it neither competes with the flush's workspace
            // nor leaks if the flush fails.
            state.resize_staging_lease(0)?;
            if state.flushing.is_some() && pause.is_none() {
                drop(state);
                pause = Some(overlay.bg_flush.pause_and_wait(&self.inner)?);
                state = overlay.lock_state(&self.inner)?;
                continue;
            }
            // A walk for dead pages pins what was replaced since it began, so the first
            // refusal, of the flush or of the batch, waits for the walk that runs now. It
            // also takes the reclaim step, which releases pages and starts a due walk.
            let walk = overlay.bg_flush.running_walk();
            let mut refused = pages.is_some() && !fits;
            if !state.is_empty() && (!flushed || Instant::now() < deadline) {
                // The flush needs memory too, and the tree it leaves is read again.
                looked = None;
                match self.flush_overlay_state(&mut state) {
                    Ok(_) => {
                        (flushed, read) = (true, false);
                        continue;
                    }
                    Err(Error::ResourceExhausted(_)) if !retried => refused = true,
                    Err(error) => return Err(error),
                }
            }
            if refused && !retried {
                retried = true;
                pause = None;
                drop(state);
                if let Some(walk) = walk {
                    overlay.bg_flush.wait_walk(walk, deadline);
                }
                self.reclaim_pages_if_short()?;
                if Instant::now() >= deadline {
                    return Err(timed_out());
                }
                state = overlay.lock_state(&self.inner)?;
                continue;
            }
            if state.wal.needs_ring_flush(wal_bytes, credit) {
                return Err(Error::ResourceExhausted("overlay reservation".into()));
            }
            let pages = pages.ok_or_else(crate::budget::exhausted)?;
            state.prepare_staging(&overlay.claims, accepted, added_bytes, needed)?;
            return Ok((state, Room { pages, removal }));
        }
    }

    pub(crate) fn published_generation(&self) -> Option<u64> {
        let published = self.inner.reads.published.load();
        published.as_ref().map(|view| view.reader.generation())
    }

    /// Read what `edits` meet in the committed tree. None if the pin was lost meanwhile.
    fn look_up(
        &self,
        edits: &[(&[u8], Option<usize>)],
        walked: Walked,
        epoch: Option<Weak<FlushingEpoch>>,
        alone: bool,
    ) -> Result<Option<Looked>> {
        let lease = |bytes| self.inner.reserve(bytes, crate::budget::io_budget_class());
        let view = self.tree_view()?;
        let reader = CommittedPageReader {
            reader: view.reader.clone(),
            inner: &self.inner,
        };
        let (tree, generation) = (view.tree, view.generation());
        let count = if alone {
            demand::count_alone(&reader, tree, edits, lease).map(Counted::Alone)
        } else {
            let edits_read = edits.iter().copied();
            lease(Plan::memory(edits.len())).and_then(|memory| {
                Plan::read::<false>(&reader, tree, generation, walked, edits_read, memory)
                    .map(Counted::Plan)
            })
        };
        if view.is_pin_revoked() {
            return Ok(None);
        }
        Ok(Some(Looked {
            count: count?,
            generation,
            epoch,
        }))
    }

    /// The claim `edits` add to the active set, or None if it has to be flushed first: its
    /// count may not take more memory, or there is nothing to add them to. Beside a frozen
    /// epoch they are claimed for any tree.
    fn room_for(
        &self,
        state: &mut DeltaOverlayState,
        count: &mut Counted,
        edits: &[(&[u8], Option<usize>)],
    ) -> Result<Option<u64>> {
        let pending = !state.active_is_empty();
        let sealed = state.demand.as_ref().is_some_and(|counted| counted.sealed);
        let plan = match count {
            Counted::Plan(plan) if !(pending && sealed) => plan,
            Counted::Alone(pages) if state.is_empty() => {
                let memory = self.inner.reserve(0, crate::budget::io_budget_class())?;
                let mut counted = Demand::new(None, false, memory);
                counted.sealed = true;
                state.demand = Some(counted);
                return Ok(Some(*pages));
            }
            _ => return Ok(None),
        };
        if let Some(epoch) = &state.flushing {
            // A branch page holds at least seven separators, so the epoch adds few levels.
            let mut levels = 1;
            let mut reach = 7u64;
            while reach <= epoch.claim.total {
                levels += 1;
                reach = reach.saturating_mul(7);
            }
            return Ok(Some(demand::any_tree(plan.height() + levels, edits)));
        }
        let mut counted = match state
            .demand
            .take()
            .filter(|counted| pending && counted.root() == plan.root())
        {
            Some(mut counted) => {
                counted.undo();
                counted
            }
            // Pending writes counted against another tree keep the pages they claimed;
            // what is added to them is claimed on its own.
            None => {
                let memory = self.inner.reserve(0, crate::budget::io_budget_class())?;
                Demand::new(plan.root(), pending, memory)
            }
        };
        let before = counted.pages();
        let applied = counted.apply(plan);
        let pages = applied.ok().map(|()| counted.pages() - before);
        state.demand = Some(counted);
        Ok(pages)
    }

    fn commit_overlay_epoch_inner(
        &self,
        batch: EpochBatch<'_>,
        added_bytes: usize,
        deadline: Instant,
    ) -> std::result::Result<u64, KvCommitFailure> {
        if self.is_fenced() {
            return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
        }
        let state = self
            .inner
            .delta_overlay
            .lock_state(&self.inner)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let (state, room) = self
            .ensure_epoch_lease(state, &batch, added_bytes, deadline)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        self.commit_locked_overlay_epoch(state, batch, room)
    }

    pub(super) fn commit_locked_overlay_epoch(
        &self,
        mut state: OrderedMutexGuard<'_, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
        batch: EpochBatch<'_>,
        room: Room,
    ) -> std::result::Result<u64, KvCommitFailure> {
        let Room { pages, removal } = room;
        let claims = &self.inner.delta_overlay.claims;
        let accepted = matches!(batch, EpochBatch::Accepted(_));
        let claim = if accepted {
            claims.prepare_projection(pages)
        } else {
            claims.claim(pages, removal)
        };
        if let Err(error) = claim {
            state.restore_staging(claims, accepted);
            return Err(KvCommitFailure::RejectedBeforeDurability(error));
        }
        let deferred = if accepted {
            super::PageReserve::with_projection(claims, |p| {
                p.map(|p| std::mem::take(&mut p.journal_backed))
            })
            .unwrap_or_default()
        } else {
            false
        };
        let wal_res = match &batch {
            EpochBatch::Borrowed(ops) | EpochBatch::Accepted(ops) => {
                state.wal.append_batch(ops, deferred)
            }
            EpochBatch::Arena { batch, wal_bytes } => {
                state
                    .wal
                    .append_batch_iter(batch.iter_ops(), batch.op_count(), *wal_bytes, false)
            }
        };
        if let Err(failure) = wal_res {
            state.restore_staging(claims, accepted);
            // A definite rejection holds no pages; any other failure fences below.
            if accepted {
                claims.finish_projection(pages, false);
            } else {
                claims.abandon(pages);
            }
            // Definite rejections precede the first WAL byte; any other failure may
            // have left a frame that recovery would replay.
            if must_fence(failure.error(), WritePhase::Staged) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(failure);
        }
        if accepted {
            claims.finish_projection(pages, true);
        }
        state.claimed_pages.fetch_add(pages, Ordering::SeqCst);
        if let Some(counted) = &mut state.demand {
            counted.keep();
        }

        // The ordinary WAL or the checked approval journal now covers the edit.
        // Publish the in-memory overlay state cleanly and never surface retryable
        // `ResourceExhausted` to callers or group-commit waiters past this point.
        let generation = self
            .publish_durable_epoch(&mut state, batch)
            .map_err(KvCommitFailure::MayBeDurable)?;

        // The epoch is now visible to readers, so
        // its outcome is settled. Flushing it into the tree is maintenance that
        // recovery or the next epoch repeats; a failure there must not report
        // the durable write as rejected. Any unrecoverable fault fences the Store.
        if let Err(err) = self.maintain_published_epoch(state)
            && must_fence(&err, WritePhase::Staged)
        {
            self.inner.fenced.store(true, Ordering::Release);
        }
        Ok(generation)
    }

    fn publish_durable_epoch(
        &self,
        state: &mut DeltaOverlayState,
        batch: EpochBatch<'_>,
    ) -> Result<u64> {
        match batch {
            EpochBatch::Borrowed(ops) | EpochBatch::Accepted(ops) => state.apply_in_memory(ops),
            EpochBatch::Arena { batch, .. } => state.apply_in_memory_iter(batch.iter_ops()),
        }
        let lease_res = state.resize_post_mutation_lease(0);
        // Overlay admission excludes all root publishers except a frozen
        // fold. Serialize with its reader swap, leaving the page writes and
        // durability waits outside the publication critical section.
        let _swap = state
            .flushing
            .as_ref()
            .map(|_| self.inner.reads.root_swap.lock());
        self.publish_overlay_state(state);
        if let Err(error) = lease_res {
            if must_fence(&error, WritePhase::Published) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(Error::OutcomeUnknown(
                format!("post-WAL overlay lease adjustment failed: {error}").into(),
            ));
        }
        self.inner
            .reads
            .published
            .load()
            .as_ref()
            .map(|view| view.reader.generation())
            .ok_or_else(|| Error::OutcomeUnknown("missing published KV root".into()))
    }

    /// Notify background flusher at the 75% soft watermark and enforce synchronous
    /// backpressure flush only at the 100% hard threshold.
    fn maintain_published_epoch<'a>(
        &'a self,
        mut state: OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
    ) -> Result<()> {
        let charged = state.charged();
        let threshold = self.overlay_flush_threshold_bytes();
        let soft_watermark = soft_flush_watermark_bytes(threshold);
        if charged >= threshold {
            if state.flushing.is_some() {
                drop(state);
                let _pause = self
                    .inner
                    .delta_overlay
                    .bg_flush
                    .pause_and_wait(&self.inner)?;
                state = self.inner.delta_overlay.lock_state(&self.inner)?;
                if state.charged() >= threshold {
                    self.flush_overlay_state(&mut state)?;
                } else if state.charged() >= soft_watermark {
                    self.inner.delta_overlay.bg_flush.notify(&self.inner);
                }
            } else {
                self.flush_overlay_state(&mut state)?;
            }
        } else if charged >= soft_watermark {
            self.inner.delta_overlay.bg_flush.notify(&self.inner);
        }
        Ok(())
    }
}
