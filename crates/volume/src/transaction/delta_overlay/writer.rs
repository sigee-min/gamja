//! `Store` write-admission, WAL epoch commit, and watermark-triggered flush orchestration.

use std::{
    path::PathBuf,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use model::OrderedMutexGuard;

use super::{
    DEFAULT_KV_COMMIT_TIMEOUT, DeltaOverlayState, KvCommitFailure, KvGuard, KvOp, group_commit,
    guard::validate_and_measure_ops, soft_flush_watermark_bytes,
};
use crate::{
    Error, Limits, Result,
    device::Group,
    fault::{WritePhase, must_fence},
    transaction::{
        LOCK_LEVEL_DELTA_OVERLAY, OverlayWriteGuard, Snapshot, Store, Transaction, fenced,
        lock_error, overlay_wal,
    },
    tree::Tree,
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
    Arena {
        batch: group_commit::ArenaBatch,
        wal_bytes: usize,
    },
}

impl EpochBatch<'_> {
    /// Tree pages the puts can need; removals write only copies.
    fn claimed_pages(&self) -> u64 {
        fn cost(op: KvOp<'_>) -> u64 {
            op.value()
                .map_or(0, |value| Tree::row_cost(op.key().len(), value.len(), 1))
        }
        Tree::pages_for(match self {
            Self::Borrowed(ops) => ops.iter().map(|&op| cost(op)).sum(),
            Self::Arena { batch, .. } => batch.iter_ops().map(cost).sum(),
        })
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
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument(
                "overlay writer timeout overflow".into(),
            ))?;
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
        _timeout: Duration,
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
            .submit(self, ops, added_bytes, wal_bytes)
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
    ) -> std::result::Result<u64, KvCommitFailure> {
        self.commit_overlay_epoch_inner(EpochBatch::Borrowed(ops), added_bytes)
    }

    pub(super) fn commit_arena_overlay_epoch(
        &self,
        batch: group_commit::ArenaBatch,
        added_bytes: usize,
        wal_bytes: usize,
    ) -> std::result::Result<u64, KvCommitFailure> {
        self.commit_overlay_epoch_inner(EpochBatch::Arena { batch, wal_bytes }, added_bytes)
    }

    pub(super) fn ensure_epoch_lease<'a>(
        &'a self,
        mut state: OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
        op_count: usize,
        added_bytes: usize,
    ) -> Result<OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>> {
        let staging_needed = state.staging_bytes_for_batch(op_count, added_bytes)?;
        if state.resize_staging_lease(staging_needed).is_ok() {
            return Ok(state);
        }
        if state.flushing.is_some() {
            drop(state);
            let _pause = self
                .inner
                .delta_overlay
                .bg_flush
                .pause_and_wait(&self.inner)?;
            state = self.inner.delta_overlay.lock_state(&self.inner)?;
            if self.is_fenced() {
                return Err(fenced());
            }
            let refreshed = state.staging_bytes_for_batch(op_count, added_bytes)?;
            if state.resize_staging_lease(refreshed).is_ok() {
                return Ok(state);
            }
        }
        if !state.is_empty() {
            self.flush_overlay_state(&mut state)?;
        }
        let needed = state.staging_bytes_for_batch(op_count, added_bytes)?;
        state.resize_staging_lease(needed)?;
        Ok(state)
    }

    fn commit_overlay_epoch_inner(
        &self,
        batch: EpochBatch<'_>,
        added_bytes: usize,
    ) -> std::result::Result<u64, KvCommitFailure> {
        if self.is_fenced() {
            return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
        }
        let op_count = match &batch {
            EpochBatch::Borrowed(ops) => ops.len(),
            EpochBatch::Arena { batch, .. } => batch.op_count(),
        };
        let state = self
            .inner
            .delta_overlay
            .lock_state(&self.inner)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let state = self
            .ensure_epoch_lease(state, op_count, added_bytes)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        self.commit_locked_overlay_epoch(state, batch, op_count, added_bytes)
    }

    pub(super) fn prepare_wal_space(
        &self,
        state: &mut DeltaOverlayState,
        op_count: usize,
        added_bytes: usize,
        batch_wal_bytes: usize,
        pages: u64,
    ) -> std::result::Result<(), KvCommitFailure> {
        // Flushing writes shared leaves once, so it returns most of what is claimed.
        if !state.is_empty()
            && (state.wal.needs_ring_flush(batch_wal_bytes)
                || !self.inner.delta_overlay.claims.fits(pages))
        {
            // Release incoming staging before preflush so it neither competes
            // with B+Tree workspace budget nor leaks if the preflush fails.
            state
                .resize_staging_lease(0)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            self.flush_overlay_state(state)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            let needed = state
                .staging_bytes_for_batch(op_count, added_bytes)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            state
                .resize_staging_lease(needed)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        }

        Ok(())
    }

    pub(super) fn commit_locked_overlay_epoch(
        &self,
        mut state: OrderedMutexGuard<'_, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
        batch: EpochBatch<'_>,
        op_count: usize,
        added_bytes: usize,
    ) -> std::result::Result<u64, KvCommitFailure> {
        let batch_wal_bytes = match &batch {
            EpochBatch::Borrowed(ops) => ops
                .iter()
                .filter_map(|&op| overlay_wal::wal_op_bytes(op))
                .sum(),
            EpochBatch::Arena { wal_bytes, .. } => *wal_bytes,
        };
        let pages = batch.claimed_pages();
        self.prepare_wal_space(&mut state, op_count, added_bytes, batch_wal_bytes, pages)?;
        self.inner
            .delta_overlay
            .claims
            .claim(pages)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        state.claimed_pages.fetch_add(pages, Ordering::SeqCst);
        let wal_res = match &batch {
            EpochBatch::Borrowed(ops) => state.wal.append_batch(ops),
            EpochBatch::Arena { batch, wal_bytes } => {
                state
                    .wal
                    .append_batch_iter(batch.iter_ops(), batch.op_count(), *wal_bytes)
            }
        };
        if let Err(failure) = wal_res {
            let _ = state.resize_staging_lease(0);
            // A definite rejection holds no pages; any other failure fences below.
            self.inner.delta_overlay.claims.abandon(pages);
            state.claimed_pages.fetch_sub(pages, Ordering::SeqCst);
            // Definite rejections precede the first WAL byte; any other failure may
            // have left a frame that recovery would replay.
            if must_fence(failure.error(), WritePhase::Staged) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(failure);
        }

        // Durability point passed: `OverlayWal::append_batch` synced this batch.
        // Publish the in-memory overlay state cleanly and never surface retryable
        // `ResourceExhausted` to callers or group-commit waiters past this point.
        let generation = self
            .publish_durable_epoch(&mut state, batch)
            .map_err(KvCommitFailure::MayBeDurable)?;

        // Published: the epoch is durable in the WAL and visible to readers, so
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
            EpochBatch::Borrowed(ops) => state.apply_in_memory(ops),
            EpochBatch::Arena { batch, .. } => state.apply_in_memory_iter(batch.iter_ops()),
        }
        let lease_res = state.resize_post_mutation_lease(0);
        // Overlay admission excludes CoW writers. An in-flight background flush
        // alone can publish a new root under us, so hold its group lock across
        // publication and generation capture only while that flush is active.
        let _root = state
            .flushing
            .is_some()
            .then(|| self.inner.lock_group())
            .transpose()
            .map_err(|error| {
                Error::OutcomeUnknown(format!("post-WAL root lock failed: {error}").into())
            })?;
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
