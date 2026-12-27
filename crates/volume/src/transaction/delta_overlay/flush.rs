use std::sync::atomic::Ordering;

use super::{
    DEFAULT_FLUSH_WAIT, DeltaOverlayState, OverlayFlushStats, OverlayMap, claims::EpochClaim,
    snapshot::OverlayRawIter, state::FlushingEpoch,
};
use crate::{
    Error, Result,
    budget::Budget,
    device::Group,
    fault::{WritePhase, must_fence},
    transaction::{Store, fenced, reserve_batch_scratch, reserve_working_in},
    tree::{self, Mutation, Tree},
};

/// Stream sorted overlay entries into a reusable bounded `Mutation` chunk buffer to avoid
/// materializing a merged map or copying payload bytes.
fn for_each_mutation_chunk<'a>(
    entries: impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    hint_len: usize,
    max_chunk_ops: usize,
    max_chunk_bytes: usize,
    mut flush_chunk: impl FnMut(&[Mutation<'a>]) -> Result<()>,
) -> Result<()> {
    if hint_len == 0 {
        return Ok(());
    }
    let mut chunk: Vec<Mutation<'a>> = Vec::with_capacity(hint_len.min(max_chunk_ops));
    let mut chunk_bytes = 0usize;
    for (key, value) in entries {
        let entry_bytes = key.len() + value.map_or(0, <[u8]>::len);
        if !chunk.is_empty()
            && (chunk.len() >= max_chunk_ops || chunk_bytes + entry_bytes > max_chunk_bytes)
        {
            flush_chunk(&chunk)?;
            chunk.clear();
            chunk_bytes = 0;
        }
        chunk.push(Mutation { key, value });
        chunk_bytes += entry_bytes;
    }
    if !chunk.is_empty() {
        flush_chunk(&chunk)?;
    }
    Ok(())
}

/// A failed direct overlay application into `Group`, classified by the Volume
/// write-phase policy ([`must_fence`]).
pub(super) struct DirectFlushError {
    pub(super) error: Error,
    /// The Group may hold a partial or published write the owner can no longer serve
    /// from without a reopen and WAL replay.
    pub(super) fence: bool,
}

/// Direct `Tree::apply_batch` application into a locked `Group`, outside a `Transaction`.
///
/// Holds the fixed working lease for the whole flush and leases each chunk's batch scratch
/// through [`reserve_batch_scratch`], halving a chunk that the budget or the free pages
/// cannot cover.
struct DirectApply<'g> {
    group: &'g mut Group,
    budget: &'g Budget,
    tree: Tree,
    /// Progress of the chunk in flight when an error surfaced.
    phase: WritePhase,
    /// A chunk root already reached `commit_app_data`.
    published: bool,
    /// No reader or cache exists yet, so retired pages can return between chunks.
    unshared: bool,
}

impl DirectApply<'_> {
    fn apply(&mut self, chunk: &[Mutation<'_>]) -> Result<()> {
        let scratch = match reserve_batch_scratch(self.budget, chunk.len()) {
            Ok(lease) => lease,
            Err(Error::ResourceExhausted(_)) if chunk.len() > 1 => return self.halve(chunk),
            Err(error) => {
                self.phase = WritePhase::Admission;
                return Err(error);
            }
        };
        self.phase = WritePhase::Staged;
        let mut retired = Vec::new();
        let updated = match self
            .tree
            .apply_batch_retiring(&mut *self.group, chunk, &mut retired)
        {
            // As the live flush does: a smaller batch holds fewer copies at once.
            Err(Error::ResourceExhausted(_)) if chunk.len() > 1 => {
                self.group.rollback_uncommitted()?;
                drop(scratch);
                return self.halve(chunk);
            }
            result => result?,
        };
        if updated.root() != self.tree.root() {
            self.phase = WritePhase::Published;
            let generation = self.group.commit_app_data(updated.root())?;
            self.published = true;
            self.tree = updated;
            self.group.pages.retire(generation, retired);
            if self.unshared {
                self.group.release_unshared_pages()?;
            }
        }
        Ok(())
    }

    fn halve(&mut self, chunk: &[Mutation<'_>]) -> Result<()> {
        let (head, tail) = chunk.split_at(chunk.len() / 2);
        self.apply(head)?;
        self.apply(tail)
    }

    fn fail(self, error: Error) -> DirectFlushError {
        let phase = if self.published {
            WritePhase::Published
        } else {
            self.phase
        };
        // Uncommitted pages of a failed batch are discarded like a transaction rollback;
        // a rollback that cannot run leaves the Group unusable without a reopen.
        let rollback_failed =
            matches!(self.phase, WritePhase::Staged) && self.group.rollback_uncommitted().is_err();
        DirectFlushError {
            fence: must_fence(&error, phase) || rollback_failed || self.group.is_fenced(),
            error,
        }
    }
}

fn apply_chunks_into_group<'a>(
    group: &mut Group,
    budget: &Budget,
    hint_len: usize,
    entries: impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    unshared: bool,
) -> std::result::Result<(), DirectFlushError> {
    if hint_len == 0 {
        return Ok(());
    }
    let limits = budget.limits();
    let max_chunk_bytes =
        (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
    let max_chunk_ops = ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024)
        .max(1)
        .min(limits.max_write_operations.max(1));

    let mut direct = DirectApply {
        tree: Tree::new(group.root()),
        group,
        budget,
        phase: WritePhase::Admission,
        published: false,
        unshared,
    };
    let result = reserve_working_in(budget).and_then(|_working| {
        for_each_mutation_chunk(entries, hint_len, max_chunk_ops, max_chunk_bytes, |chunk| {
            direct.apply(chunk)
        })
    });
    result.map_err(|error| direct.fail(error))
}

/// Apply recovered overlay mutations directly into `Group` during `Store::new` startup.
/// A failure leaves the overlay WAL unsettled so the next open replays it.
pub(super) fn flush_recovered_into_group(
    group: &mut Group,
    budget: &Budget,
    entries: &OverlayMap,
) -> Result<()> {
    apply_chunks_into_group(
        group,
        budget,
        entries.len(),
        entries.iter().map(|(k, v)| (k.as_ref(), v.as_deref())),
        true,
    )
    .map_err(|failure| failure.error)
}

/// Apply a single recovered op directly into `Group` when even one op exceeds the recovery budget.
pub(super) fn flush_single_recovered_op_into_group(
    group: &mut Group,
    budget: &Budget,
    key: &[u8],
    value: Option<&[u8]>,
) -> Result<()> {
    apply_chunks_into_group(group, budget, 1, std::iter::once((key, value)), true)
        .map_err(|failure| failure.error)
}

fn flush_overlay_into_group(
    group: &mut Group,
    budget: &Budget,
    state: &DeltaOverlayState,
) -> std::result::Result<(), DirectFlushError> {
    apply_chunks_into_group(
        group,
        budget,
        state.pending_ops(),
        OverlayRawIter::from_state(&state.runs, state.hot.as_deref(), state.flushing.as_deref()),
        false,
    )
}

impl Store {
    pub(crate) fn sync_projection(&self) -> Result<()> {
        // The checkpoint already pinned its visible prefix. Later frames
        // keep their own barrier even if this flush included them.
        let target = self
            .inner
            .delta_overlay
            .lock_state(&self.inner)?
            .wal
            .pending_target();
        if let Some((ring, seq)) = target {
            ring.sync_frames()
                .inspect_err(|_| self.inner.fenced.store(true, Ordering::Release))?;
            self.inner
                .delta_overlay
                .lock_state(&self.inner)?
                .wal
                .synced_through(seq);
        }
        Ok(())
    }

    pub(super) fn drain_projection(&self, state: &mut DeltaOverlayState) -> Result<()> {
        state
            .wal
            .sync_pending()
            .inspect_err(|_| self.inner.fenced.store(true, Ordering::Release))
    }

    pub fn flush_delta_overlay(&self) -> Result<OverlayFlushStats> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let _guard = self.begin_overlay_write_wait(DEFAULT_FLUSH_WAIT)?;
        let _pause = self
            .inner
            .delta_overlay
            .bg_flush
            .pause_and_wait(&self.inner)?;
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        self.flush_overlay_state(&mut state)
    }

    pub(crate) fn with_paused_bg_flush<T>(
        &self,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _pause = self
            .inner
            .delta_overlay
            .bg_flush
            .pause_and_wait(&self.inner)?;
        operation()
    }

    pub(crate) fn flush_delta_overlay_under_writer(&self, nonblocking: bool) -> Result<()> {
        if !self.inner.delta_overlay.has_pending() {
            return Ok(());
        }
        if nonblocking {
            let Some(mut state) = self.inner.delta_overlay.try_lock_state(&self.inner)? else {
                return Err(Store::raw_writer_contention(Store::RAW_WRITER_BUSY));
            };
            if state.flushing.is_some() {
                return Err(Store::raw_writer_contention(Store::RAW_WRITER_BUSY));
            }
            if !state.is_empty() {
                self.flush_overlay_state_inner(&mut state, false)?;
            }
        } else {
            let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
            if !state.is_empty() {
                self.flush_overlay_state_inner(&mut state, false)?;
            }
        }
        Ok(())
    }

    /// Flush any pending delta overlay once `Store::drain` has closed admission and joined
    /// the background flusher.
    pub(crate) fn flush_delta_overlay_drained(&self) -> Result<()> {
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        if state.is_empty() {
            return Ok(());
        }
        let mut group = self.inner.lock_group()?;
        if let Err(failure) = flush_overlay_into_group(&mut group, &self.inner.budget, &state) {
            // Fence under the Group lock so no caller observes a poisoned Group behind
            // an unfenced Store; pre-write refusals stay retryable.
            if failure.fence {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(failure.error);
        }
        self.inner.refresh_reserve_exhausted(&group);
        self.settle_cleared_overlay(&mut state)
    }

    pub(super) fn flush_overlay_state(
        &self,
        state: &mut DeltaOverlayState,
    ) -> Result<OverlayFlushStats> {
        self.flush_overlay_state_inner(state, true)
    }

    fn flush_overlay_state_inner(
        &self,
        state: &mut DeltaOverlayState,
        acquire_flush_permit: bool,
    ) -> Result<OverlayFlushStats> {
        // The background flush owns a frozen epoch; a synchronous flush does not run
        // beside it.
        if state.flushing.is_some() {
            return Err(Error::Conflict(
                "background overlay flush holds an epoch".into(),
            ));
        }
        if state.is_empty() {
            return Ok(OverlayFlushStats {
                flushed_ops: 0,
                flushed_bytes: 0,
                generation: self.generation()?,
            });
        }
        self.drain_projection(state)?;
        let flushed_ops = state.pending_ops();
        let flushed_bytes = state.charged();
        let generation = match self.commit_overlay_iter(
            OverlayRawIter::from_state(&state.runs, state.hot.as_deref(), None),
            flushed_ops,
            acquire_flush_permit,
            // Writers wait for this flush; the emptied overlay releases the claims.
            None,
        ) {
            Ok(gen_num) => gen_num,
            Err(commit_err) => return Err(commit_err.error),
        };
        self.settle_cleared_overlay(state)?;
        Ok(OverlayFlushStats {
            flushed_ops,
            flushed_bytes,
            generation,
        })
    }

    /// Clear and publish the emptied overlay state before checkpointing the WAL so
    /// readers never observe stale cleared entries if settlement fails.
    fn settle_cleared_overlay(&self, state: &mut DeltaOverlayState) -> Result<()> {
        let lease_res = state.clear_entries_after_flush();
        self.publish_overlay_state(state);
        self.settle_after_tree_commit(|| {
            lease_res?;
            state.checkpoint_wal()
        })
    }

    pub(super) fn commit_frozen_epoch(
        &self,
        epoch: &FlushingEpoch,
    ) -> std::result::Result<u64, OverlayCommitError> {
        let rows = OverlayRawIter::from_runs(&epoch.runs);
        self.commit_overlay_iter(rows, epoch.unique_entries, true, Some(&epoch.claim))
    }

    /// Settle the in-memory overlay and its WAL once flushed entries reached the
    /// tree. A failure here leaves memory, WAL and tree out of step (recovery
    /// could replay frames over newer tree state), so it fences the Store and
    /// surfaces [`Error::OutcomeUnknown`].
    pub(super) fn settle_after_tree_commit<T>(
        &self,
        settle: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        settle().map_err(|error| {
            if must_fence(&error, WritePhase::Published) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            Error::OutcomeUnknown(
                format!("overlay settlement failed after tree commit: {error}").into(),
            )
        })
    }

    fn commit_overlay_iter<'a>(
        &self,
        entries: impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)>,
        unique_entries: usize,
        acquire_flush_permit: bool,
        held: Option<&EpochClaim>,
    ) -> std::result::Result<u64, OverlayCommitError> {
        let limits = self.limits();
        let max_chunk_bytes =
            (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
        let max_chunk_ops =
            ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024).max(1);

        let mut committed_any = false;
        let mut last_generation = self.generation().map_err(|error| OverlayCommitError {
            error,
            committed_any,
        })?;
        for_each_mutation_chunk(
            entries,
            unique_entries,
            max_chunk_ops,
            max_chunk_bytes,
            |chunk| {
                last_generation = self.commit_overlay_chunk_adaptive(
                    chunk,
                    acquire_flush_permit,
                    held,
                    &mut committed_any,
                )?;
                Ok(())
            },
        )
        .map_err(|error| OverlayCommitError {
            error,
            committed_any,
        })?;
        Ok(last_generation)
    }

    fn commit_overlay_chunk_adaptive(
        &self,
        chunk: &[Mutation<'_>],
        acquire_flush_permit: bool,
        held: Option<&EpochClaim>,
        committed_any: &mut bool,
    ) -> Result<u64> {
        let tx = if acquire_flush_permit {
            self.begin_write_for_overlay_flush(DEFAULT_FLUSH_WAIT)?
        } else {
            self.open_transaction_under_writer()?
        };
        match tx.commit_overlay_batch(chunk, held) {
            Ok(gen_num) => {
                *committed_any = true;
                Ok(gen_num)
            }
            Err(crate::Error::ResourceExhausted(_)) if chunk.len() > 1 => {
                let mid = chunk.len() / 2;
                self.commit_overlay_chunk_adaptive(
                    &chunk[..mid],
                    acquire_flush_permit,
                    held,
                    committed_any,
                )?;
                self.commit_overlay_chunk_adaptive(
                    &chunk[mid..],
                    acquire_flush_permit,
                    held,
                    committed_any,
                )
            }
            Err(err) => Err(err),
        }
    }
}

pub(super) struct OverlayCommitError {
    pub(super) error: Error,
    pub(super) committed_any: bool,
}
