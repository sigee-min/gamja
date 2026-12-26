//! `OverlayWriteGuard` commit orchestration and oversized-batch CoW upgrade.

use std::time::{Duration, Instant};

use super::{
    KvCommitFailure, KvGuard, KvOp, KvWrite, entry_charge,
    writer::{EpochBatch, deadline_after, evaluate_guards_snapshot, evaluate_guards_tx},
};
use crate::{
    CommitGuards, Error, Result,
    transaction::{OverlayWriteGuard, Transaction, fenced, overlay_wal},
};

pub(super) fn apply_kv_ops_to_transaction(
    tx: &mut Transaction<'_>,
    ops: &[KvOp<'_>],
) -> Result<()> {
    for &op in ops {
        match op {
            KvOp::Put(key, value) => tx.put(key, value)?,
            KvOp::Delete(key) => tx.delete(key)?,
        }
    }
    Ok(())
}

/// Validate `ops` and measure their overlay charge and encoded WAL body. The WAL size is `None`
/// when the batch exceeds `wal_body_limit` ([`overlay_wal::max_batch_body_len`]) and must take
/// the atomic CoW path instead.
pub(super) fn validate_and_measure_ops(
    ops: &[KvOp<'_>],
    wal_body_limit: usize,
) -> Result<(usize, Option<usize>)> {
    let mut added_bytes = Some(0usize);
    let mut wal_bytes = Some(0usize);
    for &op in ops {
        op.validate()?;
        added_bytes = added_bytes
            .and_then(|total| total.checked_add(entry_charge(op.key().len(), op.value())));
        wal_bytes = wal_bytes.and_then(|total| {
            overlay_wal::wal_op_bytes(op).and_then(|op_len| total.checked_add(op_len))
        });
    }
    let added_bytes = added_bytes.ok_or_else(crate::budget::exhausted)?;
    let wal_bytes = wal_bytes.filter(|&bytes| bytes <= wal_body_limit);
    Ok((added_bytes, wal_bytes))
}

impl<'a> OverlayWriteGuard<'a> {
    /// Commits staged KV operations using this active overlay session guard (without re-waiting
    /// on CoW writers), transparently upgrading to an exclusive CoW `Transaction` when the batch
    /// exceeds the formatted overlay WAL lane ([`overlay_wal::max_batch_body_len`]).
    ///
    /// Preserves the exact durability boundary classification on failure via [`KvCommitFailure`]
    /// so callers with external resource rollback guards can roll back on pre-append rejection
    /// and retain resources when recovery may replay this batch.
    pub fn commit_kv_ops<'w>(
        self,
        write: impl Into<KvWrite<'w>>,
        timeout: Duration,
    ) -> std::result::Result<(), KvCommitFailure> {
        self.commit_kv_ops_with_generation(&[], write, timeout)
            .map(drop)
    }

    /// Atomically evaluate `guards` against committed state and commit `ops` under this active
    /// overlay session guard (upgrading to an exclusive CoW `Transaction` when oversized).
    ///
    /// Returns `Ok(true)` when all guards held and `ops` committed, or `Ok(false)` when any
    /// guard failed (leaving the store unmodified).
    pub fn commit_kv_ops_checked<'w>(
        self,
        guards: &[KvGuard<'_>],
        write: impl Into<KvWrite<'w>>,
        timeout: Duration,
    ) -> std::result::Result<bool, KvCommitFailure> {
        self.commit_kv_ops_with_generation(guards, write, timeout)
            .map(|generation| generation.is_some())
    }

    /// Commit under the existing writer admission. Return the published WAL base or CoW
    /// generation, the snapshot generation for a read-only check, or None on guard mismatch.
    pub fn commit_kv_ops_with_generation<'w>(
        self,
        guards: &[KvGuard<'_>],
        write: impl Into<KvWrite<'w>>,
        timeout: Duration,
    ) -> std::result::Result<Option<u64>, KvCommitFailure> {
        // What a refusal leaves here is released after the writer admission is given back.
        let KvWrite { ops, mut held } = write.into();
        self.commit_held(guards, ops, &mut held, timeout)
    }

    fn commit_held(
        mut self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        held: &mut CommitGuards,
        timeout: Duration,
    ) -> std::result::Result<Option<u64>, KvCommitFailure> {
        if self.store.is_fenced() {
            return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
        }
        for &guard in guards {
            guard
                .validate()
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        }
        if ops.is_empty() {
            if guards.is_empty() {
                return self
                    .store
                    .generation()
                    .map(Some)
                    .map_err(KvCommitFailure::RejectedBeforeDurability);
            }
            let snap = self
                .store
                .snapshot()
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            return evaluate_guards_snapshot(&snap, guards)
                .map(|allowed| allowed.then_some(snap.generation()))
                .map_err(KvCommitFailure::RejectedBeforeDurability);
        }
        let (added_bytes, wal_bytes) =
            validate_and_measure_ops(ops, self.store.overlay_wal_body_limit())
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let Some(wal_bytes) = wal_bytes else {
            return self.upgrade_and_commit_oversized(guards, ops, held, timeout);
        };
        let deadline =
            deadline_after(timeout).map_err(KvCommitFailure::RejectedBeforeDurability)?;
        if guards.is_empty() {
            return self
                .store
                .inner
                .delta_overlay
                .group_committer
                .submit(self.store, ops, held, added_bytes, wal_bytes, deadline)
                .map(Some);
        }
        let state = self
            .store
            .inner
            .delta_overlay
            .lock_state(&self.store.inner)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let batch = EpochBatch::Borrowed(ops);
        let (mut state, room) = self
            .store
            .ensure_epoch_lease(state, &batch, added_bytes, deadline)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let allowed = match self.store.snapshot() {
            Ok(snap) => evaluate_guards_snapshot(&snap, guards),
            Err(err) => Err(err),
        };
        match allowed {
            Ok(true) => self
                .store
                .commit_locked_overlay_epoch(state, EpochBatch::Borrowed(ops), held, room)
                .map(Some),
            Ok(false) => {
                let _ = state.resize_staging_lease(0);
                Ok(None)
            }
            Err(err) => {
                let _ = state.resize_staging_lease(0);
                Err(KvCommitFailure::RejectedBeforeDurability(err))
            }
        }
    }

    fn upgrade_and_commit_oversized(
        &mut self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        held: &mut CommitGuards,
        timeout: Duration,
    ) -> std::result::Result<Option<u64>, KvCommitFailure> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                "writer timeout overflow".into(),
            ))
        })?;
        let mut tx = {
            let _pause = self
                .store
                .inner
                .delta_overlay
                .bg_flush
                .pause_and_wait(&self.store.inner)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            match self
                .store
                .wait_cow_writer_for_overlay_upgrade(&mut self.active, deadline)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?
            {
                Some(permit) => {
                    self.store
                        .flush_delta_overlay_under_writer(false)
                        .map_err(KvCommitFailure::RejectedBeforeDurability)?;
                    self.store
                        .write_with_permit(permit)
                        .map_err(KvCommitFailure::RejectedBeforeDurability)?
                }
                None => {
                    drop(_pause);
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    self.store
                        .begin_write_wait(remaining)
                        .map_err(KvCommitFailure::RejectedBeforeDurability)?
                }
            }
        };
        if !guards.is_empty() {
            match evaluate_guards_tx(&mut tx, guards) {
                Ok(true) => {}
                Ok(false) => {
                    let _ = tx.abort();
                    return Ok(None);
                }
                Err(error) => {
                    let _ = tx.abort();
                    return Err(KvCommitFailure::RejectedBeforeDurability(error));
                }
            }
        }
        tx.attach_commit_guards(held);
        if let Err(error) = apply_kv_ops_to_transaction(&mut tx, ops) {
            let _ = tx.abort();
            return Err(KvCommitFailure::RejectedBeforeDurability(error));
        }
        tx.commit().map(Some).map_err(|error| {
            if matches!(error, Error::OutcomeUnknown(_)) {
                KvCommitFailure::MayBeDurable(error)
            } else {
                KvCommitFailure::RejectedBeforeDurability(error)
            }
        })
    }
}
