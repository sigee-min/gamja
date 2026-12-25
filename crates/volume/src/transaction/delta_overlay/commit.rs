//! Store KV batch admission, guard evaluation and commit receipts.
use super::{
    KvCommitFailure, KvGuard, KvOp, KvWrite,
    guard::{apply_kv_ops_to_transaction, validate_and_measure_ops},
    writer::{EpochBatch, deadline_after, evaluate_guards_snapshot, evaluate_guards_tx},
};
use crate::{
    CommitGuards, Error, Result,
    transaction::{Store, fenced, write::KvPageBudget},
};
use std::time::Duration;

impl Store {
    pub(super) fn check_kv_write_preflight(&self, guards: &[KvGuard<'_>]) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        for &guard in guards {
            guard.validate()?;
        }
        Ok(())
    }

    /// Canonical SSOT commit entry point for pure KV mutations.
    ///
    /// Batches that fit the formatted overlay WAL lane ([`crate::transaction::overlay_wal::max_batch_body_len`])
    /// commit via the RPO=0 delta overlay WAL
    /// and coalesced `GroupCommitter` (one `sync_data` per epoch). Larger batches transparently
    /// fall back to [`Store::transaction_wait`] so callers never have to split frames manually.
    pub fn commit_kv_ops<'a>(
        &self,
        write: impl Into<KvWrite<'a>>,
        timeout: Duration,
    ) -> Result<()> {
        self.commit_kv_ops_with_generation(write, timeout).map(drop)
    }

    /// The WAL epoch's published base generation, or the oversized CoW commit generation.
    pub fn commit_kv_ops_with_generation<'a>(
        &self,
        write: impl Into<KvWrite<'a>>,
        timeout: Duration,
    ) -> Result<u64> {
        let KvWrite { ops, mut held } = write.into();
        self.commit_kv_ops_with_page_budget(ops, &mut held, timeout, KvPageBudget::Local)
    }

    fn commit_kv_ops_with_page_budget(
        &self,
        ops: &[KvOp<'_>],
        held: &mut CommitGuards,
        timeout: Duration,
        page_budget: KvPageBudget,
    ) -> Result<u64> {
        self.check_kv_write_preflight(&[])?;
        if ops.is_empty() {
            return self.generation();
        }
        let (added_bytes, wal_bytes) =
            validate_and_measure_ops(ops, self.overlay_wal_body_limit())?;
        let Some(wal_bytes) = wal_bytes else {
            return page_budget
                .transaction(self, timeout, |tx| {
                    tx.attach_commit_guards(held);
                    apply_kv_ops_to_transaction(tx, ops)
                })
                .map(|(_, generation)| generation);
        };
        let deadline = deadline_after(timeout)?;
        let _guard = self.begin_overlay_write_wait(timeout)?;
        self.inner
            .delta_overlay
            .group_committer
            .submit(self, ops, held, added_bytes, wal_bytes, deadline)
            .map_err(KvCommitFailure::into_error)
    }

    /// Atomically verify that every precondition in `guards` holds against committed state and,
    /// if all hold, commit `ops` in a single atomic RPO=0 WAL epoch (or CoW transaction when
    /// oversized).
    ///
    /// Returns `Ok(true)` when all guards held and `ops` were durably committed, or `Ok(false)`
    /// when any guard failed (leaving the store unmodified).
    pub fn commit_kv_ops_checked<'a>(
        &self,
        guards: &[KvGuard<'_>],
        write: impl Into<KvWrite<'a>>,
        timeout: Duration,
    ) -> Result<bool> {
        self.commit_kv_ops_checked_with_generation(guards, write, timeout)
            .map(|generation| generation.is_some())
    }

    /// Return the committed generation when the preconditions hold.
    pub fn commit_kv_ops_checked_with_generation<'a>(
        &self,
        guards: &[KvGuard<'_>],
        write: impl Into<KvWrite<'a>>,
        timeout: Duration,
    ) -> Result<Option<u64>> {
        let KvWrite { ops, mut held } = write.into();
        let budget = KvPageBudget::Local;
        self.commit_kv_ops_checked_with_page_budget(guards, ops, &mut held, timeout, budget, &[])
    }

    /// Apply already approved replicated KV mutations with optional guards. The caller
    /// claimed their pages when it accepted them, so a shortage does not refuse here.
    /// Both oversized WAL paths use the replica-agreed CoW page ceiling.
    pub fn commit_approved_kv_ops(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> Result<bool> {
        self.commit_approved_kv_ops_with_generation(guards, ops, timeout)
            .map(|generation| generation.is_some())
    }

    /// Return the committed generation when the preconditions hold.
    pub fn commit_approved_kv_ops_with_generation(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> Result<Option<u64>> {
        self.commit_kv_ops_checked_with_page_budget(
            guards,
            ops,
            &mut CommitGuards::new(),
            timeout,
            KvPageBudget::Approved,
            &[],
        )
    }

    /// The final edit is the approval cursor. Persist that edit even on
    /// guard mismatch, under the same writer admission as guard evaluation.
    pub fn commit_approved_projection(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> Result<Option<u64>> {
        let cursor = ops
            .last()
            .filter(|op| crate::journal::approval::ProjectionOrigin::is_cursor(op))
            .ok_or_else(|| Error::corruption("missing projection cursor"))?;
        self.commit_kv_ops_checked_with_page_budget(
            guards,
            ops,
            &mut CommitGuards::new(),
            timeout,
            KvPageBudget::Approved,
            std::slice::from_ref(cursor),
        )
    }

    fn commit_kv_ops_checked_with_page_budget(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        held: &mut CommitGuards,
        timeout: Duration,
        page_budget: KvPageBudget,
        on_mismatch: &[KvOp<'_>],
    ) -> Result<Option<u64>> {
        self.check_kv_write_preflight(guards)?;
        // Group commit mixes writers: an approved batch commits alone.
        if guards.is_empty() && matches!(page_budget, KvPageBudget::Local) {
            return self
                .commit_kv_ops_with_page_budget(ops, held, timeout, page_budget)
                .map(Some);
        }
        if ops.is_empty() {
            let snap = self.snapshot()?;
            return Ok(evaluate_guards_snapshot(&snap, guards)?.then_some(snap.generation()));
        }
        let (added_bytes, wal_bytes) =
            validate_and_measure_ops(ops, self.overlay_wal_body_limit())?;
        let epoch = match page_budget {
            KvPageBudget::Local => EpochBatch::Borrowed,
            KvPageBudget::Approved => EpochBatch::Accepted,
        };
        let Some(_wal_bytes) = wal_bytes else {
            return page_budget
                .transaction(self, timeout, |tx| {
                    if !evaluate_guards_tx(tx, guards)? {
                        apply_kv_ops_to_transaction(tx, on_mismatch)?;
                        return Ok(false);
                    }
                    tx.attach_commit_guards(held);
                    apply_kv_ops_to_transaction(tx, ops)?;
                    Ok(true)
                })
                .map(|(applied, generation)| applied.then_some(generation));
        };
        let deadline = deadline_after(timeout)?;
        let _guard = self.begin_overlay_write_wait(timeout)?;
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let batch = epoch(ops);
        let (mut state, room) = self.ensure_epoch_lease(state, &batch, added_bytes, deadline)?;
        let allowed = match self.snapshot() {
            Ok(snap) => evaluate_guards_snapshot(&snap, guards),
            Err(err) => Err(err),
        };
        match allowed {
            Ok(true) => {
                let generation = self
                    .commit_locked_overlay_epoch(state, batch, held, room)
                    .map_err(KvCommitFailure::into_error)?;
                Ok(Some(generation))
            }
            Ok(false) if !on_mismatch.is_empty() => {
                self.commit_locked_overlay_epoch(
                    state,
                    epoch(on_mismatch),
                    &mut CommitGuards::new(),
                    room,
                )
                .map_err(KvCommitFailure::into_error)?;
                Ok(None)
            }
            Ok(false) => {
                let _ = state.resize_staging_lease(0);
                Ok(None)
            }
            Err(err) => {
                let _ = state.resize_staging_lease(0);
                Err(err)
            }
        }
    }
}
