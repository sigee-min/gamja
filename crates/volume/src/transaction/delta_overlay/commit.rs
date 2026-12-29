//! Store KV batch admission, guard evaluation and commit receipts.
use super::{
    KvCommitFailure, KvGuard, KvOp,
    guard::{apply_kv_ops_to_transaction, validate_and_measure_ops},
    writer::{EpochBatch, deadline_after, evaluate_guards_snapshot, evaluate_guards_tx},
};
use crate::{
    Error, Result,
    journal::approval::ProjectionOrigin,
    transaction::{Store, Transaction, fenced, write::KvPageBudget},
};
use std::time::Duration;

/// Installs one edit of a copy-on-write projection.
pub type CowEdit<'a> = &'a dyn Fn(&mut Transaction<'_>, KvOp<'_>) -> Result<()>;

impl Store {
    /// Include the largest possible receipt before promising overlay-only projection.
    pub fn projection_fits_overlay(&self, ops: &[KvOp<'_>]) -> Result<bool> {
        let receipt =
            crate::transaction::wal_entry_bytes(ProjectionOrigin::WRITE_COST.bytes, Some(0))
                .ok_or_else(crate::budget::exhausted)?;
        let Some(room) = self.overlay_wal_body_limit().checked_sub(receipt) else {
            return Ok(false);
        };
        Ok(validate_and_measure_ops(ops, room)?.1.is_some())
    }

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
    pub fn commit_kv_ops(&self, ops: &[KvOp<'_>], timeout: Duration) -> Result<()> {
        self.commit_kv_ops_with_generation(ops, timeout).map(drop)
    }

    /// The WAL epoch's published base generation, or the oversized CoW commit generation.
    pub fn commit_kv_ops_with_generation(
        &self,
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> Result<u64> {
        self.commit_kv_ops_with_page_budget(ops, timeout, KvPageBudget::Local)
    }

    fn commit_kv_ops_with_page_budget(
        &self,
        ops: &[KvOp<'_>],
        timeout: Duration,
        page_budget: KvPageBudget,
    ) -> Result<u64> {
        self.check_kv_write_preflight(&[])?;
        check_ordinary_keys(ops)?;
        if ops.is_empty() {
            return self.generation();
        }
        let (added_bytes, wal_bytes) =
            validate_and_measure_ops(ops, self.overlay_wal_body_limit())?;
        let Some(wal_bytes) = wal_bytes else {
            return page_budget
                .transaction(self, timeout, |tx| apply_kv_ops_to_transaction(tx, ops))
                .map(|(_, generation)| generation);
        };
        let deadline = deadline_after(timeout)?;
        let _guard = self.begin_overlay_write_wait(timeout)?;
        self.inner
            .delta_overlay
            .group_committer
            .submit(self, ops, added_bytes, wal_bytes, deadline)
            .map_err(KvCommitFailure::into_error)
    }

    /// Atomically verify that every precondition in `guards` holds against committed state and,
    /// if all hold, commit `ops` in a single atomic RPO=0 WAL epoch (or CoW transaction when
    /// oversized).
    ///
    /// Returns `Ok(true)` when all guards held and `ops` were durably committed, or `Ok(false)`
    /// when any guard failed (leaving the store unmodified).
    pub fn commit_kv_ops_checked(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> Result<bool> {
        self.commit_kv_ops_checked_with_generation(guards, ops, timeout)
            .map(|generation| generation.is_some())
    }

    /// Return the committed generation when the preconditions hold.
    pub fn commit_kv_ops_checked_with_generation(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> Result<Option<u64>> {
        self.commit_kv_ops_checked_with_page_budget(
            guards,
            ops,
            timeout,
            KvPageBudget::Local,
            &[],
            None,
        )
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
        check_ordinary_keys(ops)?;
        self.commit_kv_ops_checked_with_page_budget(
            guards,
            ops,
            timeout,
            KvPageBudget::Approved,
            &[],
            None,
        )
    }

    /// The final edit is the approval cursor. Persist that edit even on
    /// guard mismatch, under the same writer admission as guard evaluation.
    pub fn commit_approved_projection(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
        expected: Option<bool>,
    ) -> Result<Option<u64>> {
        self.approved_projection(guards, ops, timeout, None, expected)
    }

    /// The same projection inside a copy-on-write generation; `apply` installs one edit.
    pub fn commit_approved_cow_projection(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
        apply: CowEdit<'_>,
        expected: bool,
    ) -> Result<Option<u64>> {
        self.approved_projection(guards, ops, timeout, Some(apply), Some(expected))
    }

    fn approved_projection(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
        cow: Option<CowEdit<'_>>,
        expected: Option<bool>,
    ) -> Result<Option<u64>> {
        let KvOp::Put(key, value) = ops
            .last()
            .ok_or_else(|| Error::corruption("missing projection cursor"))?
        else {
            return Err(Error::corruption("projection receipt"));
        };
        super::PageReserve::check_projection(
            &self.inner.delta_overlay.claims,
            key,
            value,
            &ops[..ops.len() - 1],
        )?;
        check_ordinary_keys(&ops[..ops.len() - 1])?;
        let commit = |ops: &[KvOp<'_>], fallback: &[KvOp<'_>]| match cow {
            None => self.commit_kv_ops_checked_with_page_budget(
                guards,
                ops,
                timeout,
                KvPageBudget::Approved,
                fallback,
                expected,
            ),
            Some(apply) => self
                .approved_cow_transaction_wait_with_generation(timeout, |tx| {
                    if !verify_decision(evaluate_guards_tx(tx, guards)?, expected)? {
                        apply_kv_ops_to_transaction(tx, fallback)?;
                        return Ok(false);
                    }
                    ops.iter().try_for_each(|&op| apply(tx, op))?;
                    Ok(true)
                })
                .map(|(applied, generation)| applied.then_some(generation)),
        };
        if guards.is_empty() {
            return commit(ops, &[]);
        }
        let declined = crate::journal::approval::ProjectionOrigin::declined_value(value)?;
        commit(ops, &[KvOp::Put(key, &declined)])
    }
    fn commit_kv_ops_checked_with_page_budget(
        &self,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        timeout: Duration,
        page_budget: KvPageBudget,
        on_mismatch: &[KvOp<'_>],
        expected: Option<bool>,
    ) -> Result<Option<u64>> {
        self.check_kv_write_preflight(guards)?;
        // Group commit mixes writers: an approved batch commits alone.
        if guards.is_empty() && matches!(page_budget, KvPageBudget::Local) {
            return self
                .commit_kv_ops_with_page_budget(ops, timeout, page_budget)
                .map(Some);
        }
        if matches!(page_budget, KvPageBudget::Local) {
            check_ordinary_keys(ops)?;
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
                    if !verify_decision(evaluate_guards_tx(tx, guards)?, expected)? {
                        apply_kv_ops_to_transaction(tx, on_mismatch)?;
                        return Ok(false);
                    }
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
            Ok(snap) => evaluate_guards_snapshot(&snap, guards)
                .and_then(|held| verify_decision(held, expected)),
            Err(err) => Err(err),
        };
        match allowed {
            Ok(true) => {
                let generation = self
                    .commit_locked_overlay_epoch(state, batch, room)
                    .map_err(KvCommitFailure::into_error)?;
                Ok(Some(generation))
            }
            Ok(false) if !on_mismatch.is_empty() => {
                self.commit_locked_overlay_epoch(state, epoch(on_mismatch), room)
                    .map_err(KvCommitFailure::into_error)?;
                Ok(None)
            }
            Ok(false) => {
                state.restore_staging(
                    &self.inner.delta_overlay.claims,
                    matches!(page_budget, KvPageBudget::Approved),
                );
                Ok(None)
            }
            Err(err) => {
                state.restore_staging(
                    &self.inner.delta_overlay.claims,
                    matches!(page_budget, KvPageBudget::Approved),
                );
                Err(err)
            }
        }
    }
}

fn verify_decision(held: bool, expected: Option<bool>) -> Result<bool> {
    if expected.is_some_and(|decision| decision != held) {
        return Err(Error::corruption("KV guards disagree with decision"));
    }
    Ok(held)
}

fn check_ordinary_keys(ops: &[KvOp<'_>]) -> Result<()> {
    if ops
        .iter()
        .any(|op| op.key().starts_with(ProjectionOrigin::PREFIX))
    {
        return Err(Error::conflict("reserved approval key"));
    }
    Ok(())
}
