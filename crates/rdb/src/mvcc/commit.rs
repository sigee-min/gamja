//! Durable MVCC commit publication, rollback, savepoint restore, and statement checkpoints.

use super::{
    Committed, MAX_COMMIT_HISTORY, OutboxDelivery, RollbackUndo, StagedVectorOp,
    StatementCheckpoint, TxManager, TxState,
    conflicts::{CommittedTxRecord, publish_tx_locked, validate_mvcc_conflicts},
    locking::{
        UniqueReservationGuard, downgrade_unique_reservations_to_shared, release_locks_inner,
        release_unique_reservations_keys, remove_tx_and_release, restore_row_locks,
    },
    tx_not_active,
};
use crate::{
    storage::branch_io::{store_commit_lock, superseded_intra_tx_toast},
    vector_idx::VectorIndexRegistry,
};
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbResult, RdbTxId},
    slab::SlabPort,
};
use std::sync::Arc;

impl TxManager {
    fn finish_rollback<D>(
        &self,
        tx_id: RdbTxId,
        op: impl FnOnce(&mut TxState) -> RdbResult<(RollbackUndo, D)>,
    ) -> RdbResult<()> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let (undo, detached) = op(guard.active_tx_mut(tx_id, now)?)?;
        release_unique_reservations_keys(
            &mut guard.unique_reservations,
            tx_id,
            &undo.released_reservations,
        );
        downgrade_unique_reservations_to_shared(
            &mut guard.unique_reservations,
            tx_id,
            &undo.downgraded_reservations,
        );
        restore_row_locks(&mut guard.locks, tx_id, undo.row_lock_undos);
        drop(guard);
        drop(detached);
        Ok(())
    }

    /// Restore a statement-level checkpoint on mid-statement error, releasing any TOAST extents
    /// and unique-key reservations acquired during the failed statement.
    pub fn restore_statement(&self, tx_id: RdbTxId, cp: StatementCheckpoint) -> RdbResult<()> {
        self.finish_rollback(tx_id, |tx| Ok(tx.restore_statement(cp)))
    }

    /// Roll back `tx_id` to `SAVEPOINT <name>`, releasing any TOAST extents and unique-key
    /// reservations acquired after that savepoint.
    pub fn rollback_to_savepoint(&self, tx_id: RdbTxId, name: &str) -> RdbResult<()> {
        self.finish_rollback(tx_id, |tx| tx.rollback_to_savepoint(name))
    }

    pub(crate) fn commit_durable(
        &self,
        tx_id: RdbTxId,
        slab: &dyn SlabPort,
        outbox: Option<&OutboxDelivery>,
        vector_indexes: &VectorIndexRegistry,
    ) -> RdbResult<Committed> {
        // Peek the target store before acquiring the per-store commit lock so we always follow
        // canonical lock order: `StoreCommitGuard` (Level 1) -> `TxManager::inner` (Level 2)
        // -> `Store` / `KvDurabilityPort` (Level 3).
        let store = {
            let guard = self.inner.lock();
            let tx = guard
                .active
                .get(&tx_id)
                .ok_or_else(|| tx_not_active(tx_id))?;
            Arc::clone(&tx.store)
        };

        // Synchronous store-serialized commit phase. `store_guard` is explicitly released before
        // `reservation_guard` (and before any error propagation / async SQS outbox dispatch),
        // while `reservation_guard` remains held across `publish_tx_locked` so no concurrent
        // transaction can observe an absent unique key before durable KV persistence completes.
        let (mut tx, new_seq, outbox_kv, outcome) = {
            let store_lock = store_commit_lock(&store);
            let store_guard = store_lock.lock();

            let floor = Self::history_floor(&store)?;
            let (tx, new_seq, reservation_guard) = {
                let mut guard = self.inner.lock();
                let tx = guard
                    .active
                    .remove(&tx_id)
                    .ok_or_else(|| tx_not_active(tx_id))?;
                release_locks_inner(&mut guard.locks, tx_id);

                let new_seq = match (|| {
                    if !tx.outbox.is_empty() && outbox.is_none() {
                        return Err(RdbError::feature_not_supported(
                            "aws_sqs extension requires SqsPort wiring",
                        ));
                    }
                    if tx.staged_schema_versions.iter().any(|(tkey, &ver)| {
                        guard.active_schema_fences.contains(tkey)
                            || guard
                                .min_schema_versions
                                .get(tkey)
                                .is_some_and(|&min_ver| ver < min_ver)
                    }) {
                        return Err(RdbError::serialization_failure(
                            "table schema changed concurrently during transaction",
                        ));
                    }
                    validate_mvcc_conflicts(&tx, &guard.history)?;
                    if tx.merge.is_none() && tx.writes.is_empty() && tx.outbox.is_empty() {
                        Ok(self.current_commit_seq())
                    } else {
                        self.allocate_commit_seq(floor)
                    }
                })() {
                    Ok(seq) => seq,
                    Err(err) => {
                        release_unique_reservations_keys(
                            &mut guard.unique_reservations,
                            tx_id,
                            tx.unique_reservations.keys(),
                        );
                        drop(guard);
                        drop(store_guard);
                        drop(tx);
                        return Err(err);
                    }
                };

                if !tx.writes.is_empty() || tx.isolation == RdbIsolationLevel::Serializable {
                    if guard.history.len() >= MAX_COMMIT_HISTORY {
                        guard.history.pop_front();
                    }
                    guard.history.push_back(CommittedTxRecord {
                        commit_seq: new_seq,
                        start_seq: tx.start_seq,
                        write_keys: tx.writes.keys().cloned().collect(),
                        read_keys: tx.read_keys.clone(),
                        read_prefixes: tx.read_prefixes.clone(),
                    });
                }
                let reservation_guard = UniqueReservationGuard {
                    inner: &self.inner,
                    tx_id,
                    keys: tx.unique_reservations.keys().cloned().collect(),
                };
                (tx, new_seq, reservation_guard)
            };

            let publish_res = publish_tx_locked(&store_guard, &tx, new_seq, self.clock.now_ms());
            drop(store_guard);
            // Durable KV commit completed (or failed): release unique-key reservations now.
            drop(reservation_guard);
            let (outbox_kv, outcome) = publish_res?;
            (tx, new_seq, outbox_kv, outcome)
        };

        // KV commit succeeded: disarm the RAII guard and compute exact unreferenced TOAST
        // pointers (intra-tx superseded allocations + unpinned pre-image pointers).
        for pending in &mut tx.pending {
            pending.published(&outcome.published);
        }
        tx.pending.clear();
        let committed_allocs = tx.allocated_toast.disarm_after_kv_commit();
        let mut to_release = outcome.retired_toast_to_release;
        if !committed_allocs.is_empty() {
            to_release.extend(
                superseded_intra_tx_toast(&tx.writes, &committed_allocs)
                    .map_err(RdbError::from_model_error)?,
            );
        }
        if !to_release.is_empty() {
            let _ = slab.release_batch(&to_release);
        }

        // Apply staged `pgvector` index mutations atomically only after durable KV commit.
        for op in &tx.staged_vector_ops {
            match op {
                StagedVectorOp::Upsert { key, pk, vec } => {
                    vector_indexes.upsert(*key, pk.clone(), vec.clone(), &tx.store, slab)?;
                }
                StagedVectorOp::Delete { key, pk } => {
                    vector_indexes.delete(*key, pk, &tx.store, slab)?;
                }
            }
        }

        Ok(Committed {
            seq: new_seq,
            store: tx.store,
            durability: tx.durability,
            keys: outbox_kv.into_iter().map(|(key, _)| key).collect(),
        })
    }

    /// Roll back `tx_id`, discarding buffered writes & outbox messages, releasing row locks and
    /// unique-key reservations, and automatically releasing allocated TOAST extents on `Drop`.
    pub fn rollback(&self, tx_id: RdbTxId) -> RdbResult<()> {
        let tx = remove_tx_and_release(&mut self.inner.lock(), tx_id);
        drop(tx);
        Ok(())
    }
}
