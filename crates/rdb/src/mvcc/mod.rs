//! Interactive multi-statement distributed MVCC (`SI` & `SSI`) transaction manager
//! with `SAVEPOINT`, row-level `FOR UPDATE` / `FOR SHARE` locks, write-write & SSI
//! rw-antidependency conflict detection (`40001`), `StagedExtents` RAII TOAST lifecycle,
//! bounded active transactions + idle-in-transaction TTL reaping, monotonic persisted
//! `commit_seq`, and atomic KV-persisted `aws_sqs` outbox delivery.

mod conflicts;
mod ddl;
pub mod outbox;
mod sequence;
mod tx_state;

use conflicts::{
    CommittedTxRecord, LockEntry, apply_reservation_entry, downgrade_unique_reservations_to_shared,
    has_reservation_conflict, publish_tx_locked, release_locks_inner,
    release_unique_reservations_keys, validate_mvcc_conflicts,
};

pub(crate) use outbox::Committed;
pub use outbox::{
    DEFAULT_OUTBOX_LEASE_MS, OUTBOX_ENTRY_ID_ATTRIBUTE, OutboxDelivery, outbox_entry_id,
};
pub use tx_state::{
    BeginTxParams, ReservationMode, RowLockMode, StagedVectorOp, StatementCheckpoint, TxState,
    UniqueConflictPolicy, UniqueReservationKey,
};

use crate::{
    storage::branch_io::{store_commit_lock, superseded_intra_tx_toast},
    vector_idx::VectorIndexRegistry,
};
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbResult, RdbTxId},
    slab::SlabPort,
};
use model::{
    cache::ShardedCache,
    time::{Clock, SystemClock},
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const MAX_COMMIT_HISTORY: usize = 512;
const OBSERVED_STORES_CAP: usize = 1024;
/// Default maximum concurrent active MVCC transactions per engine.
pub const MAX_ACTIVE_TXS: usize = 4096;
/// Default idle-in-transaction session timeout (5 minutes).
pub const DEFAULT_IDLE_IN_TX_TIMEOUT_MS: u64 = 5 * 60 * 1000;

impl Committed {
    pub(crate) async fn dispatch(self, outbox: Option<&OutboxDelivery>) {
        if let Some(delivery) = outbox.filter(|_| !self.keys.is_empty()) {
            let _ = delivery
                .claim_and_dispatch(&self.store, self.durability.as_ref(), &self.keys)
                .await;
        }
    }
}

struct TxManagerInner {
    active: BTreeMap<RdbTxId, TxState>,
    history: VecDeque<CommittedTxRecord>,
    locks: BTreeMap<Vec<u8>, LockEntry>,
    /// Transaction-scoped unique-key and row-identity reservations (`Shared` or `Exclusive`) held
    /// from DML check through durable KV commit completion (or rollback / restore / reap).
    unique_reservations: BTreeMap<UniqueReservationKey, LockEntry>,
    /// Minimum table `schema_version` required for committing staged row writes (updated by
    /// schema-narrowing DDL such as empty-table `ADD COLUMN ... NOT NULL`).
    min_schema_versions: BTreeMap<(u32, u32), u64>,
    /// Tables currently executing a schema-narrowing empty-table check + catalog publication.
    /// Concurrent commits touching a fenced table abort with `40001` so no row can slip between
    /// the emptiness check and catalog publication without holding `store_commit_lock` across
    /// `TableEngine::transact_write` (which shares `branch::pin_cache`'s `frontier` RwLock).
    active_schema_fences: BTreeSet<(u32, u32)>,
}

/// RAII guard for a table schema fence in [`TxManager`].
pub(crate) struct SchemaFenceGuard<'a> {
    inner: &'a Mutex<TxManagerInner>,
    table_key: (u32, u32),
}

impl SchemaFenceGuard<'_> {
    /// Publish `version` as the minimum required schema version and release the fence.
    pub(crate) fn commit(self, version: u64) {
        let mut guard = self.inner.lock();
        guard
            .min_schema_versions
            .entry(self.table_key)
            .and_modify(|cur| *cur = (*cur).max(version))
            .or_insert(version);
        guard.active_schema_fences.remove(&self.table_key);
        drop(guard);
        std::mem::forget(self);
    }
}

impl Drop for SchemaFenceGuard<'_> {
    fn drop(&mut self) {
        self.inner
            .lock()
            .active_schema_fences
            .remove(&self.table_key);
    }
}

/// RAII guard releasing a committing transaction's unique-key reservations after durable KV
/// persistence completes (or immediately on KV commit error / unwind).
struct UniqueReservationGuard<'a> {
    inner: &'a Mutex<TxManagerInner>,
    tx_id: RdbTxId,
    keys: BTreeSet<UniqueReservationKey>,
}

impl Drop for UniqueReservationGuard<'_> {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let mut guard = self.inner.lock();
        release_unique_reservations_keys(&mut guard.unique_reservations, self.tx_id, &self.keys);
    }
}

/// Coordinates active MVCC transactions, row locks, SI/SSI conflict checks, idle reaping,
/// persisted monotonic `commit_seq`, and atomic KV-persisted SQS outbox delivery.
pub struct TxManager {
    next_tx_id: AtomicU64,
    commit_seq: AtomicU64,
    max_active_txs: usize,
    idle_timeout_ms: u64,
    clock: Arc<dyn Clock>,
    observed_stores: ShardedCache<usize, ()>,
    inner: Mutex<TxManagerInner>,
}

impl Default for TxManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TxManager {
    pub fn new() -> Self {
        Self::with_limits(
            MAX_ACTIVE_TXS,
            DEFAULT_IDLE_IN_TX_TIMEOUT_MS,
            Arc::new(SystemClock),
        )
    }

    pub fn with_limits(max_active_txs: usize, idle_timeout_ms: u64, clock: Arc<dyn Clock>) -> Self {
        Self {
            next_tx_id: AtomicU64::new(1),
            commit_seq: AtomicU64::new(1),
            max_active_txs: max_active_txs.max(1),
            idle_timeout_ms,
            clock,
            observed_stores: ShardedCache::new(OBSERVED_STORES_CAP),
            inner: Mutex::new(TxManagerInner {
                active: BTreeMap::new(),
                history: VecDeque::with_capacity(MAX_COMMIT_HISTORY),
                locks: BTreeMap::new(),
                unique_reservations: BTreeMap::new(),
                min_schema_versions: BTreeMap::new(),
                active_schema_fences: BTreeSet::new(),
            }),
        }
    }

    pub fn current_commit_seq(&self) -> u64 {
        self.commit_seq.load(Ordering::Acquire)
    }

    pub fn active_tx_count(&self) -> usize {
        self.inner.lock().active.len()
    }

    pub fn active_lock_count(&self) -> usize {
        self.inner.lock().locks.len()
    }

    pub fn active_unique_reservation_count(&self) -> usize {
        self.inner.lock().unique_reservations.len()
    }

    /// Acquire an exclusive schema fence for `table_key`, failing immediately with `40001` if
    /// any active transaction on `branch` has staged writes under `prefix` or another fence is active.
    pub(crate) fn begin_schema_fence(
        &self,
        table_key: (u32, u32),
        prefix: &[u8],
        branch: Option<&str>,
        table_name: &str,
    ) -> RdbResult<SchemaFenceGuard<'_>> {
        let mut guard = self.inner.lock();
        let has_active_writes = guard.active.values().any(|tx| {
            tx.branch.as_deref() == branch && tx.writes.keys().any(|k| k.starts_with(prefix))
        });
        if has_active_writes || !guard.active_schema_fences.insert(table_key) {
            return Err(RdbError::serialization_failure(format!(
                "cannot alter table \"{table_name}\" while a concurrent transaction has pending writes"
            )));
        }
        Ok(SchemaFenceGuard {
            inner: &self.inner,
            table_key,
        })
    }

    /// Roll back all active transactions idle for at least `idle_timeout_ms`, releasing their
    /// row locks and automatically freeing all staged TOAST extents on `Drop`.
    pub fn reap_idle_transactions(&self) -> usize {
        if self.idle_timeout_ms == 0 {
            return 0;
        }
        let now = self.clock.now_ms();
        // Collect expired `TxState`s under lock and drop outside lock so `StagedExtents::drop`
        // releases TOAST extents without holding the MVCC mutex.
        let expired = {
            let mut guard = self.inner.lock();
            reap_idle_locked(&mut guard, now, self.idle_timeout_ms)
        };
        let count = expired.len();
        drop(expired);
        count
    }

    pub fn begin(&self, params: BeginTxParams) -> RdbResult<RdbTxId> {
        self.ensure_store_seq_recovered(&params.store)?;
        let now = self.clock.now_ms();
        let (result, expired) = {
            let mut guard = self.inner.lock();
            let expired = if self.idle_timeout_ms > 0 {
                reap_idle_locked(&mut guard, now, self.idle_timeout_ms)
            } else {
                Vec::new()
            };
            if guard.active.len() >= self.max_active_txs {
                (
                    Err(RdbError::internal(format!(
                        "maximum active transactions limit ({}) reached",
                        self.max_active_txs
                    ))),
                    expired,
                )
            } else {
                let tx_id = RdbTxId(self.next_tx_id.fetch_add(1, Ordering::AcqRel));
                let start_seq = self.commit_seq.load(Ordering::Acquire);
                let state = TxState::new(tx_id, start_seq, now, params);
                guard.active.insert(tx_id, state);
                (Ok(tx_id), expired)
            }
        };
        drop(expired);
        result
    }

    /// Execute `f` with mutable access to active transaction `tx_id`, refreshing its idle timer.
    pub fn with_tx_mut<T>(
        &self,
        tx_id: RdbTxId,
        f: impl FnOnce(&mut TxState) -> RdbResult<T>,
    ) -> RdbResult<T> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
            RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
        })?;
        tx.last_activity_ms = now;
        f(tx)
    }

    /// Acquire a row-level lock (`FOR UPDATE` or `FOR SHARE`) for `tx_id`, failing closed with
    /// SQLSTATE `40001` (`serialization_failure`) if held incompatibly by another transaction.
    pub fn acquire_row_lock(&self, tx_id: RdbTxId, key: &[u8], mode: RowLockMode) -> RdbResult<()> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
            RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
        })?;
        tx.last_activity_ms = now;

        let entry = guard.locks.entry(key.to_vec()).or_default();
        match mode {
            RowLockMode::Share => {
                if let Some(holder) = entry.exclusive
                    && holder != tx_id
                {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to concurrent FOR UPDATE lock",
                    ));
                }
                entry.shared.insert(tx_id);
            }
            RowLockMode::Update => {
                if let Some(holder) = entry.exclusive
                    && holder != tx_id
                {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to concurrent update lock",
                    ));
                }
                if entry.shared.iter().any(|&h| h != tx_id) {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to concurrent FOR SHARE lock",
                    ));
                }
                entry.exclusive = Some(tx_id);
            }
        }
        Ok(())
    }

    /// Atomically acquire transaction-scoped reservations for `keys` in canonical lexicographical
    /// order (`Exclusive` or `Shared`). Re-entrant for `tx_id`; all-or-nothing fail-closed (no
    /// partial reservations, zero blocking/deadlock) if any key is held incompatibly by another
    /// active or committing transaction.
    pub fn reserve_unique_keys(
        &self,
        tx_id: RdbTxId,
        keys: &[(Vec<u8>, String)],
        mode: ReservationMode,
        policy: UniqueConflictPolicy,
    ) -> RdbResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut canonical: Vec<(&[u8], &str)> = keys
            .iter()
            .map(|(k, name)| (k.as_slice(), name.as_str()))
            .collect();
        canonical.sort_by(|a, b| a.0.cmp(b.0));
        canonical.dedup_by(|a, b| a.0 == b.0);

        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let branch = {
            let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            tx.last_activity_ms = now;
            tx.branch.clone()
        };

        let mut rkeys = Vec::with_capacity(canonical.len());
        for (raw_key, index_name) in canonical {
            let rkey = UniqueReservationKey {
                branch: branch.clone(),
                key: raw_key.to_vec(),
            };
            if let Some(entry) = guard.unique_reservations.get(&rkey)
                && has_reservation_conflict(entry, tx_id, mode)
            {
                return Err(match policy {
                    UniqueConflictPolicy::UniqueViolation => RdbError::unique_violation(format!(
                        "duplicate key value violates unique index \"{index_name}\""
                    )),
                    UniqueConflictPolicy::SerializationFailure => RdbError::serialization_failure(
                        "could not serialize access due to concurrent unique key modification",
                    ),
                });
            }
            rkeys.push(rkey);
        }

        for rkey in &rkeys {
            let entry = guard.unique_reservations.entry(rkey.clone()).or_default();
            apply_reservation_entry(entry, tx_id, mode);
        }
        if let Some(tx) = guard.active.get_mut(&tx_id) {
            for rkey in rkeys {
                let slot = tx.unique_reservations.entry(rkey).or_insert(mode);
                if mode == ReservationMode::Exclusive {
                    *slot = ReservationMode::Exclusive;
                }
            }
        }
        Ok(())
    }

    /// Restore a statement-level checkpoint on mid-statement error, releasing any TOAST extents
    /// and unique-key reservations acquired during the failed statement.
    pub fn restore_statement(&self, tx_id: RdbTxId, cp: StatementCheckpoint) -> RdbResult<()> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let ((released, downgraded), detached) = {
            let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            tx.last_activity_ms = now;
            tx.restore_statement(cp)
        };
        release_unique_reservations_keys(&mut guard.unique_reservations, tx_id, &released);
        downgrade_unique_reservations_to_shared(&mut guard.unique_reservations, tx_id, &downgraded);
        drop(guard);
        drop(detached);
        Ok(())
    }

    /// Roll back `tx_id` to `SAVEPOINT <name>`, releasing any TOAST extents and unique-key
    /// reservations acquired after that savepoint.
    pub fn rollback_to_savepoint(&self, tx_id: RdbTxId, name: &str) -> RdbResult<()> {
        let now = self.clock.now_ms();
        let mut guard = self.inner.lock();
        let ((released, downgraded), detached) = {
            let tx = guard.active.get_mut(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
            tx.last_activity_ms = now;
            tx.rollback_to_savepoint(name)?
        };
        release_unique_reservations_keys(&mut guard.unique_reservations, tx_id, &released);
        downgrade_unique_reservations_to_shared(&mut guard.unique_reservations, tx_id, &downgraded);
        drop(guard);
        drop(detached);
        Ok(())
    }

    /// Commit `tx_id` with full SI write-write and SSI rw-antidependency validation, atomic
    /// `Store::commit_kv_ops` (persisting user writes + monotonic `commit_seq` + SQS outbox
    /// records), branch-safe TOAST reference release, and delete-on-confirmed-delivery SQS dispatch.
    ///
    /// Exclusive unique-key reservations remain held across `commit_branch_mutations_durable` via
    /// [`UniqueReservationGuard`] so no concurrent transaction can observe an absent key before
    /// durable KV persistence finishes. Any error before KV commit succeeds drops `tx` and
    /// automatically releases all staged TOAST extents and unique-key reservations.
    pub async fn commit(
        &self,
        tx_id: RdbTxId,
        slab: &dyn SlabPort,
        outbox: Option<&OutboxDelivery>,
        vector_indexes: &VectorIndexRegistry,
    ) -> RdbResult<u64> {
        let commit = self.commit_durable(tx_id, slab, outbox, vector_indexes)?;
        let seq = commit.seq;
        commit.dispatch(outbox).await;
        Ok(seq)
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
            let tx = guard.active.get(&tx_id).ok_or_else(|| {
                RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
            })?;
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
                let tx = guard.active.remove(&tx_id).ok_or_else(|| {
                    RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
                })?;
                release_locks_inner(&mut guard.locks, tx_id);

                if !tx.outbox.is_empty() && outbox.is_none() {
                    release_unique_reservations_keys(
                        &mut guard.unique_reservations,
                        tx_id,
                        tx.unique_reservations.keys(),
                    );
                    drop(guard);
                    drop(store_guard);
                    drop(tx);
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
                    release_unique_reservations_keys(
                        &mut guard.unique_reservations,
                        tx_id,
                        tx.unique_reservations.keys(),
                    );
                    drop(guard);
                    drop(store_guard);
                    drop(tx);
                    return Err(RdbError::serialization_failure(
                        "table schema changed concurrently during transaction",
                    ));
                }

                if let Err(conflict) = validate_mvcc_conflicts(&tx, &guard.history) {
                    release_unique_reservations_keys(
                        &mut guard.unique_reservations,
                        tx_id,
                        tx.unique_reservations.keys(),
                    );
                    drop(guard);
                    drop(store_guard);
                    drop(tx);
                    return Err(conflict);
                }

                let new_seq = if tx.merge.is_none() && tx.writes.is_empty() && tx.outbox.is_empty()
                {
                    self.commit_seq.load(Ordering::Acquire)
                } else {
                    match self.allocate_commit_seq(floor) {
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
                    }
                };

                if !tx.writes.is_empty() || tx.isolation == RdbIsolationLevel::Serializable {
                    let rec = CommittedTxRecord {
                        commit_seq: new_seq,
                        start_seq: tx.start_seq,
                        write_keys: tx.writes.keys().cloned().collect(),
                        read_keys: tx.read_keys.clone(),
                        read_prefixes: tx.read_prefixes.clone(),
                    };
                    if guard.history.len() >= MAX_COMMIT_HISTORY {
                        guard.history.pop_front();
                    }
                    guard.history.push_back(rec);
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
        let tx = {
            let mut guard = self.inner.lock();
            release_locks_inner(&mut guard.locks, tx_id);
            let tx = guard.active.remove(&tx_id);
            if let Some(ref state) = tx {
                release_unique_reservations_keys(
                    &mut guard.unique_reservations,
                    tx_id,
                    state.unique_reservations.keys(),
                );
            }
            tx
        };
        drop(tx);
        Ok(())
    }
}

fn reap_idle_locked(guard: &mut TxManagerInner, now_ms: u64, idle_timeout_ms: u64) -> Vec<TxState> {
    let expired_ids: Vec<RdbTxId> = guard
        .active
        .iter()
        .filter(|(_, tx)| now_ms.saturating_sub(tx.last_activity_ms) >= idle_timeout_ms)
        .map(|(&id, _)| id)
        .collect();
    if expired_ids.is_empty() {
        return Vec::new();
    }
    let mut expired = Vec::with_capacity(expired_ids.len());
    for id in &expired_ids {
        release_locks_inner(&mut guard.locks, *id);
        if let Some(tx) = guard.active.remove(id) {
            release_unique_reservations_keys(
                &mut guard.unique_reservations,
                *id,
                tx.unique_reservations.keys(),
            );
            expired.push(tx);
        }
    }
    expired
}
