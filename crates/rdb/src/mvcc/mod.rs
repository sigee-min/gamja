//! Interactive multi-statement distributed MVCC (`SI` & `SSI`) transaction manager
//! with `SAVEPOINT`, row-level `FOR UPDATE` / `FOR SHARE` locks, write-write & SSI
//! rw-antidependency conflict detection (`40001`), `StagedExtents` RAII TOAST lifecycle,
//! bounded active transactions + idle-in-transaction TTL reaping, monotonic persisted
//! `commit_seq`, and atomic KV-persisted `aws_sqs` outbox delivery.

mod commit;
mod conflicts;
mod ddl;
mod locking;
pub mod outbox;
mod sequence;
mod tx_state;

use conflicts::{CommittedTxRecord, LockEntry};
pub(crate) use locking::SchemaFenceGuard;
pub(crate) use outbox::Committed;
pub use outbox::{
    DEFAULT_OUTBOX_LEASE_MS, OUTBOX_ENTRY_ID_ATTRIBUTE, OutboxDelivery, outbox_entry_id,
};
pub use tx_state::{
    BeginTxParams, ReservationMode, RowLockMode, StagedVectorOp, StatementCheckpoint, TxState,
    UniqueConflictPolicy, UniqueReservationKey,
};
use tx_state::{RollbackUndo, RowLockUndo};

use crate::vector_idx::VectorIndexRegistry;
use contracts::{
    rdb::{RdbError, RdbResult, RdbTxId},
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

fn tx_not_active(tx_id: RdbTxId) -> RdbError {
    RdbError::undefined_object(format!("transaction {} is not active", tx_id.0))
}

impl TxManagerInner {
    fn active_tx_mut(&mut self, tx_id: RdbTxId, now: u64) -> RdbResult<&mut TxState> {
        let tx = self
            .active
            .get_mut(&tx_id)
            .ok_or_else(|| tx_not_active(tx_id))?;
        tx.last_activity_ms = now;
        Ok(tx)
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
        locking::begin_schema_fence(&self.inner, table_key, prefix, branch, table_name)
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
        let expired = reap_idle_locked(&mut self.inner.lock(), now, self.idle_timeout_ms);
        let count = expired.len();
        drop(expired);
        count
    }

    pub fn begin(&self, params: BeginTxParams) -> RdbResult<RdbTxId> {
        self.ensure_store_seq_recovered(&params.store)?;
        let now = self.clock.now_ms();
        let expired;
        let result = {
            let mut guard = self.inner.lock();
            expired = reap_idle_locked(&mut guard, now, self.idle_timeout_ms);
            if guard.active.len() >= self.max_active_txs {
                Err(RdbError::internal(format!(
                    "maximum active transactions limit ({}) reached",
                    self.max_active_txs
                )))
            } else {
                let tx_id = RdbTxId(self.next_tx_id.fetch_add(1, Ordering::AcqRel));
                let start_seq = self.commit_seq.load(Ordering::Acquire);
                guard
                    .active
                    .insert(tx_id, TxState::new(tx_id, start_seq, now, params));
                Ok(tx_id)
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
        f(self.inner.lock().active_tx_mut(tx_id, now)?)
    }

    /// Acquire a row-level lock (`FOR UPDATE` or `FOR SHARE`) for `tx_id`, failing closed with
    /// SQLSTATE `40001` (`serialization_failure`) if held incompatibly by another transaction.
    pub fn acquire_row_lock(&self, tx_id: RdbTxId, key: &[u8], mode: RowLockMode) -> RdbResult<()> {
        locking::acquire_row_lock(&self.inner, self.clock.now_ms(), tx_id, key, mode)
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
        locking::reserve_unique_keys(&self.inner, self.clock.now_ms(), tx_id, keys, mode, policy)
    }

    /// Commit `tx_id` with full SI write-write and SSI rw-antidependency validation, atomic
    /// `Store::commit_kv_ops` (persisting user writes + monotonic `commit_seq` + SQS outbox
    /// records), branch-safe TOAST reference release, and delete-on-confirmed-delivery SQS dispatch.
    ///
    /// Exclusive unique-key reservations remain held across `commit_branch_mutations_durable` via
    /// [`locking::UniqueReservationGuard`] so no concurrent transaction can observe an absent key
    /// before durable KV persistence finishes. Any error before KV commit succeeds drops `tx` and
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
}

fn reap_idle_locked(guard: &mut TxManagerInner, now_ms: u64, idle_timeout_ms: u64) -> Vec<TxState> {
    if idle_timeout_ms == 0 {
        return Vec::new();
    }
    guard
        .active
        .iter()
        .filter(|(_, tx)| now_ms.saturating_sub(tx.last_activity_ms) >= idle_timeout_ms)
        .map(|(&id, _)| id)
        .collect::<Vec<_>>()
        .into_iter()
        .filter_map(|id| locking::remove_tx_and_release(guard, id))
        .collect()
}
