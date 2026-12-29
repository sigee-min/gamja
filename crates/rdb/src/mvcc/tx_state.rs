//! Per-transaction buffered state: KV write buffer, SSI read sets, RAII TOAST staging,
//! transactional `pgvector` ops, `SAVEPOINT` stack, and statement-level atomicity checkpoints.

mod checkpoint;
pub(crate) use checkpoint::StatementCheckpoint;

use crate::{storage::tuple, vector_idx::VectorIndexKey};
use contracts::{
    rdb::{RdbError, RdbIsolationLevel, RdbOutboxMessage, RdbResult, RdbTxId},
    slab::{SlabPort, StagedExtents},
    storage::KvDurabilityPort,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use volume::Store;

/// Row lock mode requested by `SELECT ... FOR UPDATE` / `FOR SHARE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowLockMode {
    Share,
    Update,
}

/// Branch-scoped canonical key for exclusive transaction-scoped unique-key reservations.
/// Scoping by `(branch, key)` isolates independent COW branches from false conflicts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct UniqueReservationKey {
    pub(crate) branch: Option<String>,
    pub(crate) key: Vec<u8>,
}

/// Error classification when a transaction attempts to reserve a unique key held by another
/// active or committing transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UniqueConflictPolicy {
    /// Claiming a unique value (`INSERT` / `UPDATE`) fails closed with SQLSTATE `23505`.
    UniqueViolation,
    /// Deleting or modifying a row concurrently with an incompatible reservation fails closed
    /// with SQLSTATE `40001`.
    SerializationFailure,
}

/// Reservation strength for [`UniqueReservationKey`].
///
/// - [`Self::Exclusive`] serializes all writers (used for unique index keys, `INSERT`, `DELETE`,
///   PK-changing `UPDATE`, and any `UPDATE` on tables with secondary B-tree indexes).
/// - [`Self::Shared`] protects row identity for in-place PK-unchanged `UPDATE`s on PK-only tables:
///   compatible with other in-place `Shared` writers, but mutually exclusive with any `Exclusive`
///   PK-changing `UPDATE`, `DELETE`, or `INSERT` on the same row key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReservationMode {
    Shared,
    Exclusive,
}

/// Staged `pgvector` index mutation buffered inside an active [`TxState`] and applied
/// atomically only upon `COMMIT` (cleanly discarded on `ROLLBACK`, conflict, or statement error).
#[derive(Clone, Debug)]
pub(crate) enum StagedVectorOp {
    Upsert {
        key: VectorIndexKey,
        pk: Vec<u8>,
        vec: Vec<f32>,
    },
    Delete {
        key: VectorIndexKey,
        pk: Vec<u8>,
    },
}

/// Parameters for opening a new MVCC transaction via [`super::TxManager::begin`].
pub struct BeginTxParams {
    pub database: String,
    pub branch: Option<String>,
    pub isolation: RdbIsolationLevel,
    pub read_only: bool,
    pub store: Arc<Store>,
    pub slab: Arc<dyn SlabPort>,
    pub durability: Arc<dyn KvDurabilityPort>,
}

/// Inverse action restoring a transaction's row-lock ownership after a savepoint rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RowLockUndo {
    Release,
    DowngradeToShare,
}

/// Global lock-table undo actions produced by a partial rollback under `TxManager::inner`.
pub(super) struct RollbackUndo {
    pub(super) released_reservations: Vec<UniqueReservationKey>,
    pub(super) downgraded_reservations: Vec<UniqueReservationKey>,
    pub(super) row_lock_undos: Vec<(Vec<u8>, RowLockUndo)>,
}

/// Active interactive MVCC transaction state.
///
/// Newly allocated TOAST extents are owned by [`StagedExtents`], guaranteeing automatic
/// `SlabPort::release_batch` rollback on abort, conflict, idle reap, or KV commit failure.
pub struct TxState {
    pub(crate) merge: Option<(u64, branch::codec::MergeProgress)>,
    pub(crate) database_identity: Option<(String, u32)>,
    pub(crate) tx_id: RdbTxId,
    pub(crate) database: String,
    pub(crate) branch: Option<String>,
    pub(crate) isolation: RdbIsolationLevel,
    pub(crate) read_only: bool,
    pub(crate) statement_started: bool,
    /// Effective transaction `SET`/`SET LOCAL` overrides visible to subsequent statements.
    pub(crate) effective_settings: BTreeMap<String, Vec<String>>,
    /// Non-LOCAL `SET` assignments to publish to a stateful connection on successful COMMIT.
    pub(crate) pending_session_settings: BTreeMap<String, Vec<String>>,
    pub(crate) start_seq: u64,
    pub(crate) last_activity_ms: u64,
    pub(crate) store: Arc<Store>,
    pub(crate) durability: Arc<dyn KvDurabilityPort>,
    /// Buffered KV writes (`Some(v)` = Put, `None` = Delete).
    pub(crate) writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Point keys read by this transaction (for SSI rw-antidependency detection).
    pub(crate) read_keys: BTreeSet<Vec<u8>>,
    /// Table prefixes scanned by this transaction (predicate read set for SSI).
    pub(crate) read_prefixes: BTreeSet<Vec<u8>>,
    /// RAII guard owning newly allocated TOAST pointers (released automatically on drop).
    pub(crate) allocated_toast: StagedExtents,
    pending: Arc<parking_lot::Mutex<tuple::toast::Pending>>,
    /// Staged `aws_sqs.send_message(...)` outbox entries (persisted atomically on commit, dropped on rollback).
    pub(crate) outbox: Vec<RdbOutboxMessage>,
    /// Staged `pgvector` index mutations (applied atomically on commit, discarded on rollback).
    pub(crate) staged_vector_ops: Vec<StagedVectorOp>,
    /// Unique-key and row-identity reservations owned by this transaction until commit/rollback.
    pub(super) unique_reservations: BTreeMap<UniqueReservationKey, ReservationMode>,
    /// Chronological row-lock acquisitions and `Share -> Update` upgrades for savepoint rollback.
    pub(super) row_lock_changes: Vec<(Vec<u8>, RowLockUndo)>,
    /// Minimum table `schema_version` used when staging row writes in this transaction.
    pub(super) staged_schema_versions: BTreeMap<(u32, u32), u64>,
    /// Named savepoint stack.
    savepoints: Vec<checkpoint::SavepointFrame>,
}

impl TxState {
    pub(super) fn new(tx_id: RdbTxId, start_seq: u64, now_ms: u64, params: BeginTxParams) -> Self {
        Self {
            database_identity: None,
            merge: None,
            tx_id,
            database: params.database,
            branch: params.branch,
            isolation: params.isolation,
            read_only: params.read_only,
            statement_started: false,
            effective_settings: BTreeMap::new(),
            pending_session_settings: BTreeMap::new(),
            start_seq,
            last_activity_ms: now_ms,
            store: params.store,
            durability: params.durability,
            writes: BTreeMap::new(),
            read_keys: BTreeSet::new(),
            read_prefixes: BTreeSet::new(),
            allocated_toast: StagedExtents::new(params.slab),
            pending: Default::default(),
            outbox: Vec::new(),
            staged_vector_ops: Vec::new(),
            unique_reservations: BTreeMap::new(),
            row_lock_changes: Vec::new(),
            staged_schema_versions: BTreeMap::new(),
            savepoints: Vec::new(),
        }
    }

    pub(crate) fn record_read_key(&mut self, key: &[u8]) {
        self.read_keys.insert(key.to_vec());
    }

    pub(crate) fn record_read_prefix(&mut self, prefix: &[u8]) {
        self.read_prefixes.insert(prefix.to_vec());
    }

    pub(crate) fn stage_put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.writes.insert(key, Some(value));
    }

    pub fn stage_delete(&mut self, key: Vec<u8>) {
        self.writes.insert(key, None);
    }

    pub(crate) fn record_staged_schema_version(&mut self, tkey: (u32, u32), ver: u64) {
        self.staged_schema_versions
            .entry(tkey)
            .and_modify(|cur| *cur = (*cur).min(ver))
            .or_insert(ver);
    }

    pub(crate) fn stage_outbox(&mut self, msg: RdbOutboxMessage) {
        self.outbox.push(msg);
    }

    pub(crate) fn stage_vector_upsert(&mut self, key: VectorIndexKey, pk: Vec<u8>, vec: Vec<f32>) {
        self.staged_vector_ops
            .push(StagedVectorOp::Upsert { key, pk, vec });
    }

    pub(crate) fn stage_vector_delete(&mut self, key: VectorIndexKey, pk: Vec<u8>) {
        self.staged_vector_ops
            .push(StagedVectorOp::Delete { key, pk });
    }
}

impl super::TxManager {
    /// Encode outside the transaction map lock. A disappearing transaction
    /// drops its reservation once the last encoder exits.
    pub fn stage_row(
        &self,
        tx_id: RdbTxId,
        key: Vec<u8>,
        old_key: Option<&[u8]>,
        schema_version: u64,
        types: &[contracts::rdb::RdbColumnType],
        values: &[contracts::rdb::RdbValue],
    ) -> RdbResult<()> {
        let tkey = crate::storage::keys::parse_row_key_table(&key).map(|t| (t, schema_version));
        self.stage_encoded(tx_id, key, old_key, tkey, |slab, d, owner, pending| {
            tuple::encode_row(
                schema_version,
                types,
                values,
                slab,
                Some((d, owner, pending)),
            )
        })
    }

    /// Stage an independent copy of an encoded row with fresh TOAST pins.
    pub fn stage_row_copy(&self, tx_id: RdbTxId, key: Vec<u8>, source: &[u8]) -> RdbResult<()> {
        self.stage_encoded(tx_id, key, None, None, |_, d, owner, pending| {
            tuple::toast::copy_row(source, d, pending, owner)
        })
    }

    fn stage_encoded(
        &self,
        tx_id: RdbTxId,
        key: Vec<u8>,
        old_key: Option<&[u8]>,
        staged_schema: Option<((u32, u32), u64)>,
        encode: impl FnOnce(
            &dyn SlabPort,
            &dyn KvDurabilityPort,
            &[u8],
            &mut tuple::toast::Pending,
        ) -> model::Result<tuple::EncodedTuple>,
    ) -> RdbResult<()> {
        if !crate::storage::keys::is_rdb_row_key(&key) {
            return Err(RdbError::from_model_error(model::Error::InvalidArgument(
                "invalid TOAST row key".into(),
            )));
        }
        let (slab, durability, branch, pending) = self.with_tx_mut(tx_id, |tx| {
            let slab = Arc::clone(tx.allocated_toast.slab());
            Ok((
                slab,
                Arc::clone(&tx.durability),
                tx.branch.clone(),
                Arc::clone(&tx.pending),
            ))
        })?;
        let enc = (|| {
            let owner = match branch {
                Some(name) => {
                    let id = contracts::branch::BranchId::parse(&name)?;
                    branch::keys::branch_overlay_key(&id, &key)?
                }
                None => key.clone(),
            };
            encode(
                slab.as_ref(),
                durability.as_ref(),
                &owner,
                &mut pending.lock(),
            )
        })()
        .map_err(RdbError::from_model_error)?;
        let mut local = StagedExtents::from_extents(slab, enc.allocated_toast_ptrs);
        self.with_tx_mut(tx_id, |tx| {
            if let Some(old) = old_key {
                tx.stage_delete(old.to_vec());
            }
            tx.stage_put(key, enc.bytes);
            if let Some((tkey, ver)) = staged_schema {
                tx.record_staged_schema_version(tkey, ver);
            }
            tx.allocated_toast
                .track_batch(&local.disarm_after_kv_commit());

            Ok(())
        })
    }
}
