//! Per-transaction buffered state: KV write buffer, SSI read sets, RAII TOAST staging,
//! transactional `pgvector` ops, `SAVEPOINT` stack, and statement-level atomicity checkpoints.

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
pub struct UniqueReservationKey {
    pub branch: Option<String>,
    pub key: Vec<u8>,
}

/// Error classification when a transaction attempts to reserve a unique key held by another
/// active or committing transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniqueConflictPolicy {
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
pub enum ReservationMode {
    Shared,
    Exclusive,
}

/// Staged `pgvector` index mutation buffered inside an active [`TxState`] and applied
/// atomically only upon `COMMIT` (cleanly discarded on `ROLLBACK`, conflict, or statement error).
#[derive(Clone, Debug)]
pub enum StagedVectorOp {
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

/// Snapshot of a transaction's staged state for `SAVEPOINT <name>` / `ROLLBACK TO SAVEPOINT`.
#[derive(Clone, Debug)]
struct SavepointFrame {
    name: String,
    read_only: bool,
    effective_settings: BTreeMap<String, Vec<String>>,
    pending_session_settings: BTreeMap<String, Vec<String>>,
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    allocated_toast_len: usize,
    pending_len: usize,
    outbox: Vec<RdbOutboxMessage>,
    staged_vector_ops_len: usize,
    unique_reservations: BTreeMap<UniqueReservationKey, ReservationMode>,
    row_lock_changes_len: usize,
    staged_schema_versions: BTreeMap<(u32, u32), u64>,
}

/// Internal statement-level atomicity checkpoint so a mid-statement constraint violation inside
/// an explicit `BEGIN ... COMMIT` transaction never leaves partial KV writes, TOAST extents,
/// outbox entries, staged `pgvector` mutations, or leaked unique-key reservations behind.
#[derive(Clone, Debug)]
pub struct StatementCheckpoint {
    writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    allocated_toast_len: usize,
    pending_len: usize,
    outbox_len: usize,
    staged_vector_ops_len: usize,
    unique_reservations: BTreeMap<UniqueReservationKey, ReservationMode>,
    staged_schema_versions: BTreeMap<(u32, u32), u64>,
}

/// Active interactive MVCC transaction state.
///
/// Newly allocated TOAST extents are owned by [`StagedExtents`], guaranteeing automatic
/// `SlabPort::release_batch` rollback on abort, conflict, idle reap, or KV commit failure.
pub struct TxState {
    pub(crate) merge: Option<(u64, branch::codec::MergeProgress)>,
    pub(crate) database_identity: Option<(String, u32)>,
    pub tx_id: RdbTxId,
    pub database: String,
    pub branch: Option<String>,
    pub isolation: RdbIsolationLevel,
    pub read_only: bool,
    pub(crate) statement_started: bool,
    /// Effective transaction `SET`/`SET LOCAL` overrides visible to subsequent statements.
    pub(crate) effective_settings: BTreeMap<String, Vec<String>>,
    /// Non-LOCAL `SET` assignments to publish to a stateful connection on successful COMMIT.
    pub(crate) pending_session_settings: BTreeMap<String, Vec<String>>,
    pub start_seq: u64,
    pub last_activity_ms: u64,
    pub store: Arc<Store>,
    pub durability: Arc<dyn KvDurabilityPort>,
    /// Buffered KV writes (`Some(v)` = Put, `None` = Delete).
    pub writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Point keys read by this transaction (for SSI rw-antidependency detection).
    pub read_keys: BTreeSet<Vec<u8>>,
    /// Table prefixes scanned by this transaction (predicate read set for SSI).
    pub read_prefixes: BTreeSet<Vec<u8>>,
    /// RAII guard owning newly allocated TOAST pointers (released automatically on drop).
    pub allocated_toast: StagedExtents,
    pub(super) pending: Vec<crate::storage::tuple::toast::Pending>,
    /// Staged `aws_sqs.send_message(...)` outbox entries (persisted atomically on commit, dropped on rollback).
    pub outbox: Vec<RdbOutboxMessage>,
    /// Staged `pgvector` index mutations (applied atomically on commit, discarded on rollback).
    pub staged_vector_ops: Vec<StagedVectorOp>,
    /// Unique-key and row-identity reservations owned by this transaction until commit/rollback.
    pub(super) unique_reservations: BTreeMap<UniqueReservationKey, ReservationMode>,
    /// Chronological row-lock acquisitions and `Share -> Update` upgrades for savepoint rollback.
    pub(super) row_lock_changes: Vec<(Vec<u8>, RowLockUndo)>,
    /// Minimum table `schema_version` used when staging row writes in this transaction.
    pub(super) staged_schema_versions: BTreeMap<(u32, u32), u64>,
    /// Named savepoint stack.
    savepoints: Vec<SavepointFrame>,
}

// Drop detached preparations only after the manager releases its map lock.
type RollbackCleanup = (RollbackUndo, Vec<tuple::toast::Pending>);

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
            pending: Vec::new(),
            outbox: Vec::new(),
            staged_vector_ops: Vec::new(),
            unique_reservations: BTreeMap::new(),
            row_lock_changes: Vec::new(),
            staged_schema_versions: BTreeMap::new(),
            savepoints: Vec::new(),
        }
    }

    pub fn record_read_key(&mut self, key: &[u8]) {
        self.read_keys.insert(key.to_vec());
    }

    pub fn record_read_prefix(&mut self, prefix: &[u8]) {
        self.read_prefixes.insert(prefix.to_vec());
    }

    pub fn stage_put(&mut self, key: Vec<u8>, value: Vec<u8>) {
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

    pub fn stage_outbox(&mut self, msg: RdbOutboxMessage) {
        self.outbox.push(msg);
    }

    pub fn stage_vector_upsert(&mut self, key: VectorIndexKey, pk: Vec<u8>, vec: Vec<f32>) {
        self.staged_vector_ops
            .push(StagedVectorOp::Upsert { key, pk, vec });
    }

    pub fn stage_vector_delete(&mut self, key: VectorIndexKey, pk: Vec<u8>) {
        self.staged_vector_ops
            .push(StagedVectorOp::Delete { key, pk });
    }

    /// Capture a statement-level rollback checkpoint before executing a DML statement.
    pub fn checkpoint_statement(&self) -> StatementCheckpoint {
        StatementCheckpoint {
            writes: self.writes.clone(),
            allocated_toast_len: self.allocated_toast.len(),
            pending_len: self.pending.len(),
            outbox_len: self.outbox.len(),
            staged_vector_ops_len: self.staged_vector_ops.len(),
            unique_reservations: self.unique_reservations.clone(),
            staged_schema_versions: self.staged_schema_versions.clone(),
        }
    }

    /// Restore a statement-level checkpoint on mid-statement error, immediately releasing
    /// any TOAST extents allocated by the failed statement, discarding its staged vector ops,
    /// and returning reservation changes and detached preparations for cleanup.
    pub(super) fn restore_statement(&mut self, cp: StatementCheckpoint) -> RollbackCleanup {
        self.allocated_toast
            .truncate_and_release(cp.allocated_toast_len);
        let detached = self.pending.split_off(cp.pending_len);
        self.writes = cp.writes;
        self.outbox.truncate(cp.outbox_len);
        self.staged_vector_ops.truncate(cp.staged_vector_ops_len);
        let (released_reservations, downgraded_reservations) =
            diff_reservations(&self.unique_reservations, &cp.unique_reservations);
        self.unique_reservations = cp.unique_reservations;
        self.staged_schema_versions = cp.staged_schema_versions;
        (
            RollbackUndo {
                released_reservations,
                downgraded_reservations,
                row_lock_undos: Vec::new(),
            },
            detached,
        )
    }

    pub fn create_savepoint(&mut self, name: &str) {
        self.savepoints.push(SavepointFrame {
            name: name.to_ascii_lowercase(),
            read_only: self.read_only,
            effective_settings: self.effective_settings.clone(),
            pending_session_settings: self.pending_session_settings.clone(),
            writes: self.writes.clone(),
            allocated_toast_len: self.allocated_toast.len(),
            pending_len: self.pending.len(),
            outbox: self.outbox.clone(),
            staged_vector_ops_len: self.staged_vector_ops.len(),
            unique_reservations: self.unique_reservations.clone(),
            row_lock_changes_len: self.row_lock_changes.len(),
            staged_schema_versions: self.staged_schema_versions.clone(),
        });
    }

    pub fn release_savepoint(&mut self, name: &str) -> RdbResult<()> {
        let target = name.to_ascii_lowercase();
        let pos = self
            .savepoints
            .iter()
            .rposition(|sp| sp.name == target)
            .ok_or_else(|| {
                RdbError::undefined_object(format!("savepoint \"{name}\" does not exist"))
            })?;
        self.savepoints.truncate(pos);
        Ok(())
    }

    /// Roll back to `name`, truncating and immediately releasing any TOAST extents allocated
    /// after that savepoint via [`StagedExtents::truncate_and_release`], discarding staged
    /// `pgvector` mutations, and returning reservation changes and detached preparations.
    pub(super) fn rollback_to_savepoint(&mut self, name: &str) -> RdbResult<RollbackCleanup> {
        let target = name.to_ascii_lowercase();
        let pos = self
            .savepoints
            .iter()
            .rposition(|sp| sp.name == target)
            .ok_or_else(|| {
                RdbError::undefined_object(format!("savepoint \"{name}\" does not exist"))
            })?;
        let frame = self.savepoints[pos].clone();
        self.allocated_toast
            .truncate_and_release(frame.allocated_toast_len);
        let detached = self.pending.split_off(frame.pending_len);
        self.read_only = frame.read_only;
        self.effective_settings = frame.effective_settings;
        self.pending_session_settings = frame.pending_session_settings;
        self.writes = frame.writes;
        self.outbox = frame.outbox;
        self.staged_vector_ops.truncate(frame.staged_vector_ops_len);
        let (released_reservations, downgraded_reservations) =
            diff_reservations(&self.unique_reservations, &frame.unique_reservations);
        self.unique_reservations = frame.unique_reservations;
        let row_lock_undos = self.row_lock_changes.split_off(frame.row_lock_changes_len);
        self.staged_schema_versions = frame.staged_schema_versions;
        self.savepoints.truncate(pos + 1);
        Ok((
            RollbackUndo {
                released_reservations,
                downgraded_reservations,
                row_lock_undos,
            },
            detached,
        ))
    }
}

fn diff_reservations(
    current: &BTreeMap<UniqueReservationKey, ReservationMode>,
    target: &BTreeMap<UniqueReservationKey, ReservationMode>,
) -> (Vec<UniqueReservationKey>, Vec<UniqueReservationKey>) {
    let mut removed = Vec::new();
    let mut downgraded = Vec::new();
    for (k, &mode) in current {
        match target.get(k) {
            None => removed.push(k.clone()),
            Some(&ReservationMode::Shared) if mode == ReservationMode::Exclusive => {
                downgraded.push(k.clone());
            }
            _ => {}
        }
    }
    (removed, downgraded)
}

impl super::TxManager {
    /// Encode outside the transaction map lock. A disappearing transaction
    /// leaves the staged acquisitions armed for cancellation.
    pub fn stage_row(
        &self,
        tx_id: RdbTxId,
        key: Vec<u8>,
        old_key: Option<&[u8]>,
        schema_version: u64,
        types: &[contracts::rdb::RdbColumnType],
        values: &[contracts::rdb::RdbValue],
    ) -> RdbResult<()> {
        let staged_schema =
            crate::storage::keys::parse_row_key_table(&key).map(|tkey| (tkey, schema_version));
        self.stage_encoded(
            tx_id,
            key,
            old_key,
            staged_schema,
            |slab, durability, owner| {
                tuple::encode_row(
                    schema_version,
                    types,
                    values,
                    slab,
                    Some((durability, owner)),
                )
            },
        )
    }

    /// Stage an independent copy of an encoded row with fresh TOAST pins.
    pub fn stage_row_copy(&self, tx_id: RdbTxId, key: Vec<u8>, source: &[u8]) -> RdbResult<()> {
        self.stage_encoded(tx_id, key, None, None, |_, durability, owner| {
            tuple::toast::copy_row(source, durability, owner)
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
            Arc<dyn KvDurabilityPort>,
            &[u8],
        )
            -> model::Result<(tuple::EncodedTuple, Option<tuple::toast::Pending>)>,
    ) -> RdbResult<()> {
        if !crate::storage::keys::is_rdb_row_key(&key) {
            return Err(RdbError::from_model_error(model::Error::InvalidArgument(
                "invalid TOAST row key".into(),
            )));
        }
        let (slab, durability, branch) = self.with_tx_mut(tx_id, |tx| {
            Ok((
                Arc::clone(tx.allocated_toast.slab()),
                Arc::clone(&tx.durability),
                tx.branch.clone(),
            ))
        })?;
        let owner = match branch {
            Some(name) => branch::keys::branch_overlay_key(
                &contracts::branch::BranchId::parse(&name).map_err(RdbError::from_model_error)?,
                &key,
            )
            .map_err(RdbError::from_model_error)?,
            None => key.clone(),
        };
        let (enc, pending) =
            encode(slab.as_ref(), durability, &owner).map_err(RdbError::from_model_error)?;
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
            if let Some(guard) = pending {
                tx.pending.push(guard);
            }
            Ok(())
        })
    }
}
