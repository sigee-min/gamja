//! SI write-write and SSI rw-antidependency conflict validation for committed MVCC history.

use super::{
    ReservationMode, RowLockUndo, TxState, UniqueReservationKey,
    outbox::{encode_outbox_key, encode_outbox_record},
};
use crate::storage::branch_io::{
    BranchCommitRequest, CommitMode, CommitOutcome, LogicalMutation, StoreCommitGuard, commit_at,
    superseded_intra_tx_toast,
};
use contracts::rdb::{RdbError, RdbIsolationLevel, RdbResult, RdbTxId};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) type OutboxKvRecords = Vec<(Vec<u8>, Vec<u8>)>;

pub(super) fn publish_tx_locked(
    store_guard: &StoreCommitGuard<'_>,
    tx: &mut TxState,
    new_seq: u64,
    now_ms: u64,
) -> RdbResult<(OutboxKvRecords, CommitOutcome)> {
    if tx.merge.is_none() && tx.writes.is_empty() && tx.outbox.is_empty() {
        return Ok((Vec::new(), CommitOutcome::default()));
    }
    let mutations: Vec<LogicalMutation> = tx
        .writes
        .iter()
        .map(|(k, v)| match v {
            Some(bytes) => LogicalMutation::Put(k.clone(), bytes.clone()),
            None => LogicalMutation::Delete(k.clone()),
        })
        .collect();

    let mut outbox_kv: OutboxKvRecords = Vec::with_capacity(tx.outbox.len());
    for (idx, msg) in tx.outbox.iter().enumerate() {
        let key = encode_outbox_key(new_seq, tx.tx_id.0, idx as u32);
        let encoded = encode_outbox_record(msg).map_err(RdbError::from_model_error)?;
        outbox_kv.push((key, encoded));
    }

    // Validate the exact diff cut under the same store guard as publication.
    // The checkpoint is metadata, never an overlay write or an outbox message.
    let mut records = Vec::new();
    if let Some((expected, progress)) = &tx.merge {
        if !outbox_kv.is_empty() {
            return Err(RdbError::internal("merge cannot send messages"));
        }
        if crate::storage::branch_io::read_persisted_commit_seq(&tx.store)? != *expected {
            return Err(RdbError::serialization_failure("RDB merge cut changed"));
        }
        let mut progress = progress.clone();
        progress.committed_generation = Some(new_seq);
        records.push((
            branch::keys::branch_merge_key(&progress.merge_id)?,
            branch::codec::encode_merge_progress(&progress)?,
        ));
    }
    // The commit takes over every allocation; superseded ones are released after it succeeds.
    let mut held = volume::CommitGuards::new();
    let mut superseded = Vec::new();
    if !tx.allocated_toast.is_empty() {
        superseded = superseded_intra_tx_toast(&tx.writes, tx.allocated_toast.extents())
            .map_err(RdbError::from_model_error)?;
        let empty = contracts::slab::StagedExtents::new(tx.allocated_toast.slab().clone());
        held.push(Box::new(std::mem::replace(&mut tx.allocated_toast, empty)));
    }
    let mut outcome = commit_at(
        store_guard,
        BranchCommitRequest {
            store: &tx.store,
            durability: tx.durability.as_ref(),
            scope_id: tx.tx_id.0,
            branch_name: tx.branch.as_deref(),
            commit_seq: new_seq,
            mutations: &mutations,
            outbox_records: if records.is_empty() {
                &outbox_kv
            } else {
                &records
            },
        },
        now_ms,
        CommitMode::Transaction(held),
    )
    .map_err(RdbError::from_model_error)?;
    outcome.retired_toast_to_release.extend(superseded);
    Ok((outbox_kv, outcome))
}

#[derive(Default)]
pub(super) struct LockEntry {
    pub(super) exclusive: Option<RdbTxId>,
    pub(super) shared: BTreeSet<RdbTxId>,
}

pub(super) fn has_reservation_conflict(
    entry: &LockEntry,
    tx_id: RdbTxId,
    mode: ReservationMode,
) -> bool {
    if let Some(holder) = entry.exclusive
        && holder != tx_id
    {
        return true;
    }
    match mode {
        ReservationMode::Shared => false,
        ReservationMode::Exclusive => entry.shared.iter().any(|&h| h != tx_id),
    }
}

pub(super) fn apply_reservation_entry(
    entry: &mut LockEntry,
    tx_id: RdbTxId,
    mode: ReservationMode,
) {
    match mode {
        ReservationMode::Shared => {
            if entry.exclusive != Some(tx_id) {
                entry.shared.insert(tx_id);
            }
        }
        ReservationMode::Exclusive => {
            entry.shared.remove(&tx_id);
            entry.exclusive = Some(tx_id);
        }
    }
}

pub(super) fn release_unique_reservations_keys<'a>(
    reservations: &mut BTreeMap<UniqueReservationKey, LockEntry>,
    tx_id: RdbTxId,
    keys: impl IntoIterator<Item = &'a UniqueReservationKey>,
) {
    for key in keys {
        let should_remove = if let Some(entry) = reservations.get_mut(key) {
            if entry.exclusive == Some(tx_id) {
                entry.exclusive = None;
            }
            entry.shared.remove(&tx_id);
            entry.exclusive.is_none() && entry.shared.is_empty()
        } else {
            false
        };
        if should_remove {
            reservations.remove(key);
        }
    }
}

pub(super) fn downgrade_unique_reservations_to_shared<'a>(
    reservations: &mut BTreeMap<UniqueReservationKey, LockEntry>,
    tx_id: RdbTxId,
    keys: impl IntoIterator<Item = &'a UniqueReservationKey>,
) {
    for key in keys {
        if let Some(entry) = reservations.get_mut(key)
            && entry.exclusive == Some(tx_id)
        {
            entry.exclusive = None;
            entry.shared.insert(tx_id);
        }
    }
}

pub(super) fn restore_row_locks(
    locks: &mut BTreeMap<Vec<u8>, LockEntry>,
    tx_id: RdbTxId,
    undos: Vec<(Vec<u8>, RowLockUndo)>,
) {
    for (key, undo) in undos.into_iter().rev() {
        let should_remove = if let Some(entry) = locks.get_mut(&key) {
            match undo {
                RowLockUndo::Release => {
                    if entry.exclusive == Some(tx_id) {
                        entry.exclusive = None;
                    }
                    entry.shared.remove(&tx_id);
                }
                RowLockUndo::DowngradeToShare => {
                    if entry.exclusive == Some(tx_id) {
                        entry.exclusive = None;
                        entry.shared.insert(tx_id);
                    }
                }
            }
            entry.exclusive.is_none() && entry.shared.is_empty()
        } else {
            false
        };
        if should_remove {
            locks.remove(&key);
        }
    }
}

pub(super) fn release_locks_inner(locks: &mut BTreeMap<Vec<u8>, LockEntry>, tx_id: RdbTxId) {
    locks.retain(|_, entry| {
        if entry.exclusive == Some(tx_id) {
            entry.exclusive = None;
        }
        entry.shared.remove(&tx_id);
        entry.exclusive.is_some() || !entry.shared.is_empty()
    });
}

#[derive(Clone, Debug)]
pub(super) struct CommittedTxRecord {
    pub(super) commit_seq: u64,
    pub(super) start_seq: u64,
    pub(super) write_keys: BTreeSet<Vec<u8>>,
    pub(super) read_keys: BTreeSet<Vec<u8>>,
    pub(super) read_prefixes: BTreeSet<Vec<u8>>,
}

fn key_matches_reads(
    key: &[u8],
    read_keys: &BTreeSet<Vec<u8>>,
    read_prefixes: &BTreeSet<Vec<u8>>,
) -> bool {
    if read_keys.contains(key) {
        return true;
    }
    read_prefixes.iter().any(|pfx| key.starts_with(pfx))
}

pub(super) fn validate_mvcc_conflicts(
    tx: &TxState,
    history: &VecDeque<CommittedTxRecord>,
) -> RdbResult<()> {
    if tx.writes.is_empty() {
        return Ok(());
    }
    for committed in history {
        if committed.commit_seq <= tx.start_seq {
            continue;
        }
        if matches!(
            tx.isolation,
            RdbIsolationLevel::RepeatableRead | RdbIsolationLevel::Serializable
        ) && tx.writes.keys().any(|k| committed.write_keys.contains(k))
        {
            return Err(RdbError::serialization_failure(
                "could not serialize access due to concurrent update (write-write conflict)",
            ));
        }

        if tx.isolation == RdbIsolationLevel::Serializable {
            let concurrent_overlap = committed.commit_seq > tx.start_seq;
            if concurrent_overlap {
                let tx_read_conflict = committed
                    .write_keys
                    .iter()
                    .any(|wk| key_matches_reads(wk, &tx.read_keys, &tx.read_prefixes));
                let committed_read_conflict = tx.writes.keys().any(|wk| {
                    key_matches_reads(wk, &committed.read_keys, &committed.read_prefixes)
                });
                if tx_read_conflict
                    && (committed_read_conflict || committed.start_seq <= tx.start_seq)
                {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to read/write dependencies among transactions (SSI)",
                    ));
                }
            }
        }
    }
    Ok(())
}
