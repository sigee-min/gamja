//! Table schema fences, row locks, unique-key reservations, and lock-release guards.

pub(super) use super::conflicts::{
    downgrade_unique_reservations_to_shared, release_locks_inner, release_unique_reservations_keys,
    restore_row_locks,
};
use super::{
    ReservationMode, RowLockMode, RowLockUndo, TxManagerInner, TxState, UniqueConflictPolicy,
    UniqueReservationKey,
    conflicts::{apply_reservation_entry, has_reservation_conflict},
};
use contracts::rdb::{RdbError, RdbResult, RdbTxId};
use parking_lot::Mutex;
use std::collections::BTreeSet;

/// RAII guard for a table schema fence in [`TxManagerInner`].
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
pub(super) struct UniqueReservationGuard<'a> {
    pub(super) inner: &'a Mutex<TxManagerInner>,
    pub(super) tx_id: RdbTxId,
    pub(super) keys: BTreeSet<UniqueReservationKey>,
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

pub(super) fn begin_schema_fence<'a>(
    inner: &'a Mutex<TxManagerInner>,
    table_key: (u32, u32),
    prefix: &[u8],
    branch: Option<&str>,
    table_name: &str,
) -> RdbResult<SchemaFenceGuard<'a>> {
    let mut guard = inner.lock();
    let has_active_writes = guard.active.values().any(|tx| {
        tx.branch.as_deref() == branch && tx.writes.keys().any(|k| k.starts_with(prefix))
    });
    if has_active_writes || !guard.active_schema_fences.insert(table_key) {
        return Err(RdbError::serialization_failure(format!(
            "cannot alter table \"{table_name}\" while a concurrent transaction has pending writes"
        )));
    }
    Ok(SchemaFenceGuard { inner, table_key })
}

pub(super) fn acquire_row_lock(
    inner: &Mutex<TxManagerInner>,
    now: u64,
    tx_id: RdbTxId,
    key: &[u8],
    mode: RowLockMode,
) -> RdbResult<()> {
    let mut guard = inner.lock();
    guard.active_tx_mut(tx_id, now)?;
    let inner = &mut *guard;
    let undo = {
        let entry = inner.locks.entry(key.to_vec()).or_default();
        if let Some(holder) = entry.exclusive
            && holder != tx_id
        {
            return Err(RdbError::serialization_failure(match mode {
                RowLockMode::Share => {
                    "could not serialize access due to concurrent FOR UPDATE lock"
                }
                RowLockMode::Update => "could not serialize access due to concurrent update lock",
            }));
        }
        match mode {
            RowLockMode::Share => {
                if entry.exclusive == Some(tx_id) || !entry.shared.insert(tx_id) {
                    None
                } else {
                    Some(RowLockUndo::Release)
                }
            }
            RowLockMode::Update => {
                if entry.shared.iter().any(|&h| h != tx_id) {
                    return Err(RdbError::serialization_failure(
                        "could not serialize access due to concurrent FOR SHARE lock",
                    ));
                }
                if entry.exclusive == Some(tx_id) {
                    None
                } else {
                    let had_shared = entry.shared.remove(&tx_id);
                    entry.exclusive = Some(tx_id);
                    Some(if had_shared {
                        RowLockUndo::DowngradeToShare
                    } else {
                        RowLockUndo::Release
                    })
                }
            }
        }
    };
    if let Some(undo) = undo
        && let Some(tx) = inner.active.get_mut(&tx_id)
    {
        tx.row_lock_changes.push((key.to_vec(), undo));
    }
    Ok(())
}

pub(super) fn reserve_unique_keys(
    inner: &Mutex<TxManagerInner>,
    now: u64,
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

    let mut guard = inner.lock();
    let branch = guard.active_tx_mut(tx_id, now)?.branch.clone();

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

    let inner = &mut *guard;
    if let Some(tx) = inner.active.get_mut(&tx_id) {
        for rkey in rkeys {
            let entry = inner.unique_reservations.entry(rkey.clone()).or_default();
            apply_reservation_entry(entry, tx_id, mode);
            let slot = tx.unique_reservations.entry(rkey).or_insert(mode);
            if mode == ReservationMode::Exclusive {
                *slot = ReservationMode::Exclusive;
            }
        }
    }
    Ok(())
}

/// Remove `tx_id` from active transactions and release its row locks and unique reservations.
pub(super) fn remove_tx_and_release(guard: &mut TxManagerInner, tx_id: RdbTxId) -> Option<TxState> {
    release_locks_inner(&mut guard.locks, tx_id);
    let tx = guard.active.remove(&tx_id)?;
    release_unique_reservations_keys(
        &mut guard.unique_reservations,
        tx_id,
        tx.unique_reservations.keys(),
    );
    Some(tx)
}
