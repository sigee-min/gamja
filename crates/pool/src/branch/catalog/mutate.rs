#![forbid(unsafe_code)]
//! Branch catalog mutations (`create_branch`, `delete_branch`, `put_main`, `delete_main`).

mod creation;
mod deletion;

use super::{BranchStore, read_main_last_write_gen_snap, record_main_preimage_ops};
use crate::branch::commit::{OwnedKvOp, commit_branch_ops, lock_catalog};
use branch::{
    keys::{self, HistoryChangeKind},
    view::catalog_timestamp,
};
use contracts::{
    branch::{BranchId, BranchScope},
    table::decision::BranchReservation,
};
use model::{DatasetId, Error, Result};
use volume::{KvGuard, Snapshot};

impl BranchStore {
    /// Record a timestamp-to-generation index entry for `AsOfPoint::TimestampMs` time-travel.
    pub fn record_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        let _catalog_guard = lock_catalog();
        let _frontier = self.pin_cache.exclusive_frontier();
        let snap = self.store.snapshot()?;
        let gen_num = snap.generation().max(read_main_last_write_gen_snap(&snap)?);
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        drop(snap);
        let mut ops = vec![OwnedKvOp::Put(
            keys::branch_ts_key(timestamp_ms, gen_num).to_vec(),
            gen_num.to_be_bytes().to_vec(),
        )];
        push_ready_marker(&mut ops, stamp_marker);
        commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        Ok(gen_num)
    }

    /// Write a key on `main`, saving a COW pre-image in `\x82branch_hi2/` and a generation-ordered
    /// change entry in `\x82branch_hgen/` in the exact same atomic batch.
    pub fn put_main(&self, key: &[u8], value: &[u8]) -> Result<u64> {
        self.mutate_main(key, Some(value))
    }

    /// Delete a key on `main`, saving a COW pre-image in `\x82branch_hi2/` and a generation-ordered
    /// change entry in `\x82branch_hgen/` in the exact same atomic batch.
    pub fn delete_main(&self, key: &[u8]) -> Result<u64> {
        self.mutate_main(key, None)
    }

    fn mutate_main(&self, key: &[u8], value: Option<&[u8]>) -> Result<u64> {
        if keys::is_internal_branch_key(key) {
            let msg = if value.is_some() {
                "cannot overwrite internal branch keyspace"
            } else {
                "cannot delete internal branch keyspace"
            };
            return Err(Error::InvalidArgument(msg.into()));
        }
        let _catalog_guard = lock_catalog();
        let _frontier = self.pin_cache.history_writer();
        let snap = self.store.snapshot()?;
        let now_ms = catalog_timestamp(&snap, self.now_ms())?;
        let write_gen = contracts::branch_cow::next_history_generation(
            snap.generation(),
            read_main_last_write_gen_snap(&snap)?,
        )?;
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        let (change, leaf) = match value {
            Some(val) => (
                HistoryChangeKind::Put,
                OwnedKvOp::Put(key.to_vec(), val.to_vec()),
            ),
            None => (HistoryChangeKind::Delete, OwnedKvOp::Delete(key.to_vec())),
        };
        let mut ops = Vec::with_capacity(6);
        ops.extend(record_main_preimage_ops(&snap, key, write_gen, change)?);
        let gen_bytes = write_gen.to_be_bytes().to_vec();
        ops.push(OwnedKvOp::Put(
            keys::MAIN_LAST_GEN.to_vec(),
            gen_bytes.clone(),
        ));
        ops.push(OwnedKvOp::Put(
            keys::branch_ts_key(now_ms, write_gen).to_vec(),
            gen_bytes,
        ));
        push_ready_marker(&mut ops, stamp_marker);
        ops.push(leaf);
        drop(snap);
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        Ok(write_gen)
    }

    fn commit_catalog_ops(
        &self,
        datasets: &[DatasetId],
        guards: &[KvGuard<'_>],
        ops: &[OwnedKvOp],
    ) -> Result<()> {
        let kv_ops: Vec<_> = ops.iter().map(OwnedKvOp::as_kv_op).collect();
        self.commit_catalog_changes(datasets, guards, &kv_ops)
    }
}

fn push_ready_marker(ops: &mut Vec<OwnedKvOp>, stamp_marker: bool) {
    if stamp_marker {
        ops.push(OwnedKvOp::Put(
            keys::HIST_GEN_MARKER.to_vec(),
            keys::HIST_GEN_MARKER_VALUE.to_vec(),
        ));
    }
}

fn read_stamp(snap: &Snapshot, branch_id: &BranchId) -> Result<Option<BranchReservation>> {
    snap.get_with(
        &BranchReservation::stamp_key(branch_id),
        BranchReservation::decode,
    )
}

fn fork_created_ms(hold: &BranchReservation) -> Result<u64> {
    Ok(hold
        .fork
        .as_deref()
        .ok_or_else(|| Error::conflict("missing fork binding"))?
        .created_ms)
}

fn reject_database_scope(scope: &BranchScope) -> Result<()> {
    if matches!(scope, BranchScope::Database(_)) {
        return Err(Error::InvalidArgument(
            "database branches require the RDB owner".into(),
        ));
    }
    Ok(())
}
