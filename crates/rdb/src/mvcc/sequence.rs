//! Recovery and allocation of the MVCC commit sequence and store NUMERIC key-format admission.
use super::TxManager;
use crate::storage::{
    branch_io::read_persisted_commit_seq_snap, key_format::check_store_numeric_key_format,
};
use contracts::rdb::{RdbError, RdbResult};
use std::sync::{Arc, atomic::Ordering};
use volume::Store;

impl TxManager {
    // The shard can acquire a stack frontier after MVCC recovery. Re-read it
    // under the store commit lock before reserving a sequence for a writer.
    pub(super) fn history_floor(store: &Store) -> RdbResult<u64> {
        store
            .snapshot()
            .and_then(|snap| crate::storage::branch_io::read_main_last_gen_snap(&snap))
            .map_err(RdbError::from_model_error)
    }

    pub(super) fn allocate_commit_seq(&self, floor: u64) -> RdbResult<u64> {
        let previous = self
            .commit_seq
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.max(floor).checked_add(1)
            })
            .map_err(|_| {
                RdbError::from_model_error(model::Error::ResourceExhausted(
                    "RDB commit sequence exhausted".into(),
                ))
            })?;
        Ok(previous.max(floor) + 1)
    }

    /// Monotonically recover `commit_seq` and verify `NUMERIC` key format across `stores`.
    pub fn recover_from_stores(&self, stores: &[Arc<Store>]) -> RdbResult<u64> {
        for store in stores {
            self.ensure_store_seq_recovered(store)?;
        }
        Ok(self.current_commit_seq())
    }

    /// Admit `store` once via the single key-format check and monotonic `commit_seq` recovery.
    /// Failed admission never updates `commit_seq` or `observed_stores` and never mutates `store`.
    pub(crate) fn ensure_store_seq_recovered(&self, store: &Arc<Store>) -> RdbResult<()> {
        let ptr_key = Arc::as_ptr(store) as usize;
        if self.observed_stores.get(&ptr_key).is_some() {
            return Ok(());
        }
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        check_store_numeric_key_format(&snap)?;
        let persisted =
            read_persisted_commit_seq_snap(&snap).map_err(RdbError::from_model_error)?;
        if persisted > 0 {
            self.commit_seq.fetch_max(persisted, Ordering::AcqRel);
        }
        self.observed_stores.insert(ptr_key, ());
        Ok(())
    }
}
