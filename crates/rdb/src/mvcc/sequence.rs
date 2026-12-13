//! Recovery and allocation of the MVCC commit sequence.
use super::TxManager;
use crate::storage::branch_io::read_persisted_commit_seq;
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

    /// Monotonically recover `commit_seq` from the persisted system metadata key across `stores`.
    pub fn recover_from_stores(&self, stores: &[Arc<Store>]) -> RdbResult<u64> {
        for store in stores {
            let persisted = read_persisted_commit_seq(store).map_err(RdbError::from_model_error)?;
            if persisted > 0 {
                self.commit_seq.fetch_max(persisted, Ordering::AcqRel);
            }
            self.observed_stores.insert(Arc::as_ptr(store) as usize, ());
        }
        Ok(self.current_commit_seq())
    }

    pub(super) fn ensure_store_seq_recovered(&self, store: &Arc<Store>) -> RdbResult<()> {
        let ptr_key = Arc::as_ptr(store) as usize;
        if self.observed_stores.get(&ptr_key).is_some() {
            return Ok(());
        }
        let persisted = read_persisted_commit_seq(store).map_err(RdbError::from_model_error)?;
        if persisted > 0 {
            self.commit_seq.fetch_max(persisted, Ordering::AcqRel);
        }
        self.observed_stores.insert(ptr_key, ());
        Ok(())
    }
}
