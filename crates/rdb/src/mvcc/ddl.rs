//! Commit a single DDL batch or a page of a fenced reclamation.
use super::TxManager;
use crate::storage::branch_io::{
    BranchCommitRequest, CommitOutcome, LogicalMutation, StoreCommitGuard,
    commit_branch_mutations_locked, store_commit_lock,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    storage::KvDurabilityPort,
};
use std::sync::{Arc, atomic::Ordering};
use volume::Store;

impl TxManager {
    /// Atomically allocate the next monotonic DDL `commit_seq` and publish `mutations` to `store`
    /// under the authoritative per-store commit serialization boundary.
    pub fn commit_ddl_mutations(
        &self,
        store: &Arc<Store>,
        durability: &dyn KvDurabilityPort,
        scope_id: Option<u64>,
        branch_name: Option<&str>,
        mutations: &[LogicalMutation],
    ) -> RdbResult<CommitOutcome> {
        if mutations.is_empty() {
            return Ok(CommitOutcome::default());
        }
        let store_lock = store_commit_lock(store);
        let store_guard = store_lock.lock();
        self.commit_ddl_locked(
            &store_guard,
            store,
            durability,
            scope_id,
            branch_name,
            mutations,
        )
    }

    pub(crate) fn commit_ddl_locked(
        &self,
        store_guard: &StoreCommitGuard<'_>,
        store: &Arc<Store>,
        durability: &dyn KvDurabilityPort,
        scope_id: Option<u64>,
        branch_name: Option<&str>,
        mutations: &[LogicalMutation],
    ) -> RdbResult<CommitOutcome> {
        self.ensure_store_seq_recovered(store)?;
        let seq = self.commit_seq.fetch_add(1, Ordering::AcqRel) + 1;
        commit_branch_mutations_locked(
            store_guard,
            BranchCommitRequest {
                store,
                durability,
                scope_id: scope_id.unwrap_or(seq),
                branch_name,
                commit_seq: seq,
                mutations,
                outbox_records: &[],
            },
        )
        .map_err(RdbError::from_model_error)
    }
}
