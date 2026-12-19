//! Commit a single DDL batch or a page of a fenced reclamation.
use super::TxManager;
use crate::storage::branch_io::{
    BranchCommitRequest, CommitMode, CommitOutcome, LogicalMutation, ReclaimPage, StoreCommitGuard,
    commit_at, store_commit_lock,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    storage::KvDurabilityPort,
};
use std::sync::Arc;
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
        self.commit_ddl_mutations_locked(
            &store_guard,
            store,
            durability,
            scope_id,
            branch_name,
            mutations,
        )
    }

    /// Commit an atomic DDL mutation batch while the caller already holds `store_guard`
    /// (so snapshot validation and rewrite share one store commit serialization boundary).
    pub(crate) fn commit_ddl_mutations_locked(
        &self,
        store_guard: &StoreCommitGuard<'_>,
        store: &Arc<Store>,
        durability: &dyn KvDurabilityPort,
        scope_id: Option<u64>,
        branch_name: Option<&str>,
        mutations: &[LogicalMutation],
    ) -> RdbResult<CommitOutcome> {
        if mutations.is_empty() {
            return Ok(CommitOutcome::default());
        }
        self.ensure_store_seq_recovered(store)?;
        let seq = self.allocate_commit_seq(Self::history_floor(store)?)?;
        commit_at(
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
            model::time::now_ms(),
            CommitMode::Ddl,
        )
        .map_err(RdbError::from_model_error)
    }

    /// Only prefix reclamation can commit a strict prefix. Ordinary DDL
    /// and user transactions remain atomic.
    pub(crate) fn commit_ddl_locked(
        &self,
        store_guard: &StoreCommitGuard<'_>,
        store: &Arc<Store>,
        durability: &dyn KvDurabilityPort,
        branch_name: Option<&str>,
        mutations: &[LogicalMutation],
        checkpoint: Option<(Vec<u8>, model::KvCommitDeadline)>,
    ) -> RdbResult<usize> {
        let mut page = ReclaimPage::default();
        page.checkpoint = checkpoint;
        self.ensure_store_seq_recovered(store)?;
        let seq = self.allocate_commit_seq(Self::history_floor(store)?)?;
        commit_at(
            store_guard,
            BranchCommitRequest {
                store,
                durability,
                scope_id: seq,
                branch_name,
                commit_seq: seq,
                mutations,
                outbox_records: &[],
            },
            model::time::now_ms(),
            CommitMode::Reclaim(&mut page),
        )
        .map_err(RdbError::from_model_error)?;
        Ok(page.rows)
    }
}
