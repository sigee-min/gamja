#![forbid(unsafe_code)]
//! Main-trunk change scans and bounded history index backfill.

use super::BranchStore;
use crate::branch::commit::{
    OwnedKvOp, commit_branch_ops, commit_conditional_branch_ops, lock_catalog,
};
use branch::{
    BackfillOp, BackfillReport, BackfillStepReport, ChangePage, ChangeScanStats,
    DEFAULT_BACKFILL_BATCH, keys,
};
use contracts::storage::tkv1_put_batch_bytes;
use model::Result;
use volume::tree::MAX_KEY_BYTES;

impl BranchStore {
    /// Enumerate main-trunk keys changed strictly after `base_generation` via `\x82branch_hgen/`.
    ///
    /// Fails closed with retryable [`branch::BranchHistoryIndexPending`] until the format marker
    /// is committed.
    pub fn changed_since(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<ChangePage> {
        let snap = self.store.snapshot()?;
        branch::changed_since(&snap, key_prefix, base_generation, cursor, limit)
    }

    /// Identical to [`Self::changed_since`], also returning seek and index-key read counters.
    pub fn changed_since_counted(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(ChangePage, ChangeScanStats)> {
        let snap = self.store.snapshot()?;
        branch::changed_since_counted(&snap, key_prefix, base_generation, cursor, limit)
    }

    /// Execute one bounded, crash-resumable backfill batch from `\x82branch_hist/` to
    /// `\x82branch_hgen/` through this store's [`contracts::storage::KvDurabilityPort`].
    pub fn backfill_history_index_step(&self, batch_limit: usize) -> Result<BackfillStepReport> {
        let _catalog_guard = lock_catalog();
        branch::backfill_history_index_step_with(
            &self.store,
            self.backfill_batch_limit(batch_limit),
            |ops| self.commit_backfill_ops(ops),
        )
    }

    /// Run resumable `\x82branch_hist/` -> `\x82branch_hgen/` backfill to completion.
    pub fn backfill_history_index(&self) -> Result<BackfillReport> {
        let _catalog_guard = lock_catalog();
        branch::backfill_history_index_with(
            &self.store,
            self.backfill_batch_limit(DEFAULT_BACKFILL_BATCH),
            |ops| self.commit_backfill_ops(ops),
        )
    }

    /// Run open-time backfill only when pre-existing history or branch/timestamp metadata exists
    /// without the ready marker, guaranteeing zero writes on unbranched stores.
    pub fn backfill_history_index_if_needed(&self) -> Result<()> {
        let snap = self.store.snapshot()?;
        if !branch::view::child_index_ready(&snap)? && snap.may_contain_prefix(keys::META) {
            self.backfill_child_edges()?;
        }
        if !branch::needs_history_index_backfill(&snap)? {
            return Ok(());
        }
        drop(snap);
        self.backfill_history_index()?;
        Ok(())
    }

    // Serialize with catalog publication. A restart can safely replay any
    // prefix of these idempotent puts before publishing the ready marker.
    fn backfill_child_edges(&self) -> Result<()> {
        let _catalog = lock_catalog();
        let snap = self.store.snapshot()?;
        if branch::view::child_index_ready(&snap)? {
            return Ok(());
        }
        let limit = self
            .backfill_batch_limit(DEFAULT_BACKFILL_BATCH)
            .min(self.store.limits().max_write_operations)
            .max(1);
        let mut ops = Vec::with_capacity(limit);
        let mut found = false;
        crate::scan_prefix_paged(&snap, keys::META).visit(|_, raw| {
            found = true;
            if let Some(edge) = branch::view::child_edge(&branch::decode_ref(raw)?) {
                ops.push(OwnedKvOp::Put(edge, Vec::new()));
                if ops.len() == limit {
                    commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
                    ops.clear();
                }
            }
            Ok(())
        })?;
        if found {
            ops.push(OwnedKvOp::Put(
                branch::view::CHILD_READY.to_vec(),
                Vec::new(),
            ));
            commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        }
        Ok(())
    }

    pub(super) fn commit_backfill_ops(&self, ops: &[BackfillOp]) -> Result<()> {
        branch::commit_backfill_ops_with(&self.store, ops, |guards, kv_ops| {
            commit_conditional_branch_ops(&self.store, self.bridge(), guards, kv_ops)
        })
    }

    fn backfill_batch_limit(&self, requested: usize) -> usize {
        let Some(transfer_limit) = self.bridge().tkv1_transfer_limit() else {
            return requested;
        };
        // Bound the replicated batch with the cursor/marker and both copies of each index key.
        let budget = transfer_limit.min(self.store.limits().max_write_bytes);
        let progress_bytes = tkv1_put_batch_bytes(
            2,
            keys::HIST_GEN_CURSOR.len()
                + MAX_KEY_BYTES
                + keys::HIST_GEN_MARKER.len()
                + keys::HIST_GEN_MARKER_VALUE.len(),
        );
        let entry_bytes = tkv1_put_batch_bytes(2, 2 * MAX_KEY_BYTES + 1);
        requested.min((budget.saturating_sub(progress_bytes) / entry_bytes).max(1))
    }
}
