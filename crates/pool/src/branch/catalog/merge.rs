//! Typed comparison and merge entry points on the branch catalog.
use super::BranchStore;
use crate::branch::diff_merge::{self, DiffReadStats};
use branch::keys;
use contracts::branch::{
    DiffBranchReq, DiffPage, MAX_BRANCH_DIFF_LIMIT, MergeBranchReq, MergeReport,
};
use model::Result;

impl BranchStore {
    pub(in crate::branch) fn merge_snapshot(
        &self,
        dataset: model::DatasetId,
        key: &str,
        read_only: bool,
    ) -> Result<volume::Snapshot> {
        if let Some(runtime) = &self.runtime {
            return runtime.settled_object_snapshot(dataset, key, read_only);
        }
        self.store.snapshot()
    }

    pub fn diff_page(
        &self,
        req: &DiffBranchReq,
        images: Option<&mut Vec<contracts::branch::DiffImages>>,
    ) -> Result<DiffPage> {
        req.validate()?;
        if images.is_some() && !req.target_branch.is_main() {
            return Err(model::Error::InvalidArgument(
                "images require a main target".into(),
            ));
        }
        Ok(diff_merge::diff_branches(self, req, images)?.0)
    }

    /// Compute `O(|delta|)` typed differences between `source_branch` and `target_branch`.
    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        self.diff_page(req, None)
    }

    /// Compute `O(|delta|)` typed differences and return exact data-key read counters.
    pub fn diff_branches_with_stats(
        &self,
        req: &DiffBranchReq,
    ) -> Result<(DiffPage, DiffReadStats)> {
        req.validate()?;
        let before = self.store.logical_key_reads();
        let (page, mut stats) = diff_merge::diff_branches(self, req, None)?;
        stats.logical_key_reads = self.store.logical_key_reads().saturating_sub(before);
        Ok((page, stats))
    }

    /// Merge `source_branch` into `target_branch` through registered per-service write-path appliers.
    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        Ok(self
            .merge_branch_with_page_size(req, MAX_BRANCH_DIFF_LIMIT)?
            .0)
    }

    /// Merge `source_branch` with an explicit page size (bounded to `1..=1000`) and return read stats.
    pub fn merge_branch_with_page_size(
        &self,
        req: &MergeBranchReq,
        page_size: usize,
    ) -> Result<(MergeReport, DiffReadStats)> {
        self.merge_branch_checked(
            req,
            page_size,
            contracts::branch::MergePass::Apply,
            |_| Ok(()),
            || Ok(()),
        )
    }

    /// Routed callers validate merge-ID uniqueness across shards while the canonical execution
    /// lock is held. A single-store caller has no additional shards to check.
    pub fn merge_branch_checked(
        &self,
        req: &MergeBranchReq,
        page_size: usize,
        pass: contracts::branch::MergePass,
        check_identity: impl FnOnce(&str) -> Result<()>,
        check_lease: impl Fn() -> Result<()>,
    ) -> Result<(MergeReport, DiffReadStats)> {
        req.validate()?;
        let before = self.store.logical_key_reads();
        let report = diff_merge::merge_branch_with_page_size(
            self,
            req,
            self.now_ms(),
            (page_size, pass, check_lease),
            check_identity,
        )?;
        Ok((
            report,
            DiffReadStats {
                history_index_visits: 0,
                peak_history_keys: 0,
                logical_key_reads: self.store.logical_key_reads().saturating_sub(before),
            },
        ))
    }

    #[cfg(feature = "test-raw-store")]
    pub fn merge_progress(&self, id: &str) -> Result<branch::codec::MergeProgress> {
        self.store
            .snapshot()?
            .get_with(
                &keys::branch_merge_key(id)?,
                branch::codec::decode_merge_progress,
            )?
            .ok_or(model::Error::NotFound)
    }

    /// A retained merge identity is never reusable on another shard or incarnation.
    pub fn has_merge_id(&self, id: &str) -> Result<bool> {
        Ok(self
            .store
            .snapshot()?
            .get_with(&keys::branch_merge_key(id)?, |_| Ok(()))?
            .is_some())
    }
}
