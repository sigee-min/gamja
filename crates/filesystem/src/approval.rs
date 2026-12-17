//! Shared approval port for integrating `FileSystem` with an external approval runtime.
use crate::{
    ApprovedView, FileSystem,
    format::{backend, corrupt},
    model::Result,
};
use contracts::files::FileAttributes;
use std::sync::Arc;

/// Scope of a COW mutation barrier relative to pending Files journal approvals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowBarrierScope {
    /// Settle and serialize against pending approvals for one inode only.
    Inode(u64),
    /// Settle and serialize against all pending approvals in this dataset.
    Dataset,
}

/// Outcome of routing a bounded write through the shared approval journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovedWriteOutcome {
    /// The write was durably approved through the journal.
    Written(usize),
    /// The inode is a regular file ineligible for journal approval (open-unlinked
    /// `nlink == 0` or pending `TRUNCATES` cleanup) and must fall back to barriered COW.
    FallbackCow,
}

/// Pure attribute check evaluated against the selected projected inode state.
pub type ApprovedWriteCheck = Box<dyn Fn(&FileAttributes) -> Result<()> + Send>;

/// Port implemented by a Pool's shared approval runtime for one `FileSystem` dataset.
///
/// Lock DAG invariant: `barrier_cow` MUST be entered BEFORE any `FileSystem` lock
/// (`recovery`, `namespace`, `locks`, `opened`) or `Store` writer.
pub trait FilesApproval: Send + Sync {
    /// Fail closed when the shared approval runtime has been fenced or shut down.
    fn require_healthy(&self) -> ::model::Result<()>;

    /// Capture one consistent `(snapshot, pending)` view for a single inode.
    fn capture_inode(
        &self,
        inode: u64,
    ) -> ::model::Result<(volume::kv::Snapshot, Option<ApprovedView>)>;

    /// Capture one consistent `(snapshot, pending)` view for the whole dataset.
    fn capture_dataset(&self) -> ::model::Result<(volume::kv::Snapshot, Option<ApprovedView>)>;

    /// Capture one consistent `(snapshot, pending_edit_count)` for computing `live_epoch`.
    fn pending_dataset_count(&self) -> ::model::Result<(volume::kv::Snapshot, u64)>;

    /// Route a bounded regular-file write through the shared approval journal.
    ///
    /// Return `Ok(ApprovedWriteOutcome::FallbackCow)` ONLY when the regular file inode
    /// is ineligible for journal approval (`nlink == 0` or pending `TRUNCATES`).
    /// Never convert stale, permission, kind, or real conflict errors into fallback.
    fn write_approved(
        &self,
        inode: u64,
        offset: u64,
        body: &[u8],
        check: ApprovedWriteCheck,
    ) -> Result<ApprovedWriteOutcome>;

    /// Execute an ordered `COMMIT` barrier for `inode` through the shared approval runtime.
    fn commit_approved(&self, inode: u64, offset: u64, count: u32) -> Result<()>;

    /// Enter a COW mutation barrier for `scope`, settle any pending journal records
    /// covered by `scope`, and execute `run` while holding the barrier.
    fn barrier_cow(
        &self,
        scope: CowBarrierScope,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()>;
}

impl<M, B> FileSystem<M, B> {
    /// Attach a shared approval port to this filesystem instance.
    pub fn with_approval(mut self, approval: Arc<dyn FilesApproval>) -> Self {
        self.adapters.approval = Some(approval);
        self
    }

    pub(crate) fn require_approval_healthy(&self) -> Result<()> {
        if let Some(approval) = &self.adapters.approval {
            approval.require_healthy()?;
        }
        Ok(())
    }

    pub(crate) fn read_transaction_for_inode(
        &self,
        inode: u64,
    ) -> Result<(volume::kv::ReadTransaction, Option<ApprovedView>)> {
        if let Some(approval) = &self.adapters.approval {
            approval.require_healthy()?;
            let (snapshot, pending) = approval.capture_inode(inode)?;
            let tx = self.database.begin_read_at(snapshot).map_err(backend)?;
            Ok((tx, pending))
        } else {
            Ok((self.database.begin_read().map_err(backend)?, None))
        }
    }

    pub(crate) fn read_transaction_for_dataset(
        &self,
    ) -> Result<(volume::kv::ReadTransaction, Option<ApprovedView>)> {
        if let Some(approval) = &self.adapters.approval {
            approval.require_healthy()?;
            let (snapshot, pending) = approval.capture_dataset()?;
            let tx = self.database.begin_read_at(snapshot).map_err(backend)?;
            Ok((tx, pending))
        } else {
            Ok((self.database.begin_read().map_err(backend)?, None))
        }
    }

    pub(crate) fn with_cow_barrier<T>(
        &self,
        scope: CowBarrierScope,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let Some(approval) = &self.adapters.approval else {
            return run();
        };
        approval.require_healthy()?;
        let mut run = Some(run);
        let mut outcome = None;
        approval.barrier_cow(scope, &mut || {
            let work = run
                .take()
                .ok_or_else(|| corrupt("COW barrier invoked callback more than once"))?;
            outcome = Some(work()?);
            Ok(())
        })?;
        outcome.ok_or_else(|| corrupt("COW barrier succeeded without running callback"))
    }
}
