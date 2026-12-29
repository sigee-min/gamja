//! Shared approval port for integrating `FileSystem` with an external approval runtime.
use crate::{
    FileSystem,
    format::{backend, corrupt},
    model::Result,
};
use std::sync::Arc;

/// Scope of a COW mutation barrier relative to COMMIT requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowBarrierScope {
    /// Serialize against COMMIT for one inode only.
    Inode(u64),
    /// Serialize against all COMMIT requests in this dataset.
    Dataset,
}

/// Port implemented by a Pool's shared approval runtime for one `FileSystem` dataset.
///
/// Lock DAG invariant: `barrier_cow` MUST be entered BEFORE any `FileSystem` lock
/// (`recovery`, `namespace`, `locks`, `opened`) or `Store` writer.
pub trait FilesApproval: Send + Sync {
    /// Fail closed when the shared approval runtime has been fenced or shut down.
    fn require_healthy(&self) -> ::model::Result<()>;

    /// Persist immutable pages in the same order as their publication.
    fn prepare_stream(
        &self,
        operation: ::model::OperationId,
        input: &mut dyn std::io::Read,
    ) -> ::model::Result<contracts::PreparedBlob>;

    /// Execute an ordered `COMMIT` barrier for `inode` through the shared approval runtime.
    fn commit_approved(&self, inode: u64, offset: u64, count: u32) -> Result<()>;

    /// Execute the mutation while holding the barrier for its scope.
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

    pub(crate) fn read_transaction(&self) -> Result<volume::kv::ReadTransaction> {
        self.require_approval_healthy()?;
        self.database.begin_read().map_err(backend)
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
