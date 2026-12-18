//! `Weak<Runtime>`-backed `FilesApproval` bridge attached automatically by `Pool::filesystem`.
use super::runtime::{Action, Outcome, Runtime};
use crate::files_approval;
use bytes::Bytes;
use filesystem::{
    ApprovedView, ApprovedWriteCheck, ApprovedWriteOutcome, CowBarrierScope, FilesApproval,
    model::Result as FsResult,
};
use model::{DatasetId, Error, Result};
use std::sync::{Arc, Weak};

pub(super) fn install_files_approval(runtime: &Arc<Runtime>) -> Result<()> {
    let weak = Arc::downgrade(runtime);
    runtime
        .bound
        .pool
        .set_files_approval_factory(Arc::new(move |dataset| {
            Arc::new(RuntimeFilesApproval {
                runtime: weak.clone(),
                dataset,
            })
        }))
}

struct RuntimeFilesApproval {
    runtime: Weak<Runtime>,
    dataset: DatasetId,
}

impl RuntimeFilesApproval {
    fn upgrade(&self) -> Result<Arc<Runtime>> {
        self.runtime.upgrade().ok_or_else(|| {
            Error::OutcomeUnknown("shared approval runtime is closed; reopen the Pool".into())
        })
    }
}

impl FilesApproval for RuntimeFilesApproval {
    fn require_healthy(&self) -> Result<()> {
        self.upgrade()?.require_healthy()
    }

    fn capture_inode(&self, inode: u64) -> Result<(volume::kv::Snapshot, Option<ApprovedView>)> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        files_approval::capture(&runtime.bound.shared.projection, self.dataset, inode)
    }

    fn capture_dataset(&self) -> Result<(volume::kv::Snapshot, Option<ApprovedView>)> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        files_approval::capture_dataset(&runtime.bound.shared.projection, self.dataset)
    }

    fn pending_dataset_count(&self) -> Result<(volume::kv::Snapshot, u64)> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        files_approval::pending_dataset_count(&runtime.bound.shared.projection, self.dataset)
    }

    fn write_approved(
        &self,
        inode: u64,
        offset: u64,
        body: &[u8],
        check: ApprovedWriteCheck,
    ) -> FsResult<ApprovedWriteOutcome> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        files_approval::validate_write(self.dataset, inode, offset, body.len())?;
        let footprint = files_approval::write_footprint(self.dataset, inode, offset, body.len());
        let pending = runtime.admit(footprint, None, body.len())?;
        let files = runtime.bound.pool.filesystem(self.dataset, false)?;
        let staged = files_approval::stage_write(
            self.dataset,
            inode,
            offset,
            body.len(),
            Bytes::copy_from_slice(body),
        )?;
        let completion = pending.submit(Action::Files(files, Box::new(staged), check, true), 0)?;
        match completion.blocking_wait_raw() {
            Ok(Outcome::Complete) => Ok(ApprovedWriteOutcome::Written(body.len())),
            Ok(Outcome::FallbackCow) => Ok(ApprovedWriteOutcome::FallbackCow),
            Ok(Outcome::Object(_)) => Err(filesystem::model::Error::Storage(Error::Corruption(
                "unexpected S3 response for Files write".into(),
            ))),
            Err(error) => Err(error.into()),
        }
    }

    fn commit_approved(&self, inode: u64, offset: u64, count: u32) -> FsResult<()> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        runtime
            .commit_file(self.dataset, inode, offset, count)?
            .blocking_wait()
            .map_err(filesystem::model::Error::from)
    }

    fn barrier_cow(
        &self,
        scope: CowBarrierScope,
        run: &mut dyn FnMut() -> FsResult<()>,
    ) -> FsResult<()> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        let footprint = match scope {
            CowBarrierScope::Inode(inode) => {
                files_approval::inode_cow_barrier(self.dataset, inode)?
            }
            CowBarrierScope::Dataset => files_approval::dataset_cow_barrier(self.dataset),
        };
        let _barrier = runtime.enter_barrier(footprint)?;
        runtime.settle_pending(|| match scope {
            CowBarrierScope::Inode(inode) => files_approval::has_pending_inode(
                &runtime.bound.shared.projection,
                self.dataset,
                inode,
            ),
            CowBarrierScope::Dataset => {
                files_approval::has_pending_dataset(&runtime.bound.shared.projection, self.dataset)
            }
        })?;
        run()
    }
}
