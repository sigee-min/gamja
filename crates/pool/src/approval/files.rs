//! `Weak<Runtime>`-backed `FilesApproval` bridge attached automatically by `Pool::filesystem`.
use super::runtime::Runtime;
use crate::files_approval;
use filesystem::{CowBarrierScope, FilesApproval, model::Result as FsResult};
use model::{DatasetId, Error, Result};
use std::sync::{Arc, Weak};

pub(super) fn install_files_approval(runtime: &Arc<Runtime>) -> Result<()> {
    let weak = Arc::downgrade(runtime);
    runtime
        .bound
        .pool
        .set_files_approval_factory(Arc::new(move |dataset, database| {
            let owner = weak.clone();
            database.set_publisher(move |guards, ops| {
                let runtime = owner
                    .upgrade()
                    .ok_or_else(|| Error::outcome_unknown("Files runtime closed"))?;
                runtime.require_writable()?;
                let payload = crate::branch::commit::encode_kv_ops_batch(guards, ops)?;
                let batch = super::table_kv::ValidatedTableKvBatch::files(
                    &runtime.bound.pool.store,
                    payload.into(),
                )?;
                Ok(runtime.submit_kv_batch(dataset.0, batch)?.is_some())
            });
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
    fn healthy_runtime(&self) -> Result<Arc<Runtime>> {
        let runtime = self.runtime.upgrade().ok_or_else(|| {
            Error::OutcomeUnknown("shared approval runtime is closed; reopen the Pool".into())
        })?;
        runtime.require_healthy()?;
        Ok(runtime)
    }
}

impl FilesApproval for RuntimeFilesApproval {
    fn require_healthy(&self) -> Result<()> {
        self.healthy_runtime().map(drop)
    }

    fn prepare_stream(
        &self,
        operation: model::OperationId,
        input: &mut dyn std::io::Read,
    ) -> Result<contracts::PreparedBlob> {
        let runtime = self.healthy_runtime()?;
        runtime.require_writable()?;
        let mut stream = crate::blob::journal::Stream::named(self.dataset, operation);
        stream.prepare(&runtime.bound.pool.blob, input, |bytes| {
            runtime.stage_pages(self.dataset, bytes)
        })?;
        Ok(contracts::PreparedBlob {
            receipt: stream.stage.receipt(self.dataset, operation)?,
            stored_bytes: stream.stored,
        })
    }

    fn commit_approved(&self, inode: u64, offset: u64, count: u32) -> FsResult<()> {
        let runtime = self.healthy_runtime()?;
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
        let runtime = self.healthy_runtime()?;
        let inode = match scope {
            CowBarrierScope::Inode(inode) => Some(inode),
            CowBarrierScope::Dataset => None,
        };
        let _barrier = runtime.enter_barrier(
            files_approval::cow_barrier(self.dataset, inode)?,
            runtime.dataset_charge(volume::journal::approval::Service::Files, self.dataset, 0),
        )?;
        run()
    }
}
