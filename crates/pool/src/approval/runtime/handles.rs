//! Request admission, footprint builders, Files/Object read-write handles, and completion waiters.

use super::{Action, Job, Outcome, Reply, Runtime};
use crate::{
    Files,
    approval::{Footprint, ObjectKey, Resource},
    files_approval as files, object_approval as s3,
};
use bytes::Bytes;
use contracts::admission::Credit;
use contracts::files::FileAttributes;
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, Result,
    io::trace::{self, Stage, Trace},
};
use std::sync::Arc;
use tokio::sync::oneshot;
use volume::{budget::MemoryLease, journal::approval::Receipt};

impl Runtime {
    pub(crate) fn object_footprint(&self, dataset: DatasetId, key: &str) -> Result<Footprint> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        self.scoped_footprint(dataset, key)
    }
    pub(in crate::approval) fn scoped_footprint(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Result<Footprint> {
        contracts::validation::validate_object_key_len(key)?;
        Ok(Footprint::Single([volume::journal::approval::Access {
            resource: Resource::Object(
                dataset.0,
                ObjectKey::new(&self.bound.pool.store, key.to_owned())?,
            ),
            start: 0,
            end: 1,
            write: true,
        }]))
    }

    pub(crate) fn object_pair_footprint(
        &self,
        dataset: DatasetId,
        first: &str,
        second: &str,
    ) -> Result<Footprint> {
        contracts::validation::validate_object_key_len(first)?;
        contracts::validation::validate_object_key_len(second)?;
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        let a = volume::journal::approval::Access {
            resource: Resource::Object(
                dataset.0,
                ObjectKey::new(&self.bound.pool.store, first.to_owned())?,
            ),
            start: 0,
            end: 1,
            write: true,
        };
        let b = volume::journal::approval::Access {
            resource: Resource::Object(
                dataset.0,
                ObjectKey::new(&self.bound.pool.store, second.to_owned())?,
            ),
            start: 0,
            end: 1,
            write: true,
        };
        Ok(Footprint::two(a, b))
    }

    pub fn admit_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        bytes: usize,
        credit: Credit,
    ) -> Result<FileWrite<'_>> {
        files::validate_write(dataset, inode, offset, bytes)?;
        let pending = self.admit(
            files::write_footprint(dataset, inode, offset, bytes),
            Some(credit),
            0,
        )?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        Ok(FileWrite {
            pending,
            dataset,
            inode,
            offset,
            bytes,
            files,
        })
    }

    /// Prior file writes already persisted their proofs by the time this runs.
    pub fn commit_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        count: u32,
    ) -> Result<Completion> {
        let pending = self.admit(files::commit_barrier(dataset, inode)?, None, 0)?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        pending.submit(Action::FileCommit(files, inode, offset, count), 0)
    }

    pub fn admit_put(
        &self,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
        credit: Credit,
    ) -> Result<Put<'_>> {
        let target =
            s3::PutTarget::new(&self.bound.pool, dataset, key, condition, metadata, false)?;
        let pending = self.admit(target.footprint(), Some(credit), 0)?;
        Ok(Put { pending, target })
    }

    pub(crate) fn admit_put_internal(
        &self,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
        credit: Option<Credit>,
        copied_bytes: usize,
    ) -> Result<Put<'_>> {
        let target = s3::PutTarget::new(&self.bound.pool, dataset, key, condition, metadata, true)?;
        let pending = self.admit(target.footprint(), credit, copied_bytes)?;
        Ok(Put { pending, target })
    }

    pub fn read_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        output: &mut [u8],
        check: impl FnOnce(&FileAttributes) -> filesystem::model::Result<()>,
    ) -> Result<usize> {
        self.require_healthy()?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        files::read(
            &self.bound.shared.projection,
            &files,
            inode,
            offset,
            output,
            check,
        )
    }

    pub fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.require_healthy()?;
        s3::head(
            &self.bound.shared.projection,
            &self.bound.pool,
            dataset,
            key,
        )
    }

    pub fn copy_object(
        &self,
        dataset: DatasetId,
        key: &str,
        output: &mut dyn std::io::Write,
    ) -> Result<ObjectInfo> {
        self.require_healthy()?;
        s3::copy(
            &self.bound.shared.projection,
            &self.bound.pool,
            dataset,
            key,
            output,
        )
    }

    pub(in crate::approval) fn admit(
        &self,
        footprint: Footprint,
        credit: Option<Credit>,
        copied_bytes: usize,
    ) -> Result<Pending<'_>> {
        self.require_healthy()?;
        if self.is_follower() {
            return Err(Error::Conflict(
                "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
            ));
        }
        let memory = self.bound.pool.store.reserve_memory(256 + copied_bytes)?;
        let receipt = self.bound.shared.executor.register(footprint)?;
        Ok(Pending {
            runtime: self,
            receipt: Some(receipt),
            trace: trace::current(),
            credit,
            memory: Some(memory),
        })
    }
}

pub(in crate::approval) struct Pending<'a> {
    runtime: &'a Runtime,
    receipt: Option<Receipt>,
    trace: Option<Arc<Trace>>,
    credit: Option<Credit>,
    memory: Option<MemoryLease>,
}

impl Pending<'_> {
    pub(in crate::approval) fn submit(
        mut self,
        action: Action,
        validator_bytes: usize,
    ) -> Result<Completion> {
        let (sender, receiver) = oneshot::channel();
        let mut memory = self
            .memory
            .take()
            .ok_or_else(|| Error::OutcomeUnknown("pending request missing memory".into()))?;
        memory.resize(memory.bytes().saturating_add(validator_bytes))?;
        let trace = self.trace.take();
        let queued = trace.as_ref().map(|trace| trace.span(Stage::ApprovalQueue));
        let envelope = Job {
            action,
            trace,
            queued,
            reply: Reply {
                sender,
                _credit: self.credit.take(),
                _memory: memory,
            },
        };
        let executor = &self.runtime.bound.shared.executor;
        let receipt = self
            .receipt
            .ok_or_else(|| Error::OutcomeUnknown("pending request missing receipt".into()))?;
        if matches!(
            envelope.action,
            Action::Flush(..) | Action::Control(..) | Action::FileCommit(..)
        ) {
            executor.barrier(receipt, envelope)?;
        } else {
            executor.prepared(receipt, envelope)?;
        }
        self.receipt = None;
        Ok(Completion(receiver))
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(receipt) = self.receipt {
            let _ = self.runtime.bound.shared.executor.cancel(receipt);
        }
    }
}

pub struct Completion(pub(super) oneshot::Receiver<Result<Outcome>>);

impl Completion {
    pub async fn wait(self) -> Result<Outcome> {
        self.0.await.map_err(|_| result_lost())?
    }

    pub(crate) fn blocking_wait_raw(self) -> Result<Outcome> {
        self.0.blocking_recv().map_err(|_| result_lost())?
    }

    pub(crate) fn blocking_wait(self) -> Result<()> {
        match self.blocking_wait_raw()? {
            Outcome::Complete => Ok(()),
            Outcome::Object(_) | Outcome::FallbackCow => Err(Error::Corruption(
                "unexpected approval response for non-object request".into(),
            )),
        }
    }

    pub(crate) fn blocking_wait_object(self) -> Result<model::PutOutcome> {
        match self.blocking_wait_raw()? {
            Outcome::Object(object) => Ok(*object),
            Outcome::Complete | Outcome::FallbackCow => Err(Error::Corruption(
                "unexpected non-object response for S3 request".into(),
            )),
        }
    }
}

fn result_lost() -> Error {
    Error::OutcomeUnknown("shared approval worker did not return an outcome".into())
}

pub struct FileWrite<'a> {
    pending: Pending<'a>,
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
    files: Arc<Files>,
}

impl FileWrite<'_> {
    pub fn submit(
        self,
        body: Bytes,
        check: impl Fn(&FileAttributes) -> filesystem::model::Result<()> + Send + 'static,
    ) -> Result<Completion> {
        let staged = files::stage_write(self.dataset, self.inode, self.offset, self.bytes, body)?;
        let validator_bytes = size_of_val(&check);
        self.pending.submit(
            Action::Files(self.files, Box::new(staged), Box::new(check), false),
            validator_bytes,
        )
    }
}

pub struct Put<'a> {
    pending: Pending<'a>,
    target: s3::PutTarget,
}

impl Put<'_> {
    pub fn submit(
        self,
        body: &Bytes,
        epoch: impl FnOnce() -> Result<u64> + Send + 'static,
    ) -> Result<Completion> {
        let staged = self.target.stage(&self.pending.runtime.bound.pool, body)?;
        let validator_bytes = size_of_val(&epoch);
        self.pending.submit(
            Action::Put(Box::new(staged), Box::new(epoch)),
            validator_bytes,
        )
    }
}
