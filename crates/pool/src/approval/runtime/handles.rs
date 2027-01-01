//! Request admission, footprint builders, Files/Object read-write handles, and completion waiters.

use super::{Action, Job, Outcome, Reply, Runtime};
use crate::{
    approval::{Footprint, ObjectKey, Resource},
    files_approval as files, object_approval as s3,
};
use contracts::admission::Credit;
use contracts::files::FileAttributes;
use model::{
    DatasetId, Error, ObjectInfo, Result,
    io::trace::{self, Stage, Trace},
};
use std::sync::Arc;
use tokio::sync::oneshot;
use volume::{
    budget::MemoryLease,
    journal::approval::{Access, BarrierGuard, Charge, Receipt, Service},
};

impl Runtime {
    pub(crate) fn object_footprint(&self, dataset: DatasetId, key: &str) -> Result<Footprint> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        self.scoped_footprint(dataset, key)
    }

    /// The charge of one decision on a dataset: its tenant where the catalog
    /// names one, else the dataset itself.
    pub(in crate::approval) fn dataset_charge(
        &self,
        service: Service,
        dataset: DatasetId,
        bytes: usize,
    ) -> Charge {
        let owner = self
            .tenants
            .get()
            .and_then(|tenant| tenant(dataset))
            .unwrap_or(dataset.0);
        Charge {
            service: Some(service),
            owner,
            bytes,
        }
    }

    fn object_access(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Result<volume::journal::approval::Access<Resource>> {
        contracts::validation::validate_object_key_len(key)?;
        Ok(volume::journal::approval::Access {
            resource: Resource::Object(
                dataset.0,
                ObjectKey::new(&self.bound.pool.store, key.to_owned())?,
            ),
            start: 0,
            end: 1,
            write: true,
        })
    }

    pub(in crate::approval) fn scoped_footprint(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Result<Footprint> {
        Ok(Footprint::Single([self.object_access(dataset, key)?]))
    }

    /// Everything a delete, rename or merge of `keys` touches, known on arrival
    /// so that the one entry which waits is the one which decides.
    pub(crate) fn namespace_footprint(
        &self,
        dataset: DatasetId,
        keys: &[&str],
    ) -> Result<Footprint> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        let mut accesses = keys
            .iter()
            .map(|key| self.object_access(dataset, key))
            .collect::<Result<Vec<_>>>()?;
        accesses.push(Access {
            resource: Resource::Merge(dataset),
            start: 0,
            end: 1,
            write: true,
        });
        accesses.sort_by(|a, b| a.resource.cmp(&b.resource));
        accesses.dedup_by(|a, b| a.resource == b.resource);
        Ok(Footprint::Many(accesses))
    }

    /// Turn an active barrier into the decision it was ordered for.
    pub(in crate::approval) fn decide<'a>(
        &'a self,
        barrier: &BarrierGuard<'_, Footprint, Job, { super::SLOTS }>,
    ) -> Result<Pending<'a>> {
        let ticket = self.ticket()?;
        let memory = self.bound.pool.store.reserve_memory(256)?;
        Ok(Pending {
            ticket,
            runtime: self,
            receipt: Some(barrier.decide()?),
            trace: trace::current(),
            credit: None,
            memory: Some(memory),
        })
    }

    pub(crate) fn object_pair_footprint(
        &self,
        dataset: DatasetId,
        first: &str,
        second: &str,
    ) -> Result<Footprint> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        Ok(Footprint::two(
            self.object_access(dataset, first)?,
            self.object_access(dataset, second)?,
        ))
    }

    /// Prior file writes already persisted their proofs by the time this runs.
    pub fn commit_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        count: u32,
    ) -> Result<Completion> {
        let charge = self.dataset_charge(Service::Files, dataset, 0);
        let pending = self.admit(files::commit_barrier(dataset, inode)?, charge, None, 0)?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        pending.submit(Action::FileCommit(files, inode, offset, count), 0)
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
        Ok(files.read_checked(inode, offset, output, check)?)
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
        charge: Charge,
        credit: Option<Credit>,
        copied_bytes: usize,
    ) -> Result<Pending<'_>> {
        let ticket = self.ticket()?;
        let accesses = size_of_val(footprint.as_ref());
        let memory = self
            .bound
            .pool
            .store
            .reserve_memory(256 + copied_bytes + accesses)?;
        let receipt = self.bound.shared.executor.register(footprint, charge)?;
        Ok(Pending {
            ticket,
            runtime: self,
            receipt: Some(receipt),
            trace: trace::current(),
            credit,
            memory: Some(memory),
        })
    }
}

pub(in crate::approval) struct Pending<'a> {
    ticket: replication::lane::Ticket,
    runtime: &'a Runtime,
    receipt: Option<Receipt>,
    trace: Option<Arc<Trace>>,
    credit: Option<Credit>,
    memory: Option<MemoryLease>,
}

impl Pending<'_> {
    pub(in crate::approval) fn publish(
        self,
        class: model::io::Class,
        prepare: Box<super::Prepare>,
    ) -> Result<Completion> {
        let bytes = size_of_val(prepare.as_ref());
        self.submit(Action::Storage(class, prepare), bytes)
    }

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
            ticket: self.ticket,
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
            Outcome::Object(_) => Err(Error::Corruption(
                "unexpected approval response for non-object request".into(),
            )),
        }
    }

    pub(crate) fn blocking_wait_object(self) -> Result<model::PutOutcome> {
        match self.blocking_wait_raw()? {
            Outcome::Object(object) => Ok(*object),
            Outcome::Complete => Err(Error::Corruption(
                "unexpected non-object response for S3 request".into(),
            )),
        }
    }
}

fn result_lost() -> Error {
    Error::OutcomeUnknown("shared approval worker did not return an outcome".into())
}
