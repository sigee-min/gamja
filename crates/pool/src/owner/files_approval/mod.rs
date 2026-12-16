//! Files publication and typed checkpoint staging through Store-wide approvals.
use contracts::files::{FileAttributes, FileTime};
mod range;
mod view;

use super::{Files, Pool};
use crate::approval::{Footprint, Resource};
use bytes::Bytes;
use filesystem::BLOCK_BYTES;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use std::sync::Arc;
pub use view::View;
use volume::{
    Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access, BatchPublication, Decision, Payload},
    },
};

#[derive(Debug)]
pub(crate) struct ApprovedWriteFallback;

impl std::fmt::Display for ApprovedWriteFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Files inode requires COW write fallback")
    }
}

impl std::error::Error for ApprovedWriteFallback {}

pub(crate) fn commit_barrier(dataset: DatasetId, inode: u64) -> Result<Footprint> {
    Ok(Footprint::Single([inode_access(dataset, inode, false)?]))
}

pub(crate) fn inode_cow_barrier(dataset: DatasetId, inode: u64) -> Result<Footprint> {
    Ok(Footprint::InodeAndData([
        inode_access(dataset, inode, true)?,
        Access {
            resource: Resource::FilesData(dataset.0, inode),
            start: 0,
            end: u64::MAX,
            write: true,
        },
    ]))
}

pub(crate) fn dataset_cow_barrier(dataset: DatasetId) -> Footprint {
    Footprint::Single([Access {
        resource: Resource::FilesInode(dataset.0),
        start: 0,
        end: u64::MAX,
        write: true,
    }])
}

pub(crate) fn validate_commit(files: &Files, inode: u64, offset: u64, count: u32) -> Result<()> {
    files
        .validate_commit(inode, offset, count)
        .map_err(Error::from)
}

fn inode_access(dataset: DatasetId, inode: u64, write: bool) -> Result<Access<Resource>> {
    if dataset == crate::SYSTEM_DATASET || inode == 0 || inode == u64::MAX {
        return Err(Error::InvalidArgument(
            "invalid Files approval inode".into(),
        ));
    }
    Ok(Access {
        resource: Resource::FilesInode(dataset.0),
        start: inode,
        end: inode + 1,
        write,
    })
}

pub struct Request {
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
}

impl Request {
    pub fn new(dataset: DatasetId, inode: u64, offset: u64, bytes: usize) -> Result<Self> {
        if dataset == crate::SYSTEM_DATASET || inode == 0 || inode == u64::MAX {
            return Err(Error::InvalidArgument(
                "invalid Files approval inode".into(),
            ));
        }
        range::check_range(offset, bytes)?;
        Ok(Self {
            dataset,
            inode,
            offset,
            bytes,
        })
    }

    pub fn footprint(&self) -> Footprint {
        Footprint::InodeAndData([
            Access {
                resource: Resource::FilesInode(self.dataset.0),
                start: self.inode,
                end: self.inode + 1,
                write: true,
            },
            Access {
                resource: Resource::FilesData(self.dataset.0, self.inode),
                start: self.offset,
                end: self.offset + self.bytes as u64,
                write: true,
            },
        ])
    }

    /// The ingress caller retains its existing byte credit for this payload.
    pub fn prepare(self, body: Bytes) -> Result<Mutation> {
        if body.len() != self.bytes {
            return Err(Error::InvalidArgument(
                "Files body differs from admitted range".into(),
            ));
        }
        let mut hashes = [ChunkId([0; 32]); range::FRAGMENTS];
        let first = (BLOCK_BYTES - (self.offset % BLOCK_BYTES as u64) as usize).min(body.len());
        if first < body.len() {
            hashes[0] = ChunkId::from_bytes(&body[..first]);
            for (hash, block) in hashes[1..]
                .iter_mut()
                .zip(body[first..].chunks(BLOCK_BYTES))
            {
                *hash = ChunkId::from_bytes(block);
            }
        }
        Ok(Mutation {
            request: self,
            body,
            hashes,
        })
    }
}

pub struct Mutation {
    request: Request,
    body: Bytes,
    hashes: [ChunkId; range::FRAGMENTS],
}

/// Validated Files mutation split into staging buffers and projection context for group commit.
pub struct PreparedStage {
    body: Bytes,
    encoded: [u8; Decision::HEADER_BYTES + range::MAX_DESCRIPTOR],
    encoded_len: usize,
    epoch: u64,
}

pub struct PreparedContext {
    memory: Option<MemoryLease>,
}

impl PreparedStage {
    pub fn batch_parts(&mut self) -> (u64, &mut [u8], &[u8]) {
        (
            self.epoch,
            &mut self.encoded[..self.encoded_len],
            &self.body,
        )
    }
}

impl PreparedContext {
    pub fn project(&mut self, view: &View, payload: Payload<'_>, record: &Record) -> Result<()> {
        let memory = self
            .memory
            .take()
            .ok_or_else(|| Error::Conflict("Files projection already consumed".into()))?;
        view.install(payload, record, Decision::decode(record)?, memory)
    }
}

impl Mutation {
    pub fn prepare_batch(
        self,
        pool: &Pool,
        files: &Files,
        view: &View,
        publication: &BatchPublication<'_>,
        check: impl Fn(&FileAttributes) -> filesystem::model::Result<()>,
    ) -> Result<(PreparedStage, PreparedContext)> {
        self.prepare_batch_with_fallback(pool, files, view, publication, check, false)
    }

    pub(crate) fn prepare_batch_with_fallback(
        self,
        pool: &Pool,
        files: &Files,
        view: &View,
        publication: &BatchPublication<'_>,
        check: impl Fn(&FileAttributes) -> filesystem::model::Result<()>,
        allow_fallback: bool,
    ) -> Result<(PreparedStage, PreparedContext)> {
        let request = &self.request;
        if request.dataset != files.dataset_id()
            || !publication.belongs_to(&pool.store)
            || !Arc::ptr_eq(&view.store, &pool.store)
        {
            return Err(Error::Conflict(
                "Files request requires this Store's shared approval view".into(),
            ));
        }
        let now = FileTime::now();
        let (snapshot, pending) = view.capture(request.dataset, request.inode)?;
        Pool::check_files_move_with(request.dataset, |key| snapshot.get(key))?;
        let range = request.offset..request.offset + request.bytes as u64;
        let (edit, prev_size) = match files.describe_approved_write_with_size(
            snapshot,
            pending,
            request.inode,
            range,
            now,
            &check,
        )? {
            Some(pair) => pair,
            None if allow_fallback => {
                return Err(Error::backend(ApprovedWriteFallback));
            }
            None => return Err(filesystem::model::Error::Conflict.into()),
        };
        let new_size = prev_size.max(edit.offset + u64::from(edit.bytes));
        let delta = contracts::ops::signed_usage_delta(new_size, prev_size);
        kv::check_guarded_u64_delta_preflight(
            &pool.store,
            &contracts::ops::quota_dataset_bytes_key(request.dataset),
            delta,
        )?;
        let fragments = range::count(request.offset, request.bytes);
        let cost = range::checkpoint_cost(files, edit)?;
        if !cost.fits(pool.store.limits().write_limit()) {
            return Err(volume::journal::approval::ApprovalJournal::request_unfit(
                "Files",
            ));
        }
        let memory = view::reserve_range(&pool.store)?;
        let encoded_len = Decision::HEADER_BYTES + range::descriptor_bytes(fragments);
        let mut encoded = [0; Decision::HEADER_BYTES + range::MAX_DESCRIPTOR];
        range::encode(
            request.dataset,
            edit,
            &self.hashes[..range::stored_hashes(fragments)],
            &mut encoded[Decision::HEADER_BYTES..encoded_len],
        );
        Ok((
            PreparedStage {
                body: self.body,
                encoded,
                encoded_len,
                epoch: edit.generation,
            },
            PreparedContext {
                memory: Some(memory),
            },
        ))
    }
}

pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(range::KIND)
}

pub(crate) fn dataset(decision: &Decision<'_>) -> Result<DatasetId> {
    if !matches(decision) || decision.mutation.len() < 12 {
        return Err(corrupt());
    }
    let dataset = DatasetId(model::binary::read_u64_be(&decision.mutation[4..12])?);
    if dataset == crate::SYSTEM_DATASET {
        return Err(corrupt());
    }
    Ok(dataset)
}

pub fn checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    files: &Files,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    let dataset = dataset(&decision)?;
    if dataset != files.dataset_id() || !payload.belongs_to(&pool.store) {
        return Err(corrupt());
    }
    Pool::check_files_move_with(dataset, |key| tx.get_committed(key))?;
    let (edit, hashes) = range::decode(record, decision.mutation, decision.epoch)?;
    if !(tx.write_cost() + range::checkpoint_cost(files, edit)?).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    range::checkpoint(tx, pool, files, payload, &decision, edit, hashes).map(|tx| (tx, true))
}

fn corrupt() -> Error {
    Error::Corruption("invalid shared Files approval".into())
}

#[cfg(test)]
mod tests;
