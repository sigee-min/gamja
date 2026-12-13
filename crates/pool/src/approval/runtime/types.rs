use crate::{
    Files, Pool, SharedPool, block as pool_block, files_approval as files, object_approval as s3,
};
use contracts::files::FileAttributes;
use contracts::{
    admission::Credit,
    block::{Access, Attachment, VolumeId},
    routing::OwnerEpoch,
};
use model::{
    PutOutcome, Result,
    io::{
        Class,
        trace::{Span, Trace},
    },
};
use std::{ops::Deref, sync::Arc};
use tokio::sync::oneshot;
use volume::budget::MemoryLease;

pub(super) const SLOTS: usize = 64;
pub(super) type FileCheck = Box<dyn Fn(&FileAttributes) -> filesystem::model::Result<()> + Send>;
pub(super) type EpochCheck = Box<dyn FnOnce() -> Result<u64> + Send>;

pub enum Outcome {
    Complete,
    Object(Box<PutOutcome>),
}

pub(in crate::approval) enum Action {
    Block(
        Arc<pool_block::NativeBlockShard>,
        pool_block::approval::Mutation,
    ),
    Flush(Arc<pool_block::NativeBlockShard>, Access),
    Control(
        Arc<pool_block::NativeBlockShard>,
        VolumeId,
        OwnerEpoch,
        Control,
    ),
    Files(Arc<Files>, Box<files::Mutation>, FileCheck, bool),
    FileCommit(Arc<Files>, u64, u64, u32),
    Put(Box<s3::Mutation>, EpochCheck),
    Merge(Box<crate::approval::object_merge::Stage>),
    TableKvBatch(
        u64,
        crate::approval::table_kv::ValidatedTableKvBatch,
        Arc<std::sync::OnceLock<Option<u64>>>,
    ),
}

pub(in crate::approval) enum Control {
    Create(u64),
    Grant(Attachment),
    Revoke(Attachment),
    Delete,
}

impl Action {
    pub(super) fn class(&self) -> Class {
        match self {
            Self::Block(..) | Self::Flush(..) => Class::Block,
            Self::Control(..) => Class::Control,
            Self::Files(..) | Self::FileCommit(..) => Class::Nfs,
            Self::Merge(..) | Self::Put(..) | Self::TableKvBatch(..) => Class::S3,
        }
    }
}

pub(super) struct Reply {
    pub(super) sender: oneshot::Sender<Result<Outcome>>,
    pub(super) _credit: Option<Credit>,
    pub(super) _memory: MemoryLease,
}

pub(crate) struct Job {
    pub(super) action: Action,
    pub(super) trace: Option<Arc<Trace>>,
    pub(super) queued: Option<Span>,
    pub(super) reply: Reply,
}

/// Guard keeping a drained bound Pool and its journal segment readers alive
/// until offline maintenance (`replace_device` / `evacuation::remove`) finishes.
pub struct DrainedShared {
    pub(super) bound: SharedPool<Job, SLOTS>,
    pub(super) generation: u64,
}

impl DrainedShared {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn pool(&self) -> &Pool {
        &self.bound.pool
    }
}

impl Deref for DrainedShared {
    type Target = Pool;

    fn deref(&self) -> &Pool {
        &self.bound.pool
    }
}

/// Active Tier 1 replication mode attached to a [`super::Runtime`].
#[derive(Clone, Default)]
pub(super) enum QuorumMode {
    /// Standalone single-node mode (zero replication overhead).
    #[default]
    Standalone,
    /// Replicated Tier 1 Follower: rejects local client writes fail-closed (`Conflict`)
    /// while permitting [`super::Runtime::append_replicated_batch`] and
    /// [`super::Runtime::project_through`] driven by the Primary.
    Follower,
    /// Active Tier 1 Primary routing write batches through the attached [`replication::QuorumCoordinator`].
    Primary(Arc<replication::QuorumCoordinator>),
}
