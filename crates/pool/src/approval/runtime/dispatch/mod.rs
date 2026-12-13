//! Group-commit batch dispatch, protocol preparation, Tier 1 quorum fan-out, and projection.

mod commit;
mod prepare;

use super::{Action, Control, Job, Outcome, Reply, Runtime};
use crate::{block, files_approval as files, object_approval as s3};
use contracts::{block::BlockAdmin, replication::AuthorityTerm};
use model::{Error, Result, io};
use replication::QuorumCoordinator;
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    time::Duration,
};
use volume::journal::approval::{
    BatchItems, BatchOutcomes, BatchPublication, MAX_BATCH, Receipt, Work,
};

pub(super) enum PreparedStage {
    Block(block::approval::PreparedStage),
    Files(Box<files::PreparedStage>),
    Put(Box<s3::PreparedStage>),
    Merge(Box<crate::approval::object_merge::Stage>),
    TableKv(Box<crate::approval::table_kv::TableKvPreparedStage>),
}

pub(super) enum PreparedContext {
    Block(
        Arc<block::NativeBlockShard>,
        block::approval::PreparedContext,
    ),
    Files(files::PreparedContext),
    Put(Box<s3::PreparedContext>),
    Merge,
    TableKv(crate::approval::table_kv::TableKvPreparedContext),
}

pub(super) enum BatchQuorum<G> {
    Standalone,
    Primary {
        coord: Arc<QuorumCoordinator>,
        term: AuthorityTerm,
        _guard: G,
    },
}

pub(super) struct PreparedMutations {
    pub(super) count: usize,
    pub(super) receipts: [Option<Receipt>; MAX_BATCH],
    pub(super) outcomes: [Option<Result<Outcome>>; MAX_BATCH],
    pub(super) stages: [Option<PreparedStage>; MAX_BATCH],
    pub(super) contexts: [Option<PreparedContext>; MAX_BATCH],
    pub(super) survivor_indices: [usize; MAX_BATCH],
    pub(super) survivor_count: usize,
    pub(super) batch_class: io::Class,
}

type DispatchWorkResult = std::thread::Result<Result<Option<BatchOutcomes<Outcome>>>>;

impl Runtime {
    /// Completes 1 barrier or 1..=MAX_BATCH mutually non-conflicting mutations on one lane
    /// (Group Commit). All client responses are sent only after footprints and the lane have
    /// been released, so follow-on requests immediately observe the new view.
    /// Returns the number of settled commands (0 if timed out or closed and idle).
    pub fn dispatch_batch(&self, wait: Duration) -> Result<usize> {
        let executor = &self.bound.shared.executor;
        let mut replies: [Option<Reply>; MAX_BATCH] = std::array::from_fn(|_| None);
        let result = catch_unwind(AssertUnwindSafe(|| {
            executor.dispatch_batch(wait, |work| self.execute_work(work, &mut replies))
        }));
        self.finish_dispatch(result, &mut replies)
    }

    fn execute_work(
        &self,
        work: Work<'_, Job>,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        match work {
            Work::Barrier(receipt, job) => self.dispatch_barrier(receipt, job, replies),
            Work::Mutations(items, publication) => {
                self.dispatch_mutations(items, publication, replies)
            }
        }
    }

    fn dispatch_barrier(
        &self,
        receipt: Receipt,
        job: Job,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        replies[0] = Some(job.reply);
        drop(job.queued);
        let outcome = io::with_class(job.action.class(), || {
            io::trace::with_trace(job.trace, || self.execute_barrier_action(job.action))
        });
        BatchOutcomes::single((receipt, outcome))
    }

    fn execute_barrier_action(&self, action: Action) -> Result<Outcome> {
        let shared = &self.bound.shared;
        self.require_writable()?;
        match action {
            Action::Flush(owner, access) => {
                block::approval::validate_barrier(&owner, &shared.block, access)?;
                Ok(Outcome::Complete)
            }
            Action::FileCommit(files, inode, offset, count) => {
                files::validate_commit(&files, inode, offset, count)?;
                Ok(Outcome::Complete)
            }
            Action::Control(owner, volume, epoch, control) => {
                match control {
                    Control::Create(bytes) => owner.create(volume, epoch, bytes)?,
                    Control::Grant(attachment) => owner.grant(volume, epoch, attachment)?,
                    Control::Revoke(attachment) => owner.revoke(volume, epoch, attachment)?,
                    Control::Delete => {
                        self.settle_pending(|| {
                            shared.block.has_pending_volume(owner.shard(), volume)
                        })?;
                        owner.delete(volume, epoch)?;
                    }
                }
                Ok(Outcome::Complete)
            }
            _ => Err(Error::Corruption(
                "approval command and reservation differ".into(),
            )),
        }
    }

    fn dispatch_mutations(
        &self,
        items: BatchItems<(Receipt, Job)>,
        publication: BatchPublication<'_>,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        // Pre-write Tier 1 authority check BEFORE assigning lane sequences or disk I/O.
        let active_quorum = match self.acquire_batch_quorum(&publication) {
            Ok(quorum) => quorum,
            Err(error) => return prepare::fail_all_mutations(items, replies, &error),
        };

        // Phase 1: per-item protocol pre-checks & validate_epoch BEFORE
        // assigning contiguous lane sequences or issuing disk I/O.
        let mut prepared = self.prepare_mutations(items, &publication, replies);

        // Phase 2: single lane group commit + projection for all survivors.
        self.commit_and_project_mutations(&mut prepared, publication, active_quorum);

        commit::collect_batch_outcomes(&mut prepared)
    }

    fn finish_dispatch(
        &self,
        result: DispatchWorkResult,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> Result<usize> {
        let error = match result {
            Ok(Ok(Some(outcomes))) => {
                let settled = outcomes.len();
                let mut uncertain = false;
                for (idx, (_, outcome)) in outcomes.into_iter().enumerate() {
                    uncertain |= matches!(outcome, Err(Error::OutcomeUnknown(_)));
                    if let Some(reply) = replies[idx].take() {
                        let _ = reply.sender.send(outcome);
                    }
                }
                if uncertain {
                    self.reject_fenced();
                } else {
                    self.notify_checkpoint_if_needed();
                }
                return Ok(settled);
            }
            Ok(Ok(None)) => {
                self.notify_checkpoint_if_needed();
                return Ok(0);
            }
            Ok(Err(error)) => error,
            Err(panic) => {
                self.reject_fenced();
                resume_unwind(panic);
            }
        };
        self.reject_fenced();
        Err(error)
    }

    fn reject_fenced(&self) {
        self.bound.shared.executor.reject_undispatched(|job| {
            let _ = job.reply.sender.send(Err(Error::Conflict(
                "request did not reach approval before its Store was fenced".into(),
            )));
        });
        self.notify_checkpoint();
    }
}
