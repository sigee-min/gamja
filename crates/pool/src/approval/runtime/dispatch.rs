//! Unified prepared-batch dispatch, protocol preparation, Tier 1 quorum fan-out, and projection.

use super::{Action, Control, Job, Outcome, QuorumMode, Reply, Runtime};
use crate::{approval::table_kv, block, files_approval as files, object_approval as s3};
use bytes::Bytes;
use contracts::{
    block::{Access, BlockAdmin},
    branch_stack::StackCutProof,
    replication::{AuthorityTerm, ReplicatedEntry},
    slab::StagedExtents,
};
use model::{
    ChunkId, Error, Result,
    io::{self, Class, trace},
};
use replication::QuorumCoordinator;
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, OnceLock},
    time::Duration,
};
use volume::{
    CommitGuard, CommitGuards,
    budget::MemoryLease,
    fault::{WritePhase, must_fence},
    journal::{
        PublishedRecord, Record,
        approval::{
            BatchItems, BatchOutcomes, BatchPublication, BatchRecord, Decision, MAX_BATCH, Payload,
            Receipt, Work,
        },
    },
};

const MAX_INLINE_DECISION: usize = 128;

/// Caller-owned decision scratch buffer passed as `&mut [u8]` to `BatchRecord`.
pub(crate) enum EncodedDecision {
    Inline {
        buf: [u8; MAX_INLINE_DECISION],
        len: usize,
    },
    Heap(Vec<u8>),
}

impl EncodedDecision {
    pub(crate) fn from_slice(src: &[u8]) -> Self {
        if src.len() <= MAX_INLINE_DECISION {
            let mut buf = [0u8; MAX_INLINE_DECISION];
            buf[..src.len()].copy_from_slice(src);
            Self::Inline {
                buf,
                len: src.len(),
            }
        } else {
            Self::Heap(src.to_vec())
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Inline { buf, len } => &mut buf[..*len],
            Self::Heap(vec) => vec.as_mut_slice(),
        }
    }
}

/// One validated mutation owning both its encoded journal decision and its projection context.
pub(crate) struct PreparedWrite {
    pub(crate) epoch: u64,
    pub(crate) encoded: EncodedDecision,
    pub(crate) payload: PreparedPayload,
}

/// Single plane-typed payload owning projection and completion state for one prepared write.
pub(crate) enum PreparedPayload {
    Block {
        owner: Arc<block::NativeBlockShard>,
        access: Access,
        offset: u64,
        bytes: usize,
        body: Option<Bytes>,
        _memory: MemoryLease,
    },
    Files {
        body: Bytes,
        projection_memory: Cell<Option<MemoryLease>>,
    },
    Put {
        descriptor: Bytes,
        object: model::PutOutcome,
        /// Owned until the journal takes them over at its border.
        staging: StagedExtents,
        _memory: MemoryLease,
    },
    Merge {
        payload: Bytes,
        _memory: MemoryLease,
    },
    TableKv {
        term: Option<AuthorityTerm>,
        cut_guard: Option<StackCutProof>,
        payload: Bytes,
        applied: Arc<OnceLock<Option<u64>>>,
        reservation: table_kv::ApplyReservation,
        held: CommitGuards,
        _memory: MemoryLease,
    },
}

impl PreparedWrite {
    fn as_record((index, write): &mut (usize, Self)) -> BatchRecord<'_> {
        let (descriptor, payload, held): (&[u8], &[u8], Option<&mut dyn CommitGuard>) =
            match &mut write.payload {
                PreparedPayload::Put {
                    descriptor,
                    staging,
                    ..
                } => (descriptor, &[], Some(staging)),
                PreparedPayload::TableKv { payload, held, .. } => (&[], payload, Some(held)),
                other => {
                    let (descriptor, body) = other.record_parts();
                    (descriptor, body, None)
                }
            };
        BatchRecord {
            batch_index: *index,
            epoch: write.epoch,
            encoded: write.encoded.as_mut_slice(),
            descriptor,
            payload,
            held,
        }
    }
}

impl PreparedPayload {
    pub(crate) fn record_parts(&self) -> (&[u8], &[u8]) {
        let bytes = self.wire_payload();
        if matches!(self, Self::Put { .. }) {
            (bytes, &[])
        } else {
            (&[], bytes)
        }
    }

    fn wire_payload(&self) -> &Bytes {
        static EMPTY: Bytes = Bytes::new();
        match self {
            Self::Block { body, .. } => body.as_ref().unwrap_or(&EMPTY),
            Self::Files { body, .. } => body,
            Self::Put { descriptor, .. } => descriptor,
            Self::Merge { payload, .. } | Self::TableKv { payload, .. } => payload,
        }
    }
}

/// The one owner of a batch that is appended whole: everything its entries stage.
#[derive(Default)]
struct BatchStaging<'a>(BatchItems<&'a mut dyn CommitGuard>);

impl CommitGuard for BatchStaging<'_> {
    fn hand_over(&mut self) {
        self.0.iter_mut().for_each(|held| held.hand_over());
    }
}

enum BatchQuorum<G> {
    Standalone,
    Primary {
        coord: Arc<QuorumCoordinator>,
        term: AuthorityTerm,
        _guard: G,
    },
}

fn fail_survivors(
    outcomes: &mut BatchOutcomes<Outcome>,
    survivors: &BatchItems<(usize, PreparedWrite)>,
    error: &Error,
) {
    for (batch_index, _) in survivors.iter() {
        outcomes[*batch_index].1 = Err(error.duplicate());
    }
}

fn fail_all_items(
    items: BatchItems<(Receipt, Job)>,
    replies: &mut [Option<Reply>; MAX_BATCH],
    error: Error,
) -> BatchOutcomes<Outcome> {
    let mut outcomes = BatchOutcomes::new();
    for (idx, (receipt, job)) in items.into_iter().enumerate() {
        replies[idx] = Some(job.reply);
        drop(job.queued);
        outcomes.push((receipt, Err(error.duplicate())));
    }
    outcomes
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
        let mut fallback_cow = [false; MAX_BATCH];
        let result = catch_unwind(AssertUnwindSafe(|| {
            executor.dispatch_batch(wait, |work| match work {
                Work::Barrier(receipt, job) => self.dispatch_barrier(receipt, job, &mut replies),
                Work::Mutations(items, publication) => {
                    self.dispatch_mutations(items, publication, &mut replies, &mut fallback_cow)
                }
            })
        }));
        self.finish_dispatch(result, &mut replies, &fallback_cow)
    }

    fn dispatch_barrier(
        &self,
        receipt: Receipt,
        job: Job,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        replies[0] = Some(job.reply);
        drop(job.queued);
        let shared = &self.bound.shared;
        let outcome = io::with_class(job.action.class(), || {
            trace::with_trace(job.trace, || {
                self.require_writable()?;
                match job.action {
                    Action::Flush(owner, access) => {
                        block::approval::validate_barrier(&owner, &shared.projection, access)?;
                    }
                    Action::FileCommit(files, inode, offset, count) => {
                        files::validate_commit(&files, inode, offset, count)?;
                    }
                    Action::Control(owner, volume, epoch, control) => match control {
                        Control::Create(bytes) => owner.create(volume, epoch, bytes)?,
                        Control::Grant(attachment) => owner.grant(volume, epoch, attachment)?,
                        Control::Revoke(attachment) => owner.revoke(volume, epoch, attachment)?,
                        Control::Delete => {
                            self.settle_pending(|| {
                                block::approval::has_pending_volume(
                                    &shared.projection,
                                    owner.shard(),
                                    volume,
                                )
                            })?;
                            owner.delete(volume, epoch)?;
                        }
                    },
                    _ => {
                        return Err(Error::Corruption(
                            "approval command and reservation differ".into(),
                        ));
                    }
                }
                Ok(Outcome::Complete)
            })
        });
        BatchOutcomes::single((receipt, outcome))
    }

    fn dispatch_mutations(
        &self,
        items: BatchItems<(Receipt, Job)>,
        publication: BatchPublication<'_>,
        replies: &mut [Option<Reply>; MAX_BATCH],
        fallback_cow: &mut [bool; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        let active_quorum = match self.quorum_mode() {
            Ok(QuorumMode::Primary(coord)) => match coord.begin_batch_guard() {
                Ok((term, guard)) => BatchQuorum::Primary {
                    coord,
                    term,
                    _guard: guard,
                },
                Err(error) => return fail_all_items(items, replies, error),
            },
            Ok(QuorumMode::Follower) => {
                return fail_all_items(
                    items,
                    replies,
                    Error::Conflict(
                        "Tier 1 replica is a Follower; writes must route to the active Primary"
                            .into(),
                    ),
                );
            }
            Ok(QuorumMode::Standalone) => BatchQuorum::Standalone,
            Err(error) => {
                if must_fence(&error, WritePhase::Admission) {
                    publication.fence_admission(&error);
                }
                return fail_all_items(items, replies, error);
            }
        };
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        let mut outcomes = BatchOutcomes::new();
        let mut survivors: BatchItems<(usize, PreparedWrite)> = BatchItems::new();
        let mut batch_class = Class::Block;
        let grouped = items.len() > 1;
        for (idx, (receipt, job)) in items.into_iter().enumerate() {
            replies[idx] = Some(job.reply);
            drop(job.queued);
            let class = job.action.class();
            let survivor_offset = survivors.len();
            let result = io::with_class(class, || {
                trace::with_trace(job.trace, || {
                    if grouped
                        && matches!(&job.action, Action::TableKvBatch(_, batch, _) if batch.cut_guard.is_some())
                    {
                        return Err(Error::Conflict(
                            "stack cut requires a settled approval batch".into(),
                        ));
                    }
                    match job.action {
                        Action::Block(staged) => {
                            block::approval::prepare_write(staged, &shared.projection, &publication)
                                .map(Some)
                        }
                        Action::Files(files, staged, check, allow_fallback) => {
                            files::prepare_write(
                                pool,
                                &files,
                                &shared.projection,
                                &publication,
                                *staged,
                                check,
                                allow_fallback,
                            )
                        }
                        Action::Put(staged, epoch) => s3::prepare_write(
                            pool,
                            &shared.projection,
                            &publication,
                            survivor_offset,
                            *staged,
                            epoch,
                        )
                        .map(Some),
                        Action::Merge(stage) => Ok(Some(PreparedWrite {
                            epoch: 1,
                            encoded: EncodedDecision::from_slice(&stage.encoded),
                            payload: PreparedPayload::Merge {
                                payload: stage.payload,
                                _memory: stage.memory,
                            },
                        })),
                        Action::TableKvBatch(table_id, batch, applied) => {
                            table_kv::prepare_batch(&pool.store, table_id, batch, applied).map(Some)
                        }
                        _ => Err(Error::Corruption(
                            "approval command and reservation differ".into(),
                        )),
                    }
                })
            });
            let slot_outcome = match result {
                Ok(Some(write)) => {
                    if survivors.is_empty() {
                        batch_class = class;
                    }
                    survivors.push((idx, write));
                    Err(Error::OutcomeUnknown(
                        "approval batch item did not settle".into(),
                    ))
                }
                Ok(None) => {
                    // Signal unpublished non-fencing rejection to Executor while delivering
                    // explicit `Outcome::FallbackCow` to the caller in `finish_dispatch`.
                    fallback_cow[idx] = true;
                    Err(Error::Conflict(
                        "Files inode requires COW write fallback".into(),
                    ))
                }
                Err(error) => {
                    // Prepare runs before the lane publication is attempted: fence now,
                    // before any survivor publishes, only when the fence policy says so.
                    if must_fence(&error, WritePhase::Admission) {
                        publication.fence_admission(&error);
                    }
                    Err(error)
                }
            };
            outcomes.push((receipt, slot_outcome));
        }
        self.commit_and_project_mutations(
            &mut outcomes,
            &mut survivors,
            batch_class,
            publication,
            active_quorum,
        );
        outcomes
    }

    fn commit_and_project_mutations<G>(
        &self,
        outcomes: &mut BatchOutcomes<Outcome>,
        survivors: &mut BatchItems<(usize, PreparedWrite)>,
        batch_class: Class,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
    ) {
        if survivors.is_empty() {
            return;
        }
        if let Err(fence_error) = publication.healthy() {
            fail_survivors(outcomes, survivors, &fence_error);
            return;
        }

        // A request may have waited across a role change after admission.
        let stale_term = survivors.iter().any(|(_, write)| {
            matches!(
                &write.payload,
                PreparedPayload::TableKv {
                    term: Some(expected),
                    ..
                } if !match &active_quorum {
                    BatchQuorum::Primary { term, .. } => *term == *expected && expected.0 != 0,
                    BatchQuorum::Standalone => expected.0 == 0,
                }
            )
        });
        if stale_term {
            fail_survivors(
                outcomes,
                survivors,
                &Error::Conflict("stale acquisition term".into()),
            );
            return;
        }

        // Guarded cuts are admitted as singletons during preparation.
        let cut_guard = match survivors.iter().next().map(|(_, w)| &w.payload) {
            Some(PreparedPayload::TableKv { cut_guard, .. }) => *cut_guard,
            _ => None,
        };
        let room = self.wait_payload_room(|| {
            publication.has_room(survivors.iter().map(|(_, write)| {
                let (descriptor, body) = write.payload.record_parts();
                (
                    &write.encoded.as_slice()[Decision::HEADER_BYTES..],
                    descriptor,
                    body,
                )
            }))
        });
        if let Err(error) = room {
            fail_survivors(outcomes, survivors, &error);
            return;
        }
        let commit_result = io::with_class(batch_class, || match active_quorum {
            BatchQuorum::Primary {
                coord,
                term,
                _guard: _quorum_guard,
            } => self.commit_replicated_batch(publication, &coord, term, survivors, cut_guard),
            BatchQuorum::Standalone => {
                if survivors
                    .iter()
                    .any(|(_, w)| table_kv::has_deadline(w.encoded.as_slice()))
                {
                    return Err(Error::Conflict("guarded quorum authority detached".into()));
                }
                if cut_guard.is_some() {
                    return Err(Error::Conflict("stack cut lost quorum authority".into()));
                }
                publication.commit_batch(
                    survivors,
                    PreparedWrite::as_record,
                    |_, (_, w), payload, record| self.project_survivor(w, payload, record),
                )
            }
        });

        match commit_result {
            Ok(_) => {
                for (batch_index, write) in std::mem::take(survivors) {
                    outcomes[batch_index].1 = Ok(match write.payload {
                        PreparedPayload::Block {
                            owner,
                            access,
                            offset,
                            bytes,
                            ..
                        } => {
                            owner.record_access(access, offset, bytes);
                            Outcome::Complete
                        }
                        PreparedPayload::Put { object, .. } => Outcome::Object(Box::new(object)),
                        PreparedPayload::Files { .. }
                        | PreparedPayload::Merge { .. }
                        | PreparedPayload::TableKv { .. } => Outcome::Complete,
                    });
                }
            }
            Err(error) => fail_survivors(outcomes, survivors, &error),
        }
    }

    fn project_survivor(
        &self,
        write: &PreparedWrite,
        payload: Payload<'_>,
        record: &Record,
    ) -> Result<()> {
        if let PreparedPayload::TableKv {
            payload: kv_payload,
            applied,
            reservation,
            ..
        } = &write.payload
        {
            return table_kv::project_prepared(
                &self.bound.pool.store,
                kv_payload,
                applied,
                reservation,
                payload,
                record,
                Some(&self.bound.pool),
            );
        }
        let memory = match &write.payload {
            PreparedPayload::Files {
                projection_memory, ..
            } => Some(
                projection_memory
                    .take()
                    .ok_or_else(|| Error::Conflict("Files projection already consumed".into()))?,
            ),
            _ => None,
        };
        self.bound.shared.projection.project(
            &self.bound.pool,
            payload,
            record,
            Decision::decode(record)?,
            memory,
        )
    }

    fn commit_replicated_batch(
        &self,
        publication: BatchPublication<'_>,
        coord: &QuorumCoordinator,
        term: AuthorityTerm,
        survivors: &mut BatchItems<(usize, PreparedWrite)>,
        cut_guard: Option<StackCutProof>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let payload_bytes = survivors.iter().fold(0usize, |acc, (_, write)| {
            acc.saturating_add(write.payload.wire_payload().len())
        });
        let _repl_mem = self.bound.pool.store.reserve_memory(payload_bytes)?;
        let mut wire_payloads = [const { Bytes::new() }; MAX_BATCH];
        for (dst, (_, write)) in wire_payloads.iter_mut().zip(survivors.iter()) {
            *dst = write.payload.wire_payload().clone();
        }
        let shard_id = self.shard_id();
        let dedicated_shard_quorum = coord.repl_state().store().id() == self.bound.pool.store.id();
        let _order_guard = coord.lock_batch_order();
        if let Some(guard) = cut_guard
            && (guard.leadership_term != term.get()
                || self.last_order() != guard.approval_order
                || self.visible_sequences() != guard.approval_sequences
                || self.bound.pool.store.generation()? != guard.store_generation
                || !self
                    .quorum()
                    .is_some_and(|current| std::ptr::eq(current.as_ref(), coord)))
        {
            return Err(Error::Conflict(
                "stack cut approval or snapshot changed".into(),
            ));
        }
        table_kv::decide_batch(&self.bound.pool.store, coord, survivors)?;
        let shared = &self.bound.shared;
        let router = self.shard_project_hook();
        let replay = |payload: Payload<'_>, record: &Record, decision: Decision<'_>| {
            shared.project_with_router(self, payload, record, decision, router.as_ref())
        };
        let project_fn =
            |_: usize, (_, w): &(usize, PreparedWrite), payload: Payload<'_>, record: &Record| {
                self.project_survivor(w, payload, record)
            };
        if shard_id > 0 && !dedicated_shard_quorum {
            let (origin_incarnation, first_origin_seq) = publication.origin_identity()?;
            let mut staging = BatchStaging::default();
            let routed_items: Vec<replication::RoutedShardItem<'_>> = survivors
                .iter_mut()
                .zip(wire_payloads.iter_mut())
                .enumerate()
                .map(|(idx, (item, payload))| {
                    let record = PreparedWrite::as_record(item);
                    if let Some(held) = record.held {
                        staging.0.push(held);
                    }
                    replication::RoutedShardItem {
                        epoch: record.epoch,
                        origin_incarnation,
                        origin_sequence: first_origin_seq + idx as u64,
                        mutation: &record.encoded[Decision::HEADER_BYTES..],
                        payload: std::mem::take(payload),
                    }
                })
                .collect();
            let global_entries = coord.replicated_log().append_routed_entries(
                shard_id,
                term,
                &routed_items,
                &mut staging,
            )?;
            drop((routed_items, staging));
            let last_global_order = global_entries.last().map_or(0, |entry| entry.order);
            // The entries are in the global log: no later failure is a definite answer.
            return (|| {
                coord.replicate_entries(global_entries)?;
                let committed = publication.commit_batch_replicated(
                    term.get(),
                    survivors,
                    PreparedWrite::as_record,
                    |_, _| Ok(()),
                    replay,
                    project_fn,
                )?;
                coord.replicated_log().commit_through(last_global_order)?;
                Ok(committed)
            })()
            .map_err(|error: Error| match error {
                Error::OutcomeUnknown(_) => error,
                _ => {
                    Error::outcome_unknown(format!("routed approval failed after append: {error}"))
                }
            });
        }
        publication.commit_batch_replicated(
            term.get(),
            survivors,
            PreparedWrite::as_record,
            |_lane, published| {
                let mut entries = Vec::with_capacity(published.len());
                for (record, payload) in published.iter().zip(wire_payloads.iter_mut()) {
                    let decision = Decision::decode(record)?;
                    let (origin_incarnation, origin_sequence) =
                        decision.origin.ok_or_else(|| {
                            Error::Corruption("replicated decision missing origin".into())
                        })?;
                    entries.push(ReplicatedEntry {
                        shard_id: 0,
                        order: decision.order,
                        epoch: decision.epoch,
                        origin_incarnation,
                        origin_sequence,
                        mutation: decision.mutation.to_vec(),
                        payload_hash: ChunkId(record.extent().hash()),
                        payload: std::mem::take(payload),
                    });
                }
                coord.replicate_entries(entries)
            },
            replay,
            project_fn,
        )
    }

    fn finish_dispatch(
        &self,
        result: DispatchWorkResult,
        replies: &mut [Option<Reply>; MAX_BATCH],
        fallback_cow: &[bool; MAX_BATCH],
    ) -> Result<usize> {
        let error = match result {
            Ok(Ok(Some(outcomes))) => {
                let settled = outcomes.len();
                let mut uncertain = false;
                for (idx, (_, outcome)) in outcomes.into_iter().enumerate() {
                    uncertain |= matches!(outcome, Err(Error::OutcomeUnknown(_)));
                    let delivered = if fallback_cow[idx] {
                        Ok(Outcome::FallbackCow)
                    } else {
                        outcome
                    };
                    if let Some(reply) = replies[idx].take() {
                        let _ = reply.sender.send(delivered);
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
