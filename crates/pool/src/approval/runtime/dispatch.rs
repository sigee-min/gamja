//! Unified prepared-batch dispatch, protocol preparation, Tier 1 quorum fan-out, and projection.

use super::{Action, Control, Job, Outcome, QuorumMode, Reply, Runtime};
use crate::{approval::table_kv, block, files_approval as files, object_approval as s3};
use bytes::Bytes;
use contracts::{
    block::{Access, BlockAdmin},
    branch_stack::StackCutProof,
    replication::{AuthorityTerm, ReplicatedEntry},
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
        descriptor: Vec<u8>,
        object: model::PutOutcome,
        staging: crate::blob::MaterializedGuard,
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
        _memory: MemoryLease,
    },
}

impl PreparedPayload {
    fn record_parts(&self) -> (&[u8], &[u8]) {
        match self {
            Self::Block { body, .. } => (&[], body.as_deref().unwrap_or_default()),
            Self::Files { body, .. } => (&[], body),
            Self::Put { descriptor, .. } => (descriptor, &[]),
            Self::Merge { payload, .. } | Self::TableKv { payload, .. } => (&[], payload),
        }
    }

    fn shared_wire_payload(&self) -> Option<Bytes> {
        match self {
            Self::Merge { payload, .. } | Self::TableKv { payload, .. } => Some(payload.clone()),
            Self::Block { .. } | Self::Files { .. } | Self::Put { .. } => None,
        }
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

struct Survivor {
    batch_index: usize,
    write: PreparedWrite,
}

struct PreparedBatch {
    count: usize,
    receipts: [Option<Receipt>; MAX_BATCH],
    outcomes: [Option<Result<Outcome>>; MAX_BATCH],
    survivors: [Option<Survivor>; MAX_BATCH],
    survivor_count: usize,
    batch_class: Class,
}

impl PreparedBatch {
    fn new(count: usize) -> Self {
        Self {
            count,
            receipts: [None; MAX_BATCH],
            outcomes: std::array::from_fn(|_| None),
            survivors: std::array::from_fn(|_| None),
            survivor_count: 0,
            batch_class: Class::Block,
        }
    }

    fn push_survivor(&mut self, batch_index: usize, class: Class, write: PreparedWrite) {
        if self.survivor_count == 0 {
            self.batch_class = class;
        }
        self.survivors[self.survivor_count] = Some(Survivor { batch_index, write });
        self.survivor_count += 1;
    }

    fn cut_guard(&self) -> Option<StackCutProof> {
        // Guarded cuts are admitted as singletons during preparation.
        match self.survivors[0].as_ref().map(|s| &s.write.payload) {
            Some(PreparedPayload::TableKv { cut_guard, .. }) => *cut_guard,
            _ => None,
        }
    }

    fn fail_survivors(&mut self, error: &Error) {
        for s in self.survivors[..self.survivor_count].iter().flatten() {
            self.outcomes[s.batch_index] = Some(Err(error.duplicate()));
        }
    }

    fn finalize_committed_survivors(&mut self) {
        for slot in &mut self.survivors[..self.survivor_count] {
            let Some(Survivor { batch_index, write }) = slot.take() else {
                continue;
            };
            let outcome = match write.payload {
                PreparedPayload::Block {
                    owner,
                    access,
                    offset,
                    bytes,
                    ..
                } => {
                    owner.record_access(access, offset, bytes);
                    Ok(Outcome::Complete)
                }
                PreparedPayload::Put { object, .. } => Ok(Outcome::Object(Box::new(object))),
                PreparedPayload::Files { .. }
                | PreparedPayload::Merge { .. }
                | PreparedPayload::TableKv { .. } => Ok(Outcome::Complete),
            };
            self.outcomes[batch_index] = Some(outcome);
        }
    }

    fn collect_outcomes(&mut self) -> BatchOutcomes<Outcome> {
        let mut batch_outcomes = BatchOutcomes::new();
        for idx in 0..self.count {
            let Some(receipt) = self.receipts[idx] else {
                continue;
            };
            let outcome = self.outcomes[idx].take().unwrap_or_else(|| {
                Err(Error::OutcomeUnknown(
                    "approval batch item did not settle".into(),
                ))
            });
            batch_outcomes.push((receipt, outcome));
        }
        batch_outcomes
    }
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
            executor.dispatch_batch(wait, |work| {
                self.execute_work(work, &mut replies, &mut fallback_cow)
            })
        }));
        self.finish_dispatch(result, &mut replies, &fallback_cow)
    }

    fn execute_work(
        &self,
        work: Work<'_, Job>,
        replies: &mut [Option<Reply>; MAX_BATCH],
        fallback_cow: &mut [bool; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        match work {
            Work::Barrier(receipt, job) => self.dispatch_barrier(receipt, job, replies),
            Work::Mutations(items, publication) => {
                self.dispatch_mutations(items, publication, replies, fallback_cow)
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
            trace::with_trace(job.trace, || self.execute_barrier_action(job.action))
        });
        BatchOutcomes::single((receipt, outcome))
    }

    fn execute_barrier_action(&self, action: Action) -> Result<Outcome> {
        let shared = &self.bound.shared;
        self.require_writable()?;
        match action {
            Action::Flush(owner, access) => {
                block::approval::validate_barrier(&owner, &shared.projection, access)?;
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
                            block::approval::has_pending_volume(
                                &shared.projection,
                                owner.shard(),
                                volume,
                            )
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
        fallback_cow: &mut [bool; MAX_BATCH],
    ) -> BatchOutcomes<Outcome> {
        let active_quorum = match self.acquire_batch_quorum(&publication) {
            Ok(quorum) => quorum,
            Err(error) => return fail_all_mutations(items, replies, &error),
        };
        let mut prepared = self.prepare_mutations(items, &publication, replies, fallback_cow);
        self.commit_and_project_mutations(&mut prepared, publication, active_quorum);
        prepared.collect_outcomes()
    }

    fn prepare_mutations(
        &self,
        items: BatchItems<(Receipt, Job)>,
        publication: &BatchPublication<'_>,
        replies: &mut [Option<Reply>; MAX_BATCH],
        fallback_cow: &mut [bool; MAX_BATCH],
    ) -> PreparedBatch {
        let mut prepared = PreparedBatch::new(items.len());
        let grouped = items.len() > 1;
        for (idx, (receipt, job)) in items.into_iter().enumerate() {
            prepared.receipts[idx] = Some(receipt);
            replies[idx] = Some(job.reply);
            drop(job.queued);
            let class = job.action.class();
            let result = io::with_class(class, || {
                trace::with_trace(job.trace, || {
                    if grouped
                        && matches!(&job.action, Action::TableKvBatch(_, batch, _) if batch.cut_guard.is_some())
                    {
                        return Err(Error::Conflict(
                            "stack cut requires a settled approval batch".into(),
                        ));
                    }
                    self.prepare_mutation_action(job.action, publication, prepared.survivor_count)
                })
            });
            match result {
                Ok(Some(write)) => prepared.push_survivor(idx, class, write),
                Ok(None) => {
                    // Signal unpublished non-fencing rejection to Executor while delivering
                    // explicit `Outcome::FallbackCow` to the caller in `finish_dispatch`.
                    fallback_cow[idx] = true;
                    prepared.outcomes[idx] = Some(Err(Error::Conflict(
                        "Files inode requires COW write fallback".into(),
                    )));
                }
                Err(error) => {
                    // Prepare runs before the lane publication is attempted: fence now,
                    // before any survivor publishes, only when the fence policy says so.
                    if must_fence(&error, WritePhase::Admission) {
                        publication.fence_admission(&error);
                    }
                    prepared.outcomes[idx] = Some(Err(error));
                }
            }
        }
        prepared
    }

    fn prepare_mutation_action(
        &self,
        action: Action,
        publication: &BatchPublication<'_>,
        survivor_count: usize,
    ) -> Result<Option<PreparedWrite>> {
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        match action {
            Action::Block(staged) => {
                block::approval::prepare_write(staged, &shared.projection, publication).map(Some)
            }
            Action::Files(files, staged, check, allow_fallback) => files::prepare_write(
                pool,
                &files,
                &shared.projection,
                publication,
                *staged,
                check,
                allow_fallback,
            ),
            Action::Put(staged, epoch) => s3::prepare_write(
                pool,
                &shared.projection,
                publication,
                survivor_count,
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
    }

    fn acquire_batch_quorum(
        &self,
        publication: &BatchPublication<'_>,
    ) -> Result<BatchQuorum<impl Drop + use<>>> {
        match self.quorum_mode() {
            Ok(QuorumMode::Primary(coord)) => {
                let (term, guard) = coord.begin_batch_guard()?;
                Ok(BatchQuorum::Primary {
                    coord,
                    term,
                    _guard: guard,
                })
            }
            Ok(QuorumMode::Follower) => Err(Error::Conflict(
                "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
            )),
            Ok(QuorumMode::Standalone) => Ok(BatchQuorum::Standalone),
            Err(error) => {
                if must_fence(&error, WritePhase::Admission) {
                    publication.fence_admission(&error);
                }
                Err(error)
            }
        }
    }

    fn commit_and_project_mutations<G>(
        &self,
        prepared: &mut PreparedBatch,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
    ) {
        if prepared.survivor_count == 0 {
            return;
        }
        if let Err(fence_error) = publication.healthy() {
            prepared.fail_survivors(&fence_error);
            return;
        }

        // A request may have waited across a role change after admission.
        for survivor in prepared.survivors[..prepared.survivor_count]
            .iter()
            .flatten()
        {
            if let PreparedPayload::TableKv {
                term: Some(expected),
                ..
            } = &survivor.write.payload
                && !match &active_quorum {
                    BatchQuorum::Primary { term, .. } => *term == *expected && expected.0 != 0,
                    BatchQuorum::Standalone => expected.0 == 0,
                }
            {
                prepared.fail_survivors(&Error::Conflict("stale acquisition term".into()));
                return;
            }
        }

        let fast_wire = if matches!(active_quorum, BatchQuorum::Primary { .. }) {
            prepared.survivors[..prepared.survivor_count]
                .iter()
                .flatten()
                .map(|s| s.write.payload.shared_wire_payload())
                .collect()
        } else {
            Vec::new()
        };

        let cut_guard = prepared.cut_guard();
        let n = prepared.survivor_count;
        let mut frame_storage: [[&[u8]; 1]; MAX_BATCH] = [[&[]]; MAX_BATCH];
        let mut encoded_bufs: [Option<EncodedDecision>; MAX_BATCH] = std::array::from_fn(|_| None);
        for (s_idx, slot) in prepared.survivors[..n].iter_mut().enumerate() {
            if let Some(s) = slot {
                encoded_bufs[s_idx] = Some(std::mem::replace(
                    &mut s.write.encoded,
                    EncodedDecision::Heap(Vec::new()),
                ));
            }
        }
        let mut records = Vec::with_capacity(n);
        for ((s_idx, survivor_slot), (encoded_slot, frame_slot)) in
            prepared.survivors[..n].iter().enumerate().zip(
                encoded_bufs[..n]
                    .iter_mut()
                    .zip(frame_storage[..n].iter_mut()),
            )
        {
            let (Some(survivor), Some(encoded)) = (survivor_slot.as_ref(), encoded_slot.as_mut())
            else {
                continue;
            };
            let _ = s_idx;
            let (descriptor, body) = survivor.write.payload.record_parts();
            let frames = if body.is_empty() {
                &[][..]
            } else {
                frame_slot[0] = body;
                &frame_slot[..1]
            };
            records.push(BatchRecord {
                batch_index: survivor.batch_index,
                epoch: survivor.write.epoch,
                encoded: encoded.as_mut_slice(),
                descriptor,
                frames,
            });
        }

        let survivors = &prepared.survivors;
        let commit_result = io::with_class(prepared.batch_class, || {
            self.execute_batch_commit(
                publication,
                active_quorum,
                &mut records,
                &fast_wire,
                survivors,
                cut_guard,
            )
        });
        drop(records);

        match commit_result {
            Ok(_) => prepared.finalize_committed_survivors(),
            Err(error) => prepared.fail_survivors(&error),
        }
    }

    fn execute_batch_commit<G>(
        &self,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
        records: &mut [BatchRecord<'_>],
        fast_wire: &[Option<Bytes>],
        survivors: &[Option<Survivor>; MAX_BATCH],
        cut_guard: Option<StackCutProof>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        match active_quorum {
            BatchQuorum::Primary {
                coord,
                term,
                _guard: _quorum_guard,
            } => self.commit_replicated_batch(
                publication,
                &coord,
                term,
                records,
                fast_wire,
                survivors,
                cut_guard,
            ),
            BatchQuorum::Standalone if records.iter().any(table_kv::has_deadline) => {
                Err(Error::Conflict("guarded quorum authority detached".into()))
            }
            BatchQuorum::Standalone => {
                if cut_guard.is_some() {
                    return Err(Error::Conflict("stack cut lost quorum authority".into()));
                }
                publication.commit_batch(records, |idx, payload, record| {
                    self.project_survivor(survivors, idx, payload, record)
                })
            }
        }
    }

    fn project_survivor(
        &self,
        survivors: &[Option<Survivor>; MAX_BATCH],
        s_idx: usize,
        payload: Payload<'_>,
        record: &Record,
    ) -> Result<()> {
        let shared = &self.bound.shared;
        let Some(item) = survivors[s_idx].as_ref().map(|s| &s.write.payload) else {
            return Err(Error::OutcomeUnknown("missing survivor payload".into()));
        };
        match item {
            PreparedPayload::Block { .. } => block::approval::project(
                &shared.projection,
                payload,
                record,
                Decision::decode(record)?,
            ),
            PreparedPayload::Files {
                projection_memory, ..
            } => {
                let memory = projection_memory
                    .take()
                    .ok_or_else(|| Error::Conflict("Files projection already consumed".into()))?;
                files::install(
                    &shared.projection,
                    payload,
                    record,
                    Decision::decode(record)?,
                    memory,
                )
            }
            PreparedPayload::Put { staging, .. } => {
                s3::project(
                    &shared.projection,
                    payload,
                    record,
                    Decision::decode(record)?,
                )?;
                staging.disarm();
                Ok(())
            }
            PreparedPayload::Merge { .. } => crate::approval::object_merge::project(
                &shared.projection,
                &self.bound.pool,
                payload,
                record,
                Decision::decode(record)?,
            ),
            PreparedPayload::TableKv {
                payload: kv_payload,
                applied,
                reservation,
                ..
            } => table_kv::project_prepared(
                &self.bound.pool.store,
                kv_payload,
                applied,
                reservation,
                payload,
                record,
                Some(&self.bound.pool),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_replicated_batch(
        &self,
        publication: BatchPublication<'_>,
        coord: &QuorumCoordinator,
        term: AuthorityTerm,
        records: &mut [BatchRecord<'_>],
        fast_wire: &[Option<Bytes>],
        survivors: &[Option<Survivor>; MAX_BATCH],
        cut_guard: Option<StackCutProof>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let payload_bytes = replicated_payload_bytes(records);
        let _repl_mem = self.bound.pool.store.reserve_memory(payload_bytes)?;
        let wire_payloads = build_wire_payloads(records, fast_wire);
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
        table_kv::decide_batch(&self.bound.pool.store, coord, records)?;
        let project_fn = |s_idx: usize, payload: Payload<'_>, record: &Record| {
            self.project_survivor(survivors, s_idx, payload, record)
        };
        let shared = &self.bound.shared;
        let router = self.shard_project_hook();
        let replay = |payload: Payload<'_>, record: &Record, decision: Decision<'_>| {
            shared.project_with_router(self, payload, record, decision, router.as_ref())
        };
        if shard_id > 0 && !dedicated_shard_quorum {
            let (origin_incarnation, first_origin_seq) = publication.origin_identity()?;
            let routed_items: Vec<replication::RoutedShardItem<'_>> = records
                .iter()
                .zip(wire_payloads)
                .enumerate()
                .map(|(idx, (rec, payload))| replication::RoutedShardItem {
                    epoch: rec.epoch,
                    origin_incarnation,
                    origin_sequence: first_origin_seq + idx as u64,
                    mutation: &rec.encoded[Decision::HEADER_BYTES..],
                    payload,
                })
                .collect();
            let global_entries =
                coord
                    .replicated_log()
                    .append_routed_entries(shard_id, term, &routed_items)?;
            let last_global_order = global_entries.last().map_or(0, |entry| entry.order);
            let result = (|| {
                coord.replicate_entries(global_entries)?;
                let committed = publication.commit_batch_replicated(
                    term.get(),
                    records,
                    |_, _| Ok(()),
                    replay,
                    project_fn,
                )?;
                coord.replicated_log().commit_through(last_global_order)?;
                Ok(committed)
            })();
            return result.map_err(|error| match error {
                Error::ResourceExhausted(_) | Error::InvalidArgument(_) => {
                    Error::outcome_unknown(format!("routed approval failed after append: {error}"))
                }
                error => error,
            });
        }
        publication.commit_batch_replicated(
            term.get(),
            records,
            |_lane, published| replicate_published_entries(coord, published, wire_payloads),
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

fn fail_all_mutations(
    items: BatchItems<(Receipt, Job)>,
    replies: &mut [Option<Reply>; MAX_BATCH],
    error: &Error,
) -> BatchOutcomes<Outcome> {
    let mut batch_outcomes = BatchOutcomes::new();
    for (idx, (receipt, job)) in items.into_iter().enumerate() {
        replies[idx] = Some(job.reply);
        drop(job.queued);
        batch_outcomes.push((receipt, Err(error.duplicate())));
    }
    batch_outcomes
}

fn replicated_payload_bytes(records: &[BatchRecord<'_>]) -> usize {
    let mut payload_bytes = 0usize;
    for rec in records {
        payload_bytes = payload_bytes.saturating_add(rec.descriptor.len());
        for frame in rec.frames {
            payload_bytes = payload_bytes.saturating_add(frame.len());
        }
    }
    payload_bytes
}

fn build_wire_payloads(records: &[BatchRecord<'_>], fast_wire: &[Option<Bytes>]) -> Vec<Bytes> {
    let mut wire_payloads = Vec::with_capacity(records.len());
    for (idx, rec) in records.iter().enumerate() {
        if rec.descriptor.is_empty()
            && rec.frames.len() == 1
            && let Some(Some(shared)) = fast_wire.get(idx)
            && shared.len() == rec.frames[0].len()
        {
            wire_payloads.push(Bytes::clone(shared));
            continue;
        }
        let mut buf = Vec::with_capacity(
            rec.descriptor.len() + rec.frames.iter().map(|f| f.len()).sum::<usize>(),
        );
        buf.extend_from_slice(rec.descriptor);
        for frame in rec.frames {
            buf.extend_from_slice(frame);
        }
        wire_payloads.push(Bytes::from(buf));
    }
    wire_payloads
}

fn replicate_published_entries(
    coord: &QuorumCoordinator,
    published: &[PublishedRecord],
    wire_payloads: Vec<Bytes>,
) -> Result<()> {
    let mut entries = Vec::with_capacity(published.len());
    for (record, payload) in published.iter().zip(wire_payloads) {
        let decision = Decision::decode(record)?;
        let (origin_incarnation, origin_sequence) = decision
            .origin
            .ok_or_else(|| Error::Corruption("replicated decision missing origin".into()))?;
        entries.push(ReplicatedEntry {
            shard_id: 0,
            order: decision.order,
            epoch: decision.epoch,
            origin_incarnation,
            origin_sequence,
            mutation: decision.mutation.to_vec(),
            payload_hash: ChunkId(record.extent().hash()),
            payload,
        });
    }
    coord.replicate_entries(entries)
}
