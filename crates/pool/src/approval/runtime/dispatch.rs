//! Unified prepared-batch dispatch, protocol preparation, Tier 1 quorum fan-out, and projection.

use super::{Action, Control, Job, Outcome, Reply, Runtime};
use crate::{approval::table_kv, block, files_approval as files};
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
    Storage {
        image: contracts::storage::Replacement,
        admission: Option<Box<dyn volume::CommitGuard>>,
        payload: Bytes,
        reference: Reference,
    },
    TableKv {
        checkpoint: table_kv::Checkpoint,
        term: Option<AuthorityTerm>,
        cut_guard: Option<StackCutProof>,
        payload: Bytes,
        applied: Arc<OnceLock<Option<u64>>>,
        reservation: table_kv::ApplyReservation,
        _memory: MemoryLease,
    },
}

pub(crate) enum Reference {
    Immutable {
        object: Box<model::PutOutcome>,
        staging: crate::blob::MaterializedGuard,
        _memory: MemoryLease,
    },
    Namespace {
        _memory: MemoryLease,
    },
}

impl PreparedWrite {
    pub(in crate::approval) fn bind(
        &mut self,
        lane: [u8; 16],
        serial: u64,
        term: u64,
        participant: u32,
    ) -> Result<()> {
        let mut bytes = self.encoded.as_slice().to_vec();
        if let Some(image) = self.payload.replacement() {
            image.append(&mut bytes);
        }
        Decision::bind_record(
            &mut bytes,
            self.payload.wire_payload(),
            lane,
            serial,
            term,
            participant,
        )?;
        self.encoded = EncodedDecision::Heap(bytes);
        Ok(())
    }

    fn as_record((index, write): &mut (usize, Self)) -> BatchRecord<'_> {
        let (descriptor, payload) = write.payload.record_parts();
        BatchRecord {
            batch_index: *index,
            epoch: write.epoch,
            encoded: write.encoded.as_mut_slice(),
            descriptor,
            payload,
        }
    }
}

impl PreparedPayload {
    fn replacement(&self) -> Option<contracts::storage::Replacement> {
        match self {
            Self::Storage { image, .. } => Some(*image),
            Self::Block { .. } | Self::TableKv { .. } => None,
        }
    }

    pub(crate) fn record_parts(&self) -> (&[u8], &[u8]) {
        let bytes = self.wire_payload();
        if matches!(
            self,
            Self::Storage {
                reference: Reference::Immutable { .. },
                ..
            }
        ) {
            (bytes, &[])
        } else {
            (&[], bytes)
        }
    }

    fn wire_payload(&self) -> &Bytes {
        static EMPTY: Bytes = Bytes::new();
        match self {
            Self::Block { body, .. } => body.as_ref().unwrap_or(&EMPTY),
            Self::Storage { payload, .. } | Self::TableKv { payload, .. } => payload,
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

fn fail_survivors(
    outcomes: &mut BatchOutcomes<Outcome>,
    survivors: &BatchItems<(usize, PreparedWrite)>,
    error: &Error,
) {
    for (batch_index, _) in survivors.iter() {
        outcomes[*batch_index].1 = Err(error.duplicate());
    }
}

fn map_routed_error(error: Error) -> Error {
    match error {
        Error::ResourceExhausted(_) | Error::InvalidArgument(_) => {
            Error::outcome_unknown(format!("routed approval failed after append: {error}"))
        }
        error => error,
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
        let result = catch_unwind(AssertUnwindSafe(|| {
            executor.dispatch_batch(wait, |work| match work {
                Work::Barrier(receipt, job) => self.dispatch_barrier(receipt, job, &mut replies),
                Work::Mutations(items, publication) => {
                    self.dispatch_mutations(items, publication, &mut replies)
                }
            })
        }));
        self.finish_dispatch(result, &mut replies)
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
                let _permit = self.publish(job.ticket)?;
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
    ) -> BatchOutcomes<Outcome> {
        let ticket = items[0].1.ticket;
        if items.iter().any(|(_, job)| job.ticket != ticket)
            || self.lane.snapshot().writable().ok() != Some(ticket)
        {
            return fail_all_items(
                items,
                replies,
                Error::conflict("lane authority changed; retry"),
            );
        }
        let active_quorum = match self.quorum() {
            Some(coord) => match coord.begin_batch_guard() {
                Ok((term, guard)) => BatchQuorum::Primary {
                    coord,
                    term,
                    _guard: guard,
                },
                Err(error) => return fail_all_items(items, replies, error),
            },
            None if ticket.term.0 == 0 => BatchQuorum::Standalone,
            None => {
                return fail_all_items(items, replies, Error::conflict("replica is a follower"));
            }
        };
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        let mut outcomes = BatchOutcomes::new();
        let mut survivors: BatchItems<(usize, PreparedWrite)> = BatchItems::new();
        let mut batch_class = Class::Block;
        let grouped = items.len() > 1;
        // Give predicates positions before deferred changes in the same independent
        // group. Keep completion and publication slots in the original receipt order.
        let mut jobs: [Option<(usize, Job)>; MAX_BATCH] = std::array::from_fn(|_| None);
        for (idx, (receipt, job)) in items.into_iter().enumerate() {
            outcomes.push((
                receipt,
                Err(Error::outcome_unknown("approval batch item did not settle")),
            ));
            jobs[idx] = Some((idx, job));
        }
        jobs[..outcomes.len()].sort_by_key(|slot| {
            slot.as_ref()
                .is_none_or(|(_, job)| !matches!(job.action, Action::TableKvBatch(..)))
        });
        for (idx, job) in jobs.into_iter().flatten() {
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
                        }
                        Action::Storage(_, prepare) => {
                            prepare(pool, &shared.projection, &publication, survivor_offset)
                        }
                        Action::TableKvBatch(table_id, batch, applied) => {
                            table_kv::prepare_batch(&pool.store, table_id, batch, applied)
                        }
                        _ => Err(Error::Corruption(
                            "approval command and reservation differ".into(),
                        )),
                    }
                })
            });
            let result = result.and_then(|mut write| {
                let (lane, first) = publication.origin_identity()?;
                let serial = first
                    .checked_add(survivor_offset as u64)
                    .ok_or_else(|| Error::conflict("approval serial"))?;
                let term = match &active_quorum {
                    BatchQuorum::Standalone => self.last_term().max(1),
                    BatchQuorum::Primary { term, .. } => term.get(),
                };
                if let PreparedPayload::Storage {
                    image, admission, ..
                } = &mut write.payload
                    && image.dataset != model::DatasetId::SYSTEM
                {
                    volume::kv::check_guarded_u64_delta_preflight(
                        &pool.store,
                        &contracts::storage::quota_dataset_bytes_key(image.dataset),
                        image.delta(),
                    )?;
                    *admission = pool.store.enroll_replacement(*image)?;
                }
                write.bind(lane, serial, term, self.shard_id())?;
                Ok(write)
            });
            match result {
                Ok(write) => {
                    if survivors.is_empty() {
                        batch_class = class;
                    }
                    survivors.push((idx, write));
                }
                Err(error) => {
                    // Prepare runs before the lane publication is attempted: fence now,
                    // before any survivor publishes, only when the fence policy says so.
                    if must_fence(&error, WritePhase::Admission) {
                        publication.fence_admission(&error);
                    }
                    outcomes[idx].1 = Err(error)
                }
            }
        }
        self.commit_and_project_mutations(
            &mut outcomes,
            &mut survivors,
            batch_class,
            publication,
            active_quorum,
            ticket,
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
        ticket: replication::lane::Ticket,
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
        // Keep the order slot through Applied, including the handoff between
        // physical journal workers sharing this replication lane.
        let _order = match &active_quorum {
            BatchQuorum::Standalone => None,
            BatchQuorum::Primary { coord, .. } => match coord.order_batch() {
                Ok(order) => Some(order),
                Err(error) => {
                    fail_survivors(outcomes, survivors, &error);
                    return;
                }
            },
        };
        // A durable append can outlive the dispatch frame (including an unwind).
        // From here recovery owns the extents until publication is excluded.
        for (_, write) in survivors.iter() {
            if let PreparedPayload::Storage {
                reference: Reference::Immutable { staging, .. },
                ..
            } = &write.payload
            {
                staging.disarm();
            }
        }
        let commit_result = io::with_class(batch_class, || match active_quorum {
            BatchQuorum::Primary {
                coord,
                term,
                _guard: _quorum_guard,
            } => self.commit_replicated_batch(
                publication,
                &coord,
                term,
                survivors,
                cut_guard,
                ticket,
            ),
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
                table_kv::decide_batch(self, None, survivors)?;
                let _permit = self.publish(ticket)?;
                publication.commit_batch(
                    survivors,
                    PreparedWrite::as_record,
                    |_, (_, w), payload, record| self.project_survivor(w, payload, record),
                )
            }
        });

        match commit_result {
            Ok(_) => {
                let _ = self
                    .lane
                    .send(replication::lane::Event::Applied(self.projected_order()));
                for (batch_index, mut write) in std::mem::take(survivors) {
                    if let PreparedPayload::Storage {
                        admission: Some(hold),
                        ..
                    } = &mut write.payload
                    {
                        hold.disarm();
                    }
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
                        PreparedPayload::Storage {
                            reference: Reference::Immutable { object, .. },
                            ..
                        } => Outcome::Object(object),
                        PreparedPayload::Storage { .. } | PreparedPayload::TableKv { .. } => {
                            Outcome::Complete
                        }
                    });
                }
            }
            Err(error) => {
                if !must_fence(&error, WritePhase::Staged) && self.require_healthy().is_ok() {
                    for (_, write) in survivors.iter() {
                        if let PreparedPayload::Storage {
                            reference: Reference::Immutable { staging, .. },
                            ..
                        } = &write.payload
                        {
                            staging.cancel_unpublished();
                        }
                    }
                } else {
                    for (_, write) in survivors.iter_mut() {
                        if let PreparedPayload::Storage {
                            admission: Some(hold),
                            ..
                        } = &mut write.payload
                        {
                            hold.indeterminate();
                        }
                    }
                }
                fail_survivors(outcomes, survivors, &error);
            }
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
        self.bound.shared.projection.project(
            &self.bound.pool,
            payload,
            record,
            Decision::decode(record)?,
        )
    }

    fn commit_replicated_batch(
        &self,
        publication: BatchPublication<'_>,
        coord: &QuorumCoordinator,
        term: AuthorityTerm,
        survivors: &mut BatchItems<(usize, PreparedWrite)>,
        cut_guard: Option<StackCutProof>,
        ticket: replication::lane::Ticket,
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
        table_kv::decide_batch(self, Some(coord), survivors)?;
        let _permit = self.publish(ticket)?;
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
            let routed_items: Vec<replication::RoutedShardItem<'_>> = survivors
                .iter()
                .zip(wire_payloads.iter_mut())
                .enumerate()
                .map(|(idx, ((_, w), payload))| replication::RoutedShardItem {
                    epoch: w.epoch,
                    origin_incarnation,
                    origin_sequence: first_origin_seq + idx as u64,
                    mutation: &w.encoded.as_slice()[Decision::HEADER_BYTES..],
                    payload: std::mem::take(payload),
                })
                .collect();
            let _root = coord.reserve_routed()?;
            let global_entries =
                coord
                    .replicated_log()
                    .append_routed_entries(shard_id, term, &routed_items)?;
            let last_global_order = global_entries.last().map_or(0, |entry| entry.order);
            return (|| {
                if !coord.replicate_entries(global_entries)? {
                    return Err(publication.undecided(survivors.iter().map(|(i, _)| *i)));
                }
                let committed = publication.commit_batch_replicated(
                    term.get(),
                    survivors,
                    PreparedWrite::as_record,
                    |_, _| Ok(true),
                    replay,
                    project_fn,
                )?;
                coord.replicated_log().commit_through(last_global_order)?;
                Ok(committed)
            })()
            .map_err(map_routed_error);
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
                if uncertain && self.require_healthy().is_err() {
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
