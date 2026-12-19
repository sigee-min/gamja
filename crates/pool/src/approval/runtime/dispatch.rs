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
    epoch: u64,
    payload: PreparedPayload,
}

struct PreparedBatch {
    outcomes: BatchOutcomes<Outcome>,
    survivors: BatchItems<Survivor>,
    encoded: BatchItems<EncodedDecision>,
    batch_class: Class,
}

impl PreparedBatch {
    fn fail_survivors(&mut self, error: &Error) {
        for s in self.survivors.iter() {
            self.outcomes[s.batch_index].1 = Err(error.duplicate());
        }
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
        let mut prepared = PreparedBatch {
            outcomes: BatchOutcomes::new(),
            survivors: BatchItems::new(),
            encoded: BatchItems::new(),
            batch_class: Class::Block,
        };
        let grouped = items.len() > 1;
        for (idx, (receipt, job)) in items.into_iter().enumerate() {
            replies[idx] = Some(job.reply);
            drop(job.queued);
            let class = job.action.class();
            let survivor_offset = prepared.survivors.len();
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
                    if prepared.survivors.is_empty() {
                        prepared.batch_class = class;
                    }
                    prepared.survivors.push(Survivor {
                        batch_index: idx,
                        epoch: write.epoch,
                        payload: write.payload,
                    });
                    prepared.encoded.push(write.encoded);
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
            prepared.outcomes.push((receipt, slot_outcome));
        }
        self.commit_and_project_mutations(&mut prepared, publication, active_quorum);
        prepared.outcomes
    }

    fn commit_and_project_mutations<G>(
        &self,
        prepared: &mut PreparedBatch,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
    ) {
        if prepared.survivors.is_empty() {
            return;
        }
        if let Err(fence_error) = publication.healthy() {
            prepared.fail_survivors(&fence_error);
            return;
        }

        // A request may have waited across a role change after admission.
        let stale_term = prepared.survivors.iter().any(|survivor| {
            matches!(
                &survivor.payload,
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
            prepared.fail_survivors(&Error::Conflict("stale acquisition term".into()));
            return;
        }

        // Guarded cuts are admitted as singletons during preparation.
        let cut_guard = match prepared.survivors.iter().next().map(|s| &s.payload) {
            Some(PreparedPayload::TableKv { cut_guard, .. }) => *cut_guard,
            _ => None,
        };
        let mut frame_slices = [&[][..]; MAX_BATCH];
        let mut records = Vec::with_capacity(prepared.survivors.len());
        for ((survivor, encoded), frame) in prepared
            .survivors
            .iter()
            .zip(prepared.encoded.iter_mut())
            .zip(frame_slices.iter_mut())
        {
            let (descriptor, body) = survivor.payload.record_parts();
            *frame = body;
            records.push(BatchRecord {
                batch_index: survivor.batch_index,
                epoch: survivor.epoch,
                encoded: encoded.as_mut_slice(),
                descriptor,
                frames: if body.is_empty() {
                    &[]
                } else {
                    std::slice::from_ref(frame)
                },
            });
        }

        let survivors = &prepared.survivors;
        let commit_result = io::with_class(prepared.batch_class, || match active_quorum {
            BatchQuorum::Primary {
                coord,
                term,
                _guard: _quorum_guard,
            } => self.commit_replicated_batch(
                publication,
                &coord,
                term,
                &mut records,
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
                publication.commit_batch(&mut records, |idx, payload, record| {
                    self.project_survivor(survivors, idx, payload, record)
                })
            }
        });
        drop(records);

        match commit_result {
            Ok(_) => {
                for Survivor {
                    batch_index,
                    payload,
                    ..
                } in std::mem::take(&mut prepared.survivors)
                {
                    prepared.outcomes[batch_index].1 = Ok(match payload {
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
            Err(error) => prepared.fail_survivors(&error),
        }
    }

    fn project_survivor(
        &self,
        survivors: &BatchItems<Survivor>,
        s_idx: usize,
        payload: Payload<'_>,
        record: &Record,
    ) -> Result<()> {
        let shared = &self.bound.shared;
        if s_idx >= survivors.len() {
            return Err(Error::OutcomeUnknown("missing survivor payload".into()));
        }
        match &survivors[s_idx].payload {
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
                    Some(memory),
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

    fn commit_replicated_batch(
        &self,
        publication: BatchPublication<'_>,
        coord: &QuorumCoordinator,
        term: AuthorityTerm,
        records: &mut [BatchRecord<'_>],
        survivors: &BatchItems<Survivor>,
        cut_guard: Option<StackCutProof>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let payload_bytes = records.iter().fold(0usize, |acc, rec| {
            rec.frames
                .iter()
                .fold(acc.saturating_add(rec.descriptor.len()), |n, f| {
                    n.saturating_add(f.len())
                })
        });
        let _repl_mem = self.bound.pool.store.reserve_memory(payload_bytes)?;
        let wire_payloads: Vec<Bytes> = records
            .iter()
            .zip(survivors.iter())
            .map(|(rec, survivor)| {
                if rec.descriptor.is_empty()
                    && rec.frames.len() == 1
                    && let PreparedPayload::Merge { payload, .. }
                    | PreparedPayload::TableKv { payload, .. } = &survivor.payload
                    && payload.len() == rec.frames[0].len()
                {
                    return payload.clone();
                }
                let mut buf = Vec::with_capacity(
                    rec.descriptor.len() + rec.frames.iter().map(|f| f.len()).sum::<usize>(),
                );
                buf.extend_from_slice(rec.descriptor);
                for frame in rec.frames {
                    buf.extend_from_slice(frame);
                }
                Bytes::from(buf)
            })
            .collect();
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
            |_lane, published| {
                let mut entries = Vec::with_capacity(published.len());
                for (record, payload) in published.iter().zip(wire_payloads) {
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
                        payload,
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
