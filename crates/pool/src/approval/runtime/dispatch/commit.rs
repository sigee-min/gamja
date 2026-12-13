//! Phase 2 quorum acquisition, group commit, Tier 1 replication, projection, and finalization.

use super::{
    super::{Outcome, QuorumMode, Runtime},
    BatchQuorum, PreparedContext, PreparedMutations, PreparedStage,
};
use crate::approval::table_kv;
use bytes::Bytes;
use contracts::replication::{AuthorityTerm, ReplicatedEntry};
use model::{ChunkId, Error, Result, io};
use replication::QuorumCoordinator;
use volume::fault::{WritePhase, must_fence};
use volume::journal::{
    PublishedRecord, Record,
    approval::{BatchOutcomes, BatchPublication, BatchRecord, Decision, MAX_BATCH, Payload},
};

impl PreparedStage {
    fn build_batch_record<'s, 'f>(
        &'s mut self,
        batch_index: usize,
        frame_buf: &'f mut [&'s [u8]; crate::blob::journal::MAX_FRAMES],
    ) -> BatchRecord<'f>
    where
        's: 'f,
    {
        match self {
            Self::Block(stage) => {
                let (epoch, encoded, body) = stage.batch_parts();
                let frames = optional_single_frame(body, frame_buf);
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor: &[],
                    frames,
                }
            }
            Self::Files(stage) => {
                let (epoch, encoded, body) = stage.batch_parts();
                frame_buf[0] = body;
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor: &[],
                    frames: &frame_buf[..1],
                }
            }
            Self::Put(stage) => {
                let (epoch, encoded, descriptor, frames_iter) = stage.batch_parts();
                let mut frame_count = 0usize;
                for frame in frames_iter {
                    frame_buf[frame_count] = frame;
                    frame_count += 1;
                }
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor,
                    frames: &frame_buf[..frame_count],
                }
            }
            Self::Merge(stage) => {
                frame_buf[0] = &stage.payload;
                BatchRecord {
                    batch_index,
                    epoch: 1,
                    encoded: &mut stage.encoded,
                    descriptor: &[],
                    frames: &frame_buf[..1],
                }
            }
            Self::TableKv(stage) => {
                let (epoch, encoded, payload) = stage.batch_parts();
                frame_buf[0] = payload;
                BatchRecord {
                    batch_index,
                    epoch,
                    encoded,
                    descriptor: &[],
                    frames: &frame_buf[..1],
                }
            }
        }
    }
}

impl Runtime {
    pub(super) fn acquire_batch_quorum(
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

    pub(super) fn commit_and_project_mutations<G>(
        &self,
        prepared: &mut PreparedMutations,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
    ) {
        if prepared.survivor_count == 0 {
            return;
        }
        if let Err(fence_error) = publication.healthy() {
            fail_survivors(prepared, &fence_error);
            return;
        }

        // A request may have waited across a role change after admission.
        for stage in prepared.stages[..prepared.survivor_count].iter().flatten() {
            if let PreparedStage::TableKv(kv) = stage
                && let Some(expected) = kv.term
                && !match &active_quorum {
                    BatchQuorum::Primary { term, .. } => *term == expected && expected.0 != 0,
                    BatchQuorum::Standalone => expected.0 == 0,
                }
            {
                fail_survivors(prepared, &Error::Conflict("stale acquisition term".into()));
                return;
            }
        }
        let fast_wire = if matches!(active_quorum, BatchQuorum::Primary { .. }) {
            clone_wire_payloads(&prepared.stages[..prepared.survivor_count])
        } else {
            Vec::new()
        };

        let mut frame_storage: [[&[u8]; crate::blob::journal::MAX_FRAMES]; MAX_BATCH] =
            [[&[]; crate::blob::journal::MAX_FRAMES]; MAX_BATCH];
        let mut records = build_batch_records(
            &mut prepared.stages[..prepared.survivor_count],
            &prepared.survivor_indices[..prepared.survivor_count],
            &mut frame_storage[..prepared.survivor_count],
        );

        let commit_result = io::with_class(prepared.batch_class, || {
            self.execute_batch_commit(
                publication,
                active_quorum,
                &mut records,
                &fast_wire,
                &mut prepared.contexts,
            )
        });
        drop(records);

        match commit_result {
            Ok(_) => finalize_committed_survivors(prepared),
            Err(error) => fail_survivors(prepared, &error),
        }
    }

    fn execute_batch_commit<G>(
        &self,
        publication: BatchPublication<'_>,
        active_quorum: BatchQuorum<G>,
        records: &mut [BatchRecord<'_>],
        fast_wire: &[Option<Bytes>],
        contexts: &mut [Option<PreparedContext>; MAX_BATCH],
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
                contexts,
            ),
            BatchQuorum::Standalone if records.iter().any(table_kv::has_deadline) => {
                Err(Error::Conflict("guarded quorum authority detached".into()))
            }
            BatchQuorum::Standalone => {
                if cut_guard(contexts).is_some() {
                    return Err(Error::Conflict("stack cut lost quorum authority".into()));
                }
                publication.commit_batch(records, |idx, payload, record| {
                    self.project_survivor(contexts, idx, payload, record)
                })
            }
        }
    }

    fn project_survivor(
        &self,
        contexts: &mut [Option<PreparedContext>; MAX_BATCH],
        s_idx: usize,
        payload: Payload<'_>,
        record: &Record,
    ) -> Result<()> {
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        let Some(ctx) = contexts[s_idx].as_mut() else {
            return Err(Error::OutcomeUnknown("missing survivor context".into()));
        };
        match ctx {
            PreparedContext::Block(_, ctx) => ctx.project(&shared.block, payload, record),
            PreparedContext::Files(ctx) => ctx.project(&shared.files, payload, record),
            PreparedContext::Put(ctx) => ctx.project(&shared.objects, payload, record),
            PreparedContext::Merge => {
                shared
                    .merges
                    .project(payload, record, Decision::decode(record)?)
            }
            PreparedContext::TableKv(ctx) => ctx.project(&pool.store, payload, record, Some(pool)),
        }
    }

    fn commit_replicated_batch(
        &self,
        publication: BatchPublication<'_>,
        coord: &QuorumCoordinator,
        term: AuthorityTerm,
        records: &mut [BatchRecord<'_>],
        fast_wire: &[Option<Bytes>],
        contexts: &mut [Option<PreparedContext>; MAX_BATCH],
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        // Snapshot contiguous payloads for quorum wire fan-out ONLY
        // when Tier 1 replication is active (zero overhead when None).
        let payload_bytes = replicated_payload_bytes(records);
        let _repl_mem = self.bound.pool.store.reserve_memory(payload_bytes)?;
        let wire_payloads = build_wire_payloads(records, fast_wire);
        let shard_id = self.shard_id();
        let dedicated_shard_quorum = coord.repl_state().store().id() == self.bound.pool.store.id();
        let _order_guard = coord.lock_batch_order();
        // Check the primary-only snapshot under the same order lock as the append.
        // Followers replay the resulting TKV1 decision with their own physical clocks.
        if let Some(guard) = cut_guard(contexts)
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
            self.project_survivor(contexts, s_idx, payload, record)
        };
        let shared = &self.bound.shared;
        let router = self.shard_project_hook();
        let replay = |payload: Payload<'_>, record: &Record, decision: Decision<'_>| {
            shared.project_with_router(&self.bound.pool, payload, record, decision, router.as_ref())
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
            // Global routed entries already have durable proofs, even if
            // local publication never reaches its attempted/published masks.
            let result = (|| {
                coord.replicate_entries(global_entries)?;
                // Quorum is already durable on shard zero. Preserve its exact
                // term and reserved origin in the secondary proof as well.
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
}

// Guarded cuts are admitted as singletons during preparation.
fn cut_guard(
    contexts: &[Option<PreparedContext>; MAX_BATCH],
) -> Option<contracts::branch_stack::StackCutProof> {
    match &contexts[0] {
        Some(PreparedContext::TableKv(ctx)) => ctx.cut_guard,
        _ => None,
    }
}

fn optional_single_frame<'s, 'f>(
    slice: &'s [u8],
    frame_buf: &'f mut [&'s [u8]; crate::blob::journal::MAX_FRAMES],
) -> &'f [&'s [u8]]
where
    's: 'f,
{
    if slice.is_empty() {
        &[]
    } else {
        frame_buf[0] = slice;
        &frame_buf[..1]
    }
}

fn build_batch_records<'s, 'f>(
    stages: &'s mut [Option<PreparedStage>],
    survivor_indices: &[usize],
    frame_storage: &'f mut [[&'s [u8]; crate::blob::journal::MAX_FRAMES]],
) -> Vec<BatchRecord<'f>>
where
    's: 'f,
{
    let mut records = Vec::with_capacity(stages.len());
    for ((s_idx, stage_slot), frame_buf) in
        stages.iter_mut().enumerate().zip(frame_storage.iter_mut())
    {
        let batch_index = survivor_indices[s_idx];
        let Some(stage) = stage_slot.as_mut() else {
            continue;
        };
        records.push(stage.build_batch_record(batch_index, frame_buf));
    }
    records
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

fn clone_wire_payloads(stages: &[Option<PreparedStage>]) -> Vec<Option<Bytes>> {
    stages
        .iter()
        .filter_map(|slot| slot.as_ref())
        .map(|stage| match stage {
            PreparedStage::Merge(stage) => Some(stage.payload.clone()),
            PreparedStage::TableKv(tkv) => Some(tkv.clone_payload()),
            PreparedStage::Block(_) | PreparedStage::Files(_) | PreparedStage::Put(_) => None,
        })
        .collect()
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

fn finalize_committed_survivors(prepared: &mut PreparedMutations) {
    for (s_idx, &batch_index) in prepared.survivor_indices[..prepared.survivor_count]
        .iter()
        .enumerate()
    {
        let outcome = match prepared.contexts[s_idx].take() {
            Some(PreparedContext::Block(owner, ctx)) => {
                ctx.record_access(&owner);
                Ok(Outcome::Complete)
            }
            Some(
                PreparedContext::Merge | PreparedContext::Files(_) | PreparedContext::TableKv(_),
            ) => Ok(Outcome::Complete),
            Some(PreparedContext::Put(mut ctx)) => ctx
                .take_object()
                .map(|object| Outcome::Object(Box::new(object))),
            None => Err(Error::OutcomeUnknown(
                "missing committed survivor context".into(),
            )),
        };
        prepared.outcomes[batch_index] = Some(outcome);
    }
}

fn fail_survivors(prepared: &mut PreparedMutations, error: &Error) {
    for &batch_index in &prepared.survivor_indices[..prepared.survivor_count] {
        prepared.outcomes[batch_index] = Some(Err(error.duplicate()));
    }
}

pub(super) fn collect_batch_outcomes(prepared: &mut PreparedMutations) -> BatchOutcomes<Outcome> {
    let mut batch_outcomes = BatchOutcomes::new();
    for idx in 0..prepared.count {
        let Some(receipt) = prepared.receipts[idx] else {
            continue;
        };
        let outcome = prepared.outcomes[idx].take().unwrap_or_else(|| {
            Err(Error::OutcomeUnknown(
                "approval batch item did not settle".into(),
            ))
        });
        batch_outcomes.push((receipt, outcome));
    }
    batch_outcomes
}
