//! Physical lane claiming and single/replicated group-commit approval execution.

use super::{
    ApprovalJournal, BatchRecord, Decision, HEADER, Lane, Payload, ReplicatedRecord, merge::stamp,
};
use crate::journal::{MAX_MUTATION_BYTES, PublishedRecord, Record, approval::MAX_BATCH};
use crate::{
    Error, Result,
    fault::{WritePhase, must_fence},
};
use std::sync::atomic::Ordering;

fn issue_epoch() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(Error::backend)?;
    Ok(id)
}

fn checked_batch_len(count: usize, msg: &'static str) -> Result<()> {
    if count == 0 || count > MAX_BATCH {
        return Err(Error::InvalidArgument(msg.into()));
    }
    Ok(())
}

fn checked_replicated_len(mutation_len: usize, msg: &'static str) -> Result<usize> {
    HEADER
        .checked_add(mutation_len)
        .filter(|&len| len > HEADER && len <= MAX_MUTATION_BYTES)
        .ok_or_else(|| Error::InvalidArgument(msg.into()))
}

impl ApprovalJournal {
    #[allow(clippy::disallowed_types)]
    pub(in crate::journal::approval) fn lock_replication_gate(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })
    }

    /// Apply a certified source frame to this destination only.
    pub fn append_destination(&self, record: &ReplicatedRecord<'_>) -> Result<usize> {
        let _gate = self.lock_replication_gate()?;
        self.healthy()?;
        let (mut lane, free) = self.claim_lane_zero()?;
        lane.destination = true;
        self.append_on_lane_zero(&lane, std::slice::from_ref(record), free)
    }

    /// Durably append a pre-ordered replicated batch onto lane 0 for a Tier 1 follower.
    pub fn append_replicated(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        self.healthy()?;
        let _gate = self.lock_replication_gate()?;
        self.healthy()?;
        checked_batch_len(
            records.len(),
            "replicated approval batch size outside lane bound",
        )?;
        let last = self.last_order();
        if records[0].order <= self.retired.load(Ordering::Acquire) {
            return Err(Error::conflict("retired approval position"));
        }
        let repeated = records.iter().take_while(|r| r.order <= last).count();
        if repeated != 0 {
            let start = records[0]
                .order
                .checked_sub(1)
                .ok_or_else(|| Error::conflict("approval order"))?;
            let log = self.read_log(start, None, repeated, 0, false)?;
            for (index, r) in records[..repeated].iter().enumerate() {
                let decision = Decision {
                    order: r.order,
                    epoch: r.epoch,
                    term: r.term,
                    origin: Some((r.origin_incarnation, r.origin_sequence)),
                    mutation: r.mutation,
                };
                decision.verify_record(*blake3::hash(r.payload).as_bytes())?;
                if start.checked_add(index as u64 + 1) != Some(r.order) {
                    return Err(Error::conflict("approval range"));
                }
                if let Some(entry) = log.entries.iter().find(|e| e.order == r.order) {
                    if entry.epoch != r.epoch
                        || entry.term != r.term
                        || entry.origin_incarnation != r.origin_incarnation
                        || entry.origin_sequence != r.origin_sequence
                        || entry.mutation != r.mutation
                    {
                        return Err(Error::conflict("replicated approval binding"));
                    }
                } else {
                    let snapshot = self.store().tree_view()?;
                    if let Some(mark) = super::ProjectionOrigin::from_decision(&decision)?
                        && !mark.in_view(&snapshot)?
                    {
                        return Err(Error::conflict("replicated approval unavailable"));
                    }
                }
            }
            if repeated == records.len() {
                return Ok(repeated);
            }
        }
        let (lane, free) = self.claim_lane_zero()?;
        self.append_on_lane_zero(&lane, &records[repeated..], free)
            .map(|n| n + repeated)
    }

    /// Durably append a leadership barrier in `term` onto lane 0 and return its order.
    pub fn append_control(
        &self,
        term: u64,
        config: Option<&contracts::replication::Configuration>,
    ) -> Result<u64> {
        self.require_leadable()?;
        if term == 0 {
            return Err(Error::InvalidArgument(
                "leadership barrier term must be nonzero".into(),
            ));
        }
        self.healthy()?;
        let _gate = self.lock_replication_gate()?;
        self.healthy()?;
        let (lane, free) = self.claim_lane_zero()?;
        if term < self.term.load(Ordering::Acquire) {
            return Err(Error::Conflict(
                "leadership barrier term precedes journal term".into(),
            ));
        }
        let order = self
            .order
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;
        let origin_sequence = self.lanes[0]
            .state()?
            .committed
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        let bound = if let Some(config) = config {
            if config.order != order {
                return Err(Error::conflict("membership order changed"));
            }
            let mut descriptor = contracts::replication::Configuration::KEY.to_vec();
            descriptor.extend(config.encode()?);
            Decision::bind(&descriptor, &[], lane.issuance, origin_sequence, term, 0)?
        } else {
            Decision::barrier(lane.issuance, origin_sequence, term)?
        };
        let barrier = ReplicatedRecord {
            order,
            epoch: 0,
            term,
            origin_incarnation: lane.issuance,
            origin_sequence,
            mutation: &bound,
            payload: &[],
        };
        self.append_on_lane_zero(&lane, &[barrier], free)?;
        Ok(order)
    }

    fn append_on_lane_zero(
        &self,
        lane: &Lane<'_>,
        records: &[ReplicatedRecord<'_>],
        free: usize,
    ) -> Result<usize> {
        let count = records.len();
        checked_batch_len(count, "replicated approval batch size outside lane bound")?;
        if count > free {
            return Err(ApprovalJournal::checkpoint_space_exhausted(
                ApprovalJournal::LANE_NEEDS_CHECKPOINT_SPACE,
            ));
        }
        let (mut prev_term, current_order, mut total) = (
            self.term.load(Ordering::Acquire),
            self.order.load(Ordering::Acquire),
            0usize,
        );
        for (idx, r) in records.iter().enumerate() {
            let expected = current_order
                .checked_add(1 + idx as u64)
                .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;
            if r.order != expected {
                return Err(Error::Conflict(
                    "replicated approval batch does not continue local order".into(),
                ));
            }
            if r.term == 0 || r.term < prev_term {
                return Err(Error::Conflict(
                    "replicated approval batch term regressed".into(),
                ));
            }
            prev_term = r.term;
            if r.origin_incarnation == [0; 16] || r.origin_sequence == 0 {
                return Err(Error::InvalidArgument(
                    "replicated approval origin identity must be nonzero".into(),
                ));
            }
            let len = checked_replicated_len(
                r.mutation.len(),
                "replicated approval mutation outside proof size bound",
            )?;
            total = total
                .checked_add(len)
                .ok_or_else(|| Error::InvalidArgument("replicated batch size overflow".into()))?;
        }
        let last = records[count - 1];
        Ok(lane
            .publish_quorum(count, total, "replica_append", last.order, last.term, |i| {
                (records[i], 0, &[])
            })?
            .len())
    }

    fn claim_lane_zero(&self) -> Result<(Lane<'_>, usize)> {
        let issuance = issue_epoch()?;
        self.healthy()?;
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current & 1 == 0).then_some(current | 1)
            })
            .map_err(|_| Error::ResourceExhausted("Store approval lane 0 is busy".into()))?;
        Ok((
            Lane {
                journal: self,
                index: 0,
                issuance,
                destination: false,
            },
            self.lanes[0].free_slots()?,
        ))
    }

    pub(super) fn preferred_lane(&self) -> usize {
        // Prefer the less occupied ring when neither lane is busy. Taking
        // the first free lane every time strands half the proof slots for
        // serial traffic. The hint never substitutes for the claim below.
        let [left, right] = self.lane_payload();
        usize::from(left.used > right.used)
    }

    pub(in crate::journal::approval) fn claim_lane(&self) -> Result<(Lane<'_>, usize)> {
        self.healthy()?;
        let issuance = issue_epoch()?;
        let preferred = self.preferred_lane();
        let mut candidates = (1u8 << self.lanes.len()) - 1;
        while candidates != 0 {
            let mut index = preferred;
            self.active
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    let available = !current & candidates;
                    index = if available & (1 << preferred) != 0 {
                        preferred
                    } else {
                        1 - preferred
                    };
                    (available != 0).then_some(current | (1 << index))
                })
                .map_err(|_| Error::ResourceExhausted("Store approval lanes are busy".into()))?;
            let lane = Lane {
                journal: self,
                issuance,
                destination: false,
                index,
            };
            let free = self.lanes[index].free_slots()?;
            if free > 0 {
                return Ok((lane, free));
            }
            candidates &= !(1 << index);
        }
        Err(ApprovalJournal::checkpoint_space_exhausted(
            ApprovalJournal::LANES_NEED_CHECKPOINT_SPACE,
        ))
    }
}

impl Lane<'_> {
    /// Ring bytes and tree pages for records given as their mutation, descriptor and body.
    pub(in crate::journal::approval) fn has_room<'r>(
        &self,
        records: impl Iterator<Item = (&'r [u8], &'r [u8], &'r [u8])> + Clone,
    ) -> Result<bool> {
        let sizes = records
            .clone()
            .map(|(_, descriptor, body)| descriptor.len() + body.len());
        Ok(self.journal.lanes[self.index].has_payload_room(sizes)?
            && self.journal.has_page_room(records)?)
    }

    pub(in crate::journal::approval) fn operation_id_at(
        &self,
        offset: usize,
        part: u8,
    ) -> Result<u128> {
        let (issue, seq) = self.origin_identity()?;
        Ok(contracts::storage::LogicalDecisionId::new(
            issue,
            seq.checked_add(offset as u64)
                .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?,
        )?
        .operation(part))
    }

    pub(in crate::journal::approval) fn origin_identity(&self) -> Result<([u8; 16], u64)> {
        let shard = &self.journal.lanes[self.index];
        let next_seq = shard
            .state()?
            .committed
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        Ok((self.issuance, next_seq))
    }

    fn publish_quorum<'a>(
        &self,
        count: usize,
        total_encoded: usize,
        phase: &'static str,
        final_order: u64,
        final_term: u64,
        mut entry: impl FnMut(usize) -> (ReplicatedRecord<'a>, usize, &'a [u8]),
    ) -> Result<Vec<PublishedRecord>> {
        let _scratch = self.journal.store().reserve_memory(total_encoded)?;
        let mut buf = vec![0u8; total_encoded];
        let mut staged: [BatchRecord<'_>; MAX_BATCH] = std::array::from_fn(|_| Default::default());
        let mut rest = buf.as_mut_slice();
        for (idx, dst) in staged[..count].iter_mut().enumerate() {
            let (r, batch_index, descriptor) = entry(idx);
            let (slot, tail) = rest.split_at_mut(HEADER + r.mutation.len());
            rest = tail;
            stamp(
                slot,
                r.order,
                r.epoch,
                r.term,
                r.origin_incarnation,
                r.origin_sequence,
                true,
            );
            slot[HEADER..].copy_from_slice(r.mutation);
            *dst = BatchRecord {
                batch_index,
                epoch: r.epoch,
                encoded: slot,
                descriptor,
                payload: r.payload,
            };
        }
        let permit = self.journal.store().admit_certified_journal()?;
        let claim = self.journal.claim_pages(
            staged[..count]
                .iter()
                .map(|r| Ok((Decision::decode_bytes(r.encoded)?, r.descriptor, r.payload))),
        )?;
        for (index, record) in staged[..count].iter_mut().enumerate() {
            if self.destination || claim.destination(index) {
                record.encoded[HEADER - 1] = super::DESTINATION;
            }
        }
        let published = self.publish_and_fence(permit, &mut staged[..count], phase)?;
        claim.keep(self.index, &published);
        self.journal.term.store(final_term, Ordering::Release);
        self.journal.order.store(final_order, Ordering::Release);
        Ok(published)
    }

    pub(in crate::journal::approval) fn publish_local(
        &self,
        records: &mut [BatchRecord<'_>],
    ) -> Result<(Vec<PublishedRecord>, u64)> {
        checked_batch_len(records.len(), "approval batch size outside lane bound")?;
        for record in records.iter() {
            if !(HEADER + 1..=MAX_MUTATION_BYTES).contains(&record.encoded.len()) {
                return Err(Error::InvalidArgument(
                    "approval decision outside proof size bound".into(),
                ));
            }
        }
        let (lane, first) = self.origin_identity()?;
        let term = self.journal.term.load(Ordering::Acquire).max(1);
        let base = self.journal.last_order();
        let end = base
            .checked_add(records.len() as u64)
            .ok_or_else(|| Error::ResourceExhausted("approval order".into()))?;
        first
            .checked_add(records.len() as u64 - 1)
            .ok_or_else(|| Error::ResourceExhausted("approval sequence".into()))?;
        for (i, item) in records.iter_mut().enumerate() {
            stamp(
                item.encoded,
                base + 1 + i as u64,
                item.epoch,
                term,
                lane,
                first + i as u64,
                false,
            );
        }
        let permit = self.journal.store().admit_certified_journal()?;
        let claim = self.journal.claim_pages(
            records
                .iter()
                .map(|r| Ok((Decision::decode_bytes(r.encoded)?, r.descriptor, r.payload))),
        )?;
        let published = self.publish_and_fence(permit, records, "publish")?;
        self.journal.order.store(end, Ordering::Release);
        self.journal.term.store(term, Ordering::Release);
        claim.keep(self.index, &published);
        Ok((published, end))
    }

    fn publish_and_fence(
        &self,
        permit: crate::transaction::Permit,
        payloads: &mut [BatchRecord<'_>],
        phase: &'static str,
    ) -> Result<Vec<PublishedRecord>> {
        self.journal.lanes[self.index]
            .publish_batch(permit, payloads, || self.journal.healthy())
            .inspect_err(|error| {
                if must_fence(error, WritePhase::Staged) {
                    self.journal.fence_with(phase, error);
                }
            })
    }

    pub(in crate::journal::approval) fn project_and_advance(
        &self,
        published: &[PublishedRecord],
        phase: &'static str,
        last_order: u64,
        mut project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<()> {
        let shard = &self.journal.lanes[self.index];
        for (idx, record) in published.iter().enumerate() {
            self.journal
                .project_with_pages(self.index, record, || {
                    project(
                        idx,
                        Payload {
                            lane: self.index,
                            shard,
                            extent: record.extent(),
                        },
                        record,
                    )
                })
                .map_err(|error| {
                    self.journal.fence_with(phase, &error);
                    Error::OutcomeUnknown(
                        format!("approval is durable but needs projection replay: {error}").into(),
                    )
                })?;
        }
        let last_seq = published
            .last()
            .ok_or_else(|| Error::OutcomeUnknown("published approval batch empty".into()))?
            .sequence();
        self.journal.visible[self.index].store(last_seq, Ordering::SeqCst);
        self.journal
            .projected
            .fetch_max(last_order, Ordering::AcqRel);
        Ok(())
    }

    /// Publish a primary batch in `term` and replicate it through `after_local_durable`,
    /// returning the held replication gate and bounds for [`Self::project_tail`].
    pub(in crate::journal::approval) fn publish_replicated_batch<'a>(
        &'a self,
        term: u64,
        records: &mut [BatchRecord<'_>],
        after_local_durable: impl FnOnce(usize, &[PublishedRecord]) -> Result<()>,
    ) -> Result<(Vec<PublishedRecord>, ReplicatedTail<'a>)> {
        let count = records.len();
        if term == 0 {
            return Err(Error::InvalidArgument(
                "replicated approval term must be nonzero".into(),
            ));
        }
        checked_batch_len(count, "approval batch size outside lane bound")?;
        let mut total = 0usize;
        for record in records.iter() {
            let logical = record
                .encoded
                .len()
                .checked_sub(HEADER)
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    Error::InvalidArgument("approval decision outside proof size bound".into())
                })?;
            let len = checked_replicated_len(
                logical,
                "replicated approval decision exceeds proof size bound",
            )?;
            total = total.checked_add(len).ok_or_else(|| {
                Error::InvalidArgument("replicated approval batch size overflow".into())
            })?;
        }
        let gate = self.journal.lock_replication_gate()?;
        self.journal.healthy()?;
        if term < self.journal.term.load(Ordering::Acquire) {
            return Err(Error::Conflict(
                "replicated approval term precedes journal term".into(),
            ));
        }
        let shard = &self.journal.lanes[self.index];
        let base_sequence = shard.state()?.committed.sequence;
        let incarnation = self.issuance;
        base_sequence
            .checked_add(count as u64)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        let base_order = self.journal.order.load(Ordering::Acquire);
        let final_order = base_order
            .checked_add(count as u64)
            .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;
        let published =
            self.publish_quorum(count, total, "replica_publish", final_order, term, |i| {
                let r = &records[i];
                (
                    ReplicatedRecord {
                        order: base_order + 1 + i as u64,
                        epoch: r.epoch,
                        term,
                        origin_incarnation: incarnation,
                        origin_sequence: base_sequence + 1 + i as u64,
                        mutation: &r.encoded[HEADER..],
                        payload: r.payload,
                    },
                    r.batch_index,
                    r.descriptor,
                )
            })?;
        if let Err(error) = after_local_durable(self.index, &published) {
            self.journal.fence_with("quorum", &error);
            return Err(match error {
                Error::OutcomeUnknown(message) => Error::OutcomeUnknown(message),
                other => Error::OutcomeUnknown(
                    format!("approval is locally durable but quorum replication failed: {other}")
                        .into(),
                ),
            });
        }
        Ok((
            published,
            ReplicatedTail {
                _gate: gate,
                base_order,
                base_sequence,
                final_order,
            },
        ))
    }

    pub(in crate::journal::approval) fn project_tail(
        &self,
        tail: &ReplicatedTail<'_>,
        mut project_committed: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<()> {
        self.journal
            .project_locked(tail.base_order, &mut project_committed)
            .and_then(|projected| {
                if projected != tail.base_order
                    || self.journal.visible[self.index].load(Ordering::SeqCst) != tail.base_sequence
                {
                    return Err(Error::Corruption(
                        "committed approval tail did not project contiguously".into(),
                    ));
                }
                Ok(())
            })
            .map_err(|error| {
                self.journal.fence_with("project_tail", &error);
                Error::OutcomeUnknown(
                    format!(
                        "approval is committed but its log tail needs projection replay: {error}"
                    )
                    .into(),
                )
            })
    }
}

pub(in crate::journal::approval) struct ReplicatedTail<'a> {
    #[allow(clippy::disallowed_types)]
    _gate: std::sync::MutexGuard<'a, ()>,
    pub(in crate::journal::approval) base_order: u64,
    pub(in crate::journal::approval) base_sequence: u64,
    pub(in crate::journal::approval) final_order: u64,
}
