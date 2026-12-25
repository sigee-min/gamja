use super::super::{
    PublishedRecord, RecordData, SLOTS, Shard, ZERO_PAGE, approval, format::Cursor, offsets, proof,
    proof_slot,
};
use crate::{
    Error, PAGE_BYTES, Result,
    budget::MemoryLease,
    device::{IoFile, IoOp, JournalPhase, direct_io, frame_io as frames},
};
use std::{borrow::Cow, sync::atomic::Ordering};

fn hand_over(held: approval::Held<'_>) {
    for guard in held.into_iter().flatten() {
        guard.hand_over();
    }
}

pub(super) struct BatchPlan {
    pub(super) cursor: Cursor,
    pub(super) sizes: [u64; approval::MAX_BATCH],
    pub(super) hashes: [[u8; 32]; approval::MAX_BATCH],
    pub(super) planned: [(u64, u64); approval::MAX_BATCH],
    pub(super) non_empty: [usize; approval::MAX_BATCH],
    pub(super) non_empty_len: usize,
}

pub(super) enum FusedPublish<S> {
    Applied((Vec<PublishedRecord>, Cursor)),
    Fallback(S),
}

impl Shard {
    /// One queue admission covers ordered data-synchronous writes. Proof
    /// I/O begins only after the payload has completed in full. No part of
    /// this chain is submitted to a cancellable io_uring worker.
    pub(super) fn try_publish_fused<S>(
        &self,
        items: &mut [approval::BatchRecord<'_>],
        plan: &BatchPlan,
        stamp: S,
        reply_memories: &mut [Option<MemoryLease>; approval::MAX_BATCH],
    ) -> Result<FusedPublish<S>>
    where
        S: FnOnce(&mut [approval::BatchRecord<'_>]) -> Result<()>,
    {
        let count = items.len();
        let first_idx = plan.non_empty[0];
        let first_offset = plan.planned[first_idx].0;
        let last_idx = plan.non_empty[plan.non_empty_len - 1];
        let group_padded =
            (plan.planned[last_idx].0 + plan.planned[last_idx].1 - first_offset) as usize;
        let proof_bytes = count * 2 * PAGE_BYTES;
        let segment = match self.io.segments.append_file(first_offset) {
            Ok(segment) => segment,
            Err(error) => {
                self.fence_with("payload", &error);
                return Err(error);
            }
        };
        let max_transfer = segment.max_transfer().min(self.io.log.max_transfer());
        let Some(total_bytes) = group_padded.checked_add(proof_bytes) else {
            return Ok(FusedPublish::Fallback(stamp));
        };
        if total_bytes > max_transfer {
            return Ok(FusedPublish::Fallback(stamp));
        }
        let Ok(mut payload_buf) = self.io.aligned_pool.checkout(&self.store, group_padded) else {
            return Ok(FusedPublish::Fallback(stamp));
        };
        let mut proof_buf = match self.io.aligned_pool.checkout(&self.store, proof_bytes) {
            Ok(buf) => buf,
            Err(_) => {
                self.io.aligned_pool.checkin(payload_buf);
                return Ok(FusedPublish::Fallback(stamp));
            }
        };

        fill_fused_payload_buf(items, plan, payload_buf.as_mut_slice(), group_padded);

        let stamped = stamp(items).and_then(|()| self.healthy());
        let held = approval::BatchRecord::take_held(items);
        let prepared = stamped
            .and_then(|()| self.build_batch_records(items, plan))
            .and_then(|(records, running_cut)| {
                proof::encode_batch_into(&records, proof_buf.as_mut_slice())?;
                Ok((records, running_cut))
            });
        let (records, running_cut) = match prepared {
            Ok(built) => built,
            Err(error) => {
                self.io.aligned_pool.checkin(payload_buf);
                self.io.aligned_pool.checkin(proof_buf);
                return Err(error);
            }
        };

        // Commit border: the chain below can leave this batch durable.
        hand_over(held);
        let submit_result = self.submit_fused_io(
            &segment,
            self.io.segments.file_offset(first_offset),
            payload_buf.as_slice(),
            proof_buf.as_slice(),
            &records,
            total_bytes,
        );
        self.io.aligned_pool.checkin(payload_buf);
        self.io.aligned_pool.checkin(proof_buf);
        submit_result?;

        let published = collect_published(records, reply_memories);
        Ok(FusedPublish::Applied((published, running_cut)))
    }

    fn submit_fused_io(
        &self,
        segment: &IoFile,
        seg_at: u64,
        payload_buf: &[u8],
        proof_buf: &[u8],
        records: &[RecordData<'_>],
        total_bytes: usize,
    ) -> Result<()> {
        let count = records.len();
        let group_padded = payload_buf.len();
        let start_slot = proof_slot(records[0].sequence()) as usize;
        let first_run = count.min(SLOTS as usize - start_slot);
        let second_run = count - first_run;
        let first_bytes = first_run * 2 * PAGE_BYTES;
        let second_bytes = second_run * 2 * PAGE_BYTES;
        let at0 = offsets(records[0].sequence())[0];

        let mut operation = "fused_submit";
        let mut wait_failure = None;
        let mut payload_durable = false;
        let submit_result = self.io.log.observe_journal_phase(JournalPhase::Proof, || {
            self.io.log.queued(IoOp::DurableWrite, total_bytes, || {
                let ops = [
                    direct_io::DurableWrite {
                        file: segment,
                        offset: seg_at,
                        buf: payload_buf,
                    },
                    direct_io::DurableWrite {
                        file: &self.io.log,
                        offset: at0,
                        buf: &proof_buf[..first_bytes],
                    },
                    direct_io::DurableWrite {
                        file: &self.io.log,
                        offset: offsets(1)[0],
                        buf: &proof_buf[first_bytes..],
                    },
                ];
                let res =
                    direct_io::submit_durable_chain(&ops[..2 + usize::from(second_run != 0)])?;
                wait_failure = res.wait_failure();
                operation = "fused_payload_dsync";
                res.check_exact(0, group_padded)?;
                payload_durable = true;
                operation = "fused_proof_dsync";
                res.check_exact(1, first_bytes)?;
                if second_run != 0 {
                    operation = "fused_wrap_dsync";
                    res.check_exact(2, second_bytes)?;
                }
                Ok(total_bytes)
            })
        });

        if let Err(io_err) = submit_result {
            self.fence_io(operation, &io_err);
            // Preserve the raw completion errno for the agent's first-fence
            // record while reporting the initiating wait failure to the caller.
            let io_err = match wait_failure {
                Some(wait) => {
                    std::io::Error::new(io_err.kind(), format!("{wait}, {operation}: {io_err}"))
                }
                None => io_err,
            };
            if !payload_durable {
                return Err(Error::Io(io_err));
            }
            self.barriers.payload.fetch_add(1, Ordering::Relaxed);
            return Err(Error::OutcomeUnknown(
                format!("shard publication may have reached storage: {io_err}").into(),
            ));
        }
        self.barriers.payload.fetch_add(1, Ordering::Relaxed);
        self.barriers.proof.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn publish_unfused(
        &self,
        items: &mut [approval::BatchRecord<'_>],
        plan: &BatchPlan,
        stamp: impl FnOnce(&mut [approval::BatchRecord<'_>]) -> Result<()>,
        reply_memories: &mut [Option<MemoryLease>; approval::MAX_BATCH],
    ) -> Result<(Vec<PublishedRecord>, Cursor)> {
        let mut held = approval::BatchRecord::take_held(items);
        let mut pos = 0usize;
        while pos < plan.non_empty_len {
            let first_idx = plan.non_empty[pos];
            let first_offset = plan.planned[first_idx].0;
            let mut end_pos = pos + 1;
            let mut group_padded = plan.planned[first_idx].1;
            while end_pos < plan.non_empty_len {
                let next_idx = plan.non_empty[end_pos];
                let (next_offset, next_padded) = plan.planned[next_idx];
                if !self
                    .io
                    .segments
                    .same_backing_slice(first_offset, next_offset)
                {
                    break;
                }
                debug_assert_eq!(next_offset, first_offset + group_padded);
                group_padded += next_padded;
                end_pos += 1;
            }
            let group_indices = &plan.non_empty[pos..end_pos];
            let stage_result: Result<()> = (|| {
                let segment = self.io.segments.append_file(first_offset)?;
                let at = self.io.segments.file_offset(first_offset);
                let slices = group_indices.iter().flat_map(|&idx| {
                    let pad = (plan.planned[idx].1 - plan.sizes[idx]) as usize;
                    let item = &items[idx];
                    [item.descriptor, item.payload, &ZERO_PAGE[..pad]]
                });
                // Commit border: from the first payload byte the batch can be durable.
                hand_over(std::mem::take(&mut held));
                if group_padded <= segment.max_transfer() as u64 {
                    segment.observe_journal_phase(JournalPhase::Payload, || {
                        frames::write_durable(&segment, at, slices)
                    })?;
                } else {
                    frames::write(&segment, at, slices)?;
                    segment.observe_journal_phase(JournalPhase::Payload, || segment.sync_data())?;
                }
                self.barriers.payload.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })();
            if let Err(error) = stage_result {
                self.fence_with("payload", &error);
                return Err(error);
            }
            pos = end_pos;
        }

        // Stamp global decision orders and epochs before signing proofs.
        stamp(items)?;
        self.healthy()?;

        let (records, running_cut) = self.build_batch_records(items, plan)?;
        // The same border for a batch without any payload byte.
        hand_over(held);
        if let Err(e) = self.write_approval_batch(&records) {
            self.fence_io("proof", &e);
            return Err(Error::OutcomeUnknown(
                format!("shard publication may have reached storage: {e}").into(),
            ));
        }
        let published = collect_published(records, reply_memories);
        Ok((published, running_cut))
    }

    fn build_batch_records<'a>(
        &self,
        items: &'a [approval::BatchRecord<'_>],
        plan: &BatchPlan,
    ) -> Result<(Vec<RecordData<'a>>, Cursor)> {
        let count = items.len();
        let batch_start = plan.cursor.sequence + 1;
        let batch_len = count as u16;
        let mut records = Vec::with_capacity(count);
        let mut running_cut = plan.cursor;
        for (idx, item) in items.iter().enumerate() {
            let mut record = RecordData {
                incarnation: self.identity.incarnation,
                offset: plan.planned[idx].0,
                bytes: plan.sizes[idx],
                payload_hash: plan.hashes[idx],
                mutation: Cow::Borrowed(item.encoded),
                batch_start,
                batch_len,
                cut: Cursor::EMPTY,
            };
            running_cut = self.advance(running_cut, record.extent())?;
            record.cut = running_cut;
            records.push(record);
        }
        Ok((records, running_cut))
    }

    pub(super) fn write_approval_batch(&self, records: &[RecordData<'_>]) -> std::io::Result<()> {
        let result = proof::publish_batch(&self.io.log, records);
        if result.is_ok() {
            self.barriers.proof.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}

fn collect_published(
    records: Vec<RecordData<'_>>,
    reply_memories: &mut [Option<MemoryLease>; approval::MAX_BATCH],
) -> Vec<PublishedRecord> {
    records
        .into_iter()
        .zip(reply_memories.iter_mut().filter_map(Option::take))
        .map(|(record, memory)| PublishedRecord {
            record: record.into_owned(),
            _memory: memory,
        })
        .collect()
}

fn fill_fused_payload_buf(
    items: &[approval::BatchRecord<'_>],
    plan: &BatchPlan,
    payload_buf: &mut [u8],
    expected_len: usize,
) {
    let mut dst = 0usize;
    for &idx in &plan.non_empty[..plan.non_empty_len] {
        let item = &items[idx];
        if !item.descriptor.is_empty() {
            let end = dst + item.descriptor.len();
            payload_buf[dst..end].copy_from_slice(item.descriptor);
            dst = end;
        }
        if !item.payload.is_empty() {
            let end = dst + item.payload.len();
            payload_buf[dst..end].copy_from_slice(item.payload);
            dst = end;
        }
        let pad = (plan.planned[idx].1 - plan.sizes[idx]) as usize;
        if pad != 0 {
            payload_buf[dst..dst + pad].fill(0);
            dst += pad;
        }
    }
    debug_assert_eq!(dst, expected_len);
}
