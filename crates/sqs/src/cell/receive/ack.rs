//! DeleteMessage and ChangeMessageVisibility: validate the receipt against the runtime index,
//! commit the guarded durable write, and only then publish the transition to the runtime.
//! A failed durable write leaves the index, counters and visibility timer exactly as before, so
//! a retry with the same receipt re-attempts the durable operation.

use super::super::{
    CellShard, MsgState, NUM_CELLS, QueueRuntime,
    codec::{MoveClaim, StoredMessageRecord},
    wheel::TimerKind,
};
use super::{
    InflightRelease, ReleaseTarget, ReleaseTimer, install_visibility_timer, publish_ready,
    release_inflight_to_ready,
};
use crate::catalog::QueueRecord;
use contracts::sqs::{
    ChangeMessageVisibilityReq, ExecutionAdmission, MAX_VISIBILITY_TIMEOUT_SECS, SqsError,
    SqsErrorCode, SqsResult,
};
use std::{collections::HashSet, sync::atomic::Ordering};

/// Guarded-commit attempts before a receipt operation gives up under concurrent record rewrites.
const MAX_GUARDED_ATTEMPTS: usize = 8;

/// Runtime view of the receipt at validation time.
enum ReceiptCheck {
    /// The index matches the receipt generation (and is inflight when required).
    Current,
    /// No resident index: the message was already deleted (or never belonged to this runtime).
    Absent,
}

impl QueueRuntime {
    pub(crate) fn has_active_move_claims(&self) -> bool {
        self.move_claim_count.load(Ordering::SeqCst) > 0
    }

    pub(crate) fn move_claim_epoch(&self) -> u64 {
        self.move_claim_epoch.load(Ordering::SeqCst)
    }

    pub(crate) fn finish_move_claims(&self, count: usize) {
        if count > 0 {
            self.move_claim_epoch.fetch_add(1, Ordering::SeqCst);
            self.move_claim_count.fetch_sub(count, Ordering::SeqCst);
        }
    }

    pub(crate) fn reset_move_claims(&self) {
        self.move_claim_epoch.fetch_add(1, Ordering::SeqCst);
        self.move_claim_count.store(0, Ordering::SeqCst);
        self.waiters.notify_waiters();
    }

    pub fn delete_message(&self, queue: &QueueRecord, receipt_handle: &str) -> SqsResult<()> {
        self.delete_message_inner(queue, receipt_handle, false)
            .map(|_| ())
    }

    pub(crate) fn complete_move_receipt(
        &self,
        queue: &QueueRecord,
        receipt_handle: &str,
    ) -> SqsResult<()> {
        if self.delete_message_inner(queue, receipt_handle, true)? {
            Ok(())
        } else {
            Err(not_inflight())
        }
    }

    fn delete_message_inner(
        &self,
        queue: &QueueRecord,
        receipt_handle: &str,
        moving: bool,
    ) -> SqsResult<bool> {
        let _write_guard = self.acquire_write_guard()?;
        let (cell, seq, receipt_gen) = self.decode_own_receipt(receipt_handle)?;
        let cell_idx = (cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, seq);
        for _ in 0..MAX_GUARDED_ATTEMPTS {
            match self.check_receipt(cell_idx, seq, receipt_gen, moving.then_some(false))? {
                ReceiptCheck::Absent => {
                    // Active inflight messages stay resident; a missing index with a live durable
                    // record means the message was already released/expired and spilled, so this
                    // receipt handle is stale and must fail closed instead of reporting success.
                    if self
                        .durable
                        .get_message_raw(&self.qhash, cell, seq)?
                        .is_some()
                    {
                        return Err(if moving {
                            not_inflight()
                        } else {
                            invalid_receipt()
                        });
                    }
                    return Ok(false);
                }
                ReceiptCheck::Current => {}
            }
            let Some((_, raw)) = self.durable.get_message_raw(&self.qhash, cell, seq)? else {
                // Durable record already gone: reconcile the stale index, nothing to release.
                self.forget_index(cell_idx, seq, Some(receipt_gen), queue.fifo);
                return Ok(false);
            };
            if self
                .durable
                .delete_message_if_eq(&self.qhash, cell, seq, &raw)?
            {
                self.forget_index(cell_idx, seq, Some(receipt_gen), queue.fifo);
                return Ok(true);
            }
        }
        Err(SqsError::internal(
            "DeleteMessage lost every guarded commit to concurrent record rewrites",
        ))
    }

    pub fn change_visibility(
        &self,
        queue: &QueueRecord,
        receipt_handle: &str,
        visibility_timeout: u32,
    ) -> SqsResult<()> {
        self.change_visibility_inner(queue, receipt_handle, visibility_timeout, false, false)
    }

    pub(crate) fn release_move_receipt(
        &self,
        queue: &QueueRecord,
        receipt_handle: &str,
        exact: bool,
    ) -> SqsResult<()> {
        let result = self.change_visibility_inner(queue, receipt_handle, 0, true, exact);
        if result.is_err() {
            self.restore_move_timer(receipt_handle);
        }
        result
    }

    /// Failed source writes must not leave a timerless move reservation indefinitely.
    /// Restore the already persisted recovery deadline; no queue lock spans the handoff.
    fn restore_move_timer(&self, receipt_handle: &str) {
        let Ok(_write_guard) = self.acquire_write_guard() else {
            return;
        };
        let Ok((cell, seq, receipt_gen)) = self.decode_own_receipt(receipt_handle) else {
            return;
        };
        let cell_idx = usize::from(cell) % NUM_CELLS;
        let _op = self.msg_ops.lock(cell_idx, seq);
        let mut shard = self.cells[cell_idx].lock();
        let Some(idx) = shard.msgs.get_mut(&seq) else {
            return;
        };
        if idx.state != MsgState::Inflight
            || idx.receipt_gen != receipt_gen
            || idx.visibility_timer_id.is_some()
        {
            return;
        }
        if idx.move_claim == MoveClaim::Internal {
            idx.move_claim = MoveClaim::ExternalExact;
        }
        idx.visibility_timer_id = Some(self.wheel.lock().schedule(
            idx.visible_at_ms,
            self.timer_spec(cell, seq, receipt_gen, TimerKind::VisibilityExpire),
        ));
        self.wheel_wake.notify_one();
    }

    fn change_visibility_inner(
        &self,
        queue: &QueueRecord,
        receipt_handle: &str,
        visibility_timeout: u32,
        move_claim: bool,
        exact: bool,
    ) -> SqsResult<()> {
        let _write_guard = self.acquire_write_guard()?;
        if visibility_timeout > MAX_VISIBILITY_TIMEOUT_SECS {
            return Err(SqsError::invalid_param(
                "VisibilityTimeout must be 0..=43200",
            ));
        }
        let (cell, seq, receipt_gen) = self.decode_own_receipt(receipt_handle)?;
        let cell_idx = (cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, seq);
        let new_deadline = self
            .clock
            .now_ms()
            .saturating_add(u64::from(visibility_timeout) * 1000);
        for _ in 0..MAX_GUARDED_ATTEMPTS {
            let (mut stored, raw) =
                self.load_inflight_record(cell, cell_idx, seq, receipt_gen, !move_claim)?;
            stored.visible_at_ms = new_deadline;
            if visibility_timeout == 0 {
                stored.move_claim = MoveClaim::None;
                stored.receipt_gen = receipt_gen.saturating_add(1);
            } else {
                stored.receipt_gen = receipt_gen;
            }
            if self
                .durable
                .update_message_if_eq(&self.qhash, &stored, &raw)?
            {
                return self.publish_visibility(
                    queue,
                    (cell, seq, receipt_gen),
                    visibility_timeout > 0,
                    new_deadline,
                    move_claim,
                    exact,
                );
            }
        }
        Err(SqsError::internal(
            "ChangeMessageVisibility lost every guarded commit to concurrent record rewrites",
        ))
    }

    /// One record CAS consumes this live receipt and renews its visibility. A lost
    /// commit reply or timer publication failure leaves recovery to redelivery.
    pub(crate) fn claim_execution(
        &self,
        queue: &QueueRecord,
        req: &ChangeMessageVisibilityReq,
    ) -> SqsResult<ExecutionAdmission> {
        let condition = req
            .execution
            .as_ref()
            .ok_or_else(|| SqsError::invalid_param("Missing execution condition"))?;
        if !(1..=MAX_VISIBILITY_TIMEOUT_SECS).contains(&req.visibility_timeout) {
            return Err(SqsError::invalid_param("Invalid execution visibility"));
        }
        let _write_guard = self.acquire_write_guard()?;
        let (cell, seq, generation) = self.decode_own_receipt(&req.receipt_handle)?;
        let index = usize::from(cell);
        if index >= NUM_CELLS {
            return Err(not_inflight());
        }
        let _op_guard = self.msg_ops.lock(index, seq);
        let (mut stored, raw) = self.load_inflight_record(cell, index, seq, generation, true)?;
        let now = self.clock.now_ms();
        if stored.message_id != condition.message_id
            || stored.receipt_gen != generation
            || stored.visible_at_ms <= now
            || stored.move_claim != MoveClaim::None
        {
            return Err(not_inflight());
        }
        let admission = condition
            .admit(stored.execution, generation, now)
            .ok_or_else(not_inflight)?;
        stored.execution = Some(admission);
        let deadline = stored
            .visible_at_ms
            .max(now.saturating_add(u64::from(req.visibility_timeout) * 1000));
        stored.visible_at_ms = deadline;
        if !self
            .durable
            .update_message_if_eq(&self.qhash, &stored, &raw)?
        {
            return Err(not_inflight());
        }
        self.publish_visibility(queue, (cell, seq, generation), true, deadline, false, false)?;
        Ok(admission)
    }

    fn load_inflight_record(
        &self,
        cell: u16,
        cell_idx: usize,
        seq: u64,
        receipt_gen: u64,
        require_timer: bool,
    ) -> SqsResult<(StoredMessageRecord, Vec<u8>)> {
        if let ReceiptCheck::Absent =
            self.check_receipt(cell_idx, seq, receipt_gen, Some(require_timer))?
        {
            return Err(not_inflight());
        }
        self.durable
            .get_message_raw(&self.qhash, cell, seq)?
            .ok_or_else(not_inflight)
    }

    fn decode_own_receipt(&self, receipt_handle: &str) -> SqsResult<(u16, u64, u64)> {
        let (pk, cell, seq, receipt_gen) = decode_receipt_handle(receipt_handle)?;
        if pk != self.pk {
            return Err(SqsError::receipt_invalid(
                "ReceiptHandle does not belong to this queue",
            ));
        }
        Ok((cell, seq, receipt_gen))
    }

    /// Read-only receipt validation; never mutates the runtime.
    fn check_receipt(
        &self,
        cell_idx: usize,
        seq: u64,
        receipt_gen: u64,
        require_timer: Option<bool>,
    ) -> SqsResult<ReceiptCheck> {
        let shard = self.cells[cell_idx].lock();
        let Some(idx) = shard.msgs.get(&seq) else {
            return Ok(ReceiptCheck::Absent);
        };
        if require_timer.is_some_and(|timer| {
            idx.state != MsgState::Inflight || idx.visibility_timer_id.is_some() != timer
        }) {
            return Err(not_inflight());
        }
        if require_timer != Some(false) && idx.move_claim == MoveClaim::Internal {
            return Err(not_inflight());
        }
        if idx.receipt_gen != receipt_gen {
            return Err(if require_timer.is_some() {
                not_inflight()
            } else {
                invalid_receipt()
            });
        }
        Ok(ReceiptCheck::Current)
    }

    /// Drop a runtime index entry and its timer (reconciling a committed delete or purge).
    pub(in crate::cell) fn forget_index(
        &self,
        cell_idx: usize,
        seq: u64,
        receipt: Option<u64>,
        fifo: bool,
    ) -> bool {
        let mut notify_waiters = false;
        let was_claim = {
            let mut shard = self.cells[cell_idx].lock();
            if let Some(generation) = receipt
                && shard
                    .msgs
                    .get(&seq)
                    .is_none_or(|idx| idx.receipt_gen != generation)
            {
                return false;
            }
            let Some(idx) = shard.msgs.remove(&seq) else {
                return false;
            };
            if receipt.is_none() {
                if let Some(lane) = idx
                    .group_id
                    .as_ref()
                    .and_then(|g| shard.fifo_groups.get_mut(g))
                {
                    lane.delayed.remove(&seq);
                    lane.ready.retain(|s| *s != seq);
                } else {
                    shard.standard_ready.retain(|s| *s != seq);
                }
            }
            let was_claim = idx.move_claim != MoveClaim::None;
            match idx.state {
                MsgState::Ready => {
                    self.ready_count.fetch_sub(1, Ordering::Relaxed);
                }
                MsgState::Inflight => {
                    self.inflight_count.fetch_sub(1, Ordering::Relaxed);
                    notify_waiters |= shard.release_fifo_inflight(fifo, idx.group_id.as_deref());
                }
                MsgState::Delayed => {
                    self.delayed_count.fetch_sub(1, Ordering::Relaxed);
                }
            }
            if let Some(tid) = idx.visibility_timer_id {
                self.wheel.lock().cancel(tid);
            }
            self.receive_attempts
                .invalidate_message(cell_idx as u16, seq);
            was_claim
        };
        if was_claim {
            self.finish_move_claims(1);
            notify_waiters = true;
        }
        if notify_waiters {
            self.waiters.notify_waiters();
        }
        true
    }

    /// Publish a committed visibility change under the cell lock (canonical cell -> wheel order):
    /// swap the visibility timer, or return the message to Ready for a zero timeout.
    pub(in crate::cell) fn publish_visibility(
        &self,
        queue: &QueueRecord,
        (cell, seq, receipt_gen): (u16, u64, u64),
        extend: bool,
        new_deadline: u64,
        move_claim: bool,
        exact: bool,
    ) -> SqsResult<()> {
        let mut shard = self.cells[(cell as usize) % NUM_CELLS].lock();
        let non_inflight = shard.non_inflight_count();
        let Some(idx) = shard.msgs.get_mut(&seq) else {
            return Err(not_inflight());
        };
        if idx.state != MsgState::Inflight
            || idx.receipt_gen != receipt_gen
            || idx.visibility_timer_id.is_some() == move_claim
        {
            // The prior visibility timeout already expired while the update was committing.
            return Err(not_inflight());
        }
        if extend {
            install_visibility_timer(self, idx, (cell, seq), new_deadline);
            self.receive_attempts.invalidate_message(cell, seq);
            self.wheel_wake.notify_one();
            return Ok(());
        }
        let target = if (exact || idx.move_claim == MoveClaim::ExternalExact)
            && non_inflight >= self.max_resident_per_cell
        {
            ReleaseTarget::Spill
        } else {
            ReleaseTarget::ReadyQueue
        };
        let Some((_, was_claim)) = release_inflight_to_ready(
            self,
            &mut shard,
            queue.fifo,
            seq,
            InflightRelease {
                deadline: Some(new_deadline),
                receipt_gen: None,
                target,
                timer: ReleaseTimer::Cancel,
            },
        ) else {
            return Err(not_inflight());
        };
        self.receive_attempts.invalidate_message(cell, seq);
        drop(shard);
        publish_ready(self, 1, usize::from(was_claim));
        Ok(())
    }
}

fn not_inflight() -> SqsError {
    SqsError::new(
        SqsErrorCode::MessageNotInflight,
        "The message referred to is not in flight",
    )
}

fn invalid_receipt() -> SqsError {
    SqsError::receipt_invalid("The input receipt handle is invalid.")
}

fn decode_receipt_handle(handle: &str) -> SqsResult<(String, u16, u64, u64)> {
    let mut parts = handle.split(':');
    let (Some(pk_hex), Some(cell_s), Some(seq_s), Some(gen_s), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid_receipt());
    };
    let pk_bytes = model::hex::decode_vec(pk_hex).map_err(|_| invalid_receipt())?;
    let pk = String::from_utf8(pk_bytes).map_err(|_| invalid_receipt())?;
    let cell = cell_s.parse::<u16>().map_err(|_| invalid_receipt())?;
    let seq = seq_s.parse::<u64>().map_err(|_| invalid_receipt())?;
    let receipt_gen = gen_s.parse::<u64>().map_err(|_| invalid_receipt())?;
    Ok((pk, cell, seq, receipt_gen))
}

// Exact Standard selection shares the normal receive commit path. Inserting only the
// claimed spilled record as Inflight avoids loading or rotating unrelated ready entries.
pub(super) fn pop_exact_standard(
    shard: &mut CellShard,
    stored: &StoredMessageRecord,
    move_claim: MoveClaim,
) -> Vec<(u64, u64, Option<String>)> {
    if let Some(idx) = shard.msgs.get_mut(&stored.seq) {
        if idx.state != MsgState::Ready {
            return Vec::new();
        }
        idx.state = MsgState::Inflight;
        idx.move_claim = move_claim;
        let receipt_gen = idx.receipt_gen;
        shard.standard_ready.retain(|seq| *seq != stored.seq);
        return vec![(stored.seq, receipt_gen, None)];
    }
    let receipt_gen = stored.recovered_ready_gen();
    shard.insert_msg(
        stored.seq,
        super::super::MsgIndex {
            group_id: None,
            state: MsgState::Inflight,
            receipt_gen,
            visibility_timer_id: None,
            visible_at_ms: stored.visible_at_ms,
            move_claim,
        },
    );
    vec![(stored.seq, receipt_gen, None)]
}

/// Exact cursor claims may target spilled rows even with a full resident working set.
/// A failed claim must return to spill, not accumulate extra Ready index entries.
pub(super) fn spill_failed_exact(shard: &mut CellShard, seq: u64, cap: usize) -> (bool, bool) {
    if shard.non_inflight_count() < cap
        || shard
            .msgs
            .get(&seq)
            .is_none_or(|idx| idx.state != MsgState::Inflight)
    {
        return (false, false);
    }
    let was_claim = shard
        .msgs
        .remove(&seq)
        .is_some_and(|idx| idx.move_claim != MoveClaim::None);
    shard.record_spill(seq);
    (true, was_claim)
}

pub(super) fn pop_from_shard(
    shard: &mut CellShard,
    fifo: bool,
    max: usize,
    move_claim: MoveClaim,
) -> Vec<(u64, u64, Option<String>)> {
    let mut out = Vec::with_capacity(max);
    if !fifo {
        while out.len() < max {
            let Some(seq) = shard.standard_ready.pop_front() else {
                break;
            };
            if let Some(idx) = shard.msgs.get_mut(&seq)
                && idx.state == MsgState::Ready
            {
                idx.state = MsgState::Inflight;
                idx.move_claim = move_claim;
                out.push((seq, idx.receipt_gen, idx.group_id.clone()));
            }
        }
        return out;
    }

    // FIFO: round-robin across eligible (non-inflight) MessageGroupIds, allowing multiple messages
    // from an eligible group within the same ReceiveMessage batch while blocking concurrent receivers.
    let mut batch_groups: HashSet<String> = HashSet::new();
    let mut idle_rotations = 0usize;
    while out.len() < max {
        let group_count = shard.fifo_group_order.len();
        if group_count == 0 || idle_rotations >= group_count {
            break;
        }
        let Some(g) = shard.fifo_group_order.pop_front() else {
            break;
        };
        let mut popped_any = false;
        let mut keep_group = true;
        if let Some(lane) = shard.fifo_groups.get_mut(&g) {
            // Entries that left the delayed state without a promotion or eviction are dropped.
            while lane.delayed.first().is_some_and(|seq| {
                let idx = shard.msgs.get(seq);
                idx.is_none_or(|idx| idx.state != MsgState::Delayed)
            }) {
                lane.delayed.pop_first();
            }
            let held = lane.delayed.first().zip(lane.ready.front());
            let eligible = (lane.inflight_count == 0 || batch_groups.contains(&g))
                && held.is_none_or(|(delayed, head)| head < delayed);
            if eligible
                && let Some(seq) = lane.ready.pop_front()
                && let Some(idx) = shard.msgs.get_mut(&seq)
                && idx.state == MsgState::Ready
            {
                idx.state = MsgState::Inflight;
                idx.move_claim = move_claim;
                lane.inflight_count += 1;
                batch_groups.insert(g.clone());
                out.push((seq, idx.receipt_gen, Some(g.clone())));
                popped_any = true;
            }
            if lane.ready.is_empty() && lane.delayed.is_empty() && lane.inflight_count == 0 {
                keep_group = false;
            }
        } else {
            keep_group = false;
        }
        if keep_group {
            shard.fifo_group_order.push_back(g);
        } else {
            shard.fifo_groups.remove(&g);
        }
        if popped_any {
            idle_rotations = 0;
        } else if keep_group {
            idle_rotations += 1;
        }
    }
    out
}
