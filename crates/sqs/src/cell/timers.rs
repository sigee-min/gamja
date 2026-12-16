//! Timing-wheel event handlers (`CellRefill`, `DelayPromote`, `VisibilityExpire`).

use super::{
    ExpiredDlqCandidate, MsgState, NUM_CELLS, QueueRuntime,
    codec::MoveClaim,
    enqueue_ready_in_shard,
    refill::RefillTimerResult,
    wheel::{TimerEntry, TimerKind},
};
use crate::catalog::QueueRecord;
use contracts::sqs::{SqsError, SqsErrorCode, SqsResult};
use std::sync::atomic::Ordering;

pub(crate) enum TimerDispatchOutcome {
    /// Timer matched current queue incarnation, ownership, and receipt state and executed.
    Applied(Option<Box<ExpiredDlqCandidate>>),
    /// Timer belonged to an obsolete incarnation or superseded/cancelled message state.
    Obsolete,
}

impl QueueRuntime {
    pub(crate) fn acquire_write_guard(&self) -> SqsResult<parking_lot::RwLockReadGuard<'_, bool>> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(SqsError::non_existent_queue());
        }
        let guard = self.write_fence.read();
        if *guard {
            return Err(SqsError::non_existent_queue());
        }
        Ok(guard)
    }

    pub(crate) fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    pub(crate) fn mark_fenced(&self) {
        self.fenced.store(true, Ordering::Release);
    }

    /// Drain this resident only. Durable retirement also covers peer engines.
    pub(crate) fn drain_writers(&self) {
        self.mark_fenced();
        let mut fenced = self.write_fence.write();
        *fenced = true;
        self.waiters.notify_waiters();
        self.clear_resident();
    }

    pub fn handle_timer_event(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
    ) -> SqsResult<Option<ExpiredDlqCandidate>> {
        match self.dispatch_timer_event(queue, entry)? {
            TimerDispatchOutcome::Applied(cand) => Ok(cand.map(|c| *c)),
            TimerDispatchOutcome::Obsolete => Ok(None),
        }
    }

    pub(crate) fn dispatch_timer_event(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
    ) -> SqsResult<TimerDispatchOutcome> {
        if queue.generation != self.generation || entry.queue_generation != self.generation {
            return Ok(TimerDispatchOutcome::Obsolete);
        }
        let _write_guard = self.acquire_write_guard()?;
        let cell_idx = (entry.cell as usize) % NUM_CELLS;
        match entry.kind {
            TimerKind::CellRefill => self.handle_cell_refill(queue, entry, cell_idx),
            TimerKind::DelayPromote => self.handle_delay_promote(queue, entry, cell_idx),
            TimerKind::VisibilityExpire => self.handle_visibility_expire(queue, entry, cell_idx),
        }
    }

    fn handle_cell_refill(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
        cell_idx: usize,
    ) -> SqsResult<TimerDispatchOutcome> {
        match self.refill_cell_from_store_for_timer(queue, cell_idx, entry.timer_id)? {
            RefillTimerResult::Applied(_) => Ok(TimerDispatchOutcome::Applied(None)),
            RefillTimerResult::Obsolete => Ok(TimerDispatchOutcome::Obsolete),
        }
    }

    fn handle_delay_promote(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
        cell_idx: usize,
    ) -> SqsResult<TimerDispatchOutcome> {
        let mut shard = self.cells[cell_idx].lock();
        let Some(mut idx) = shard.msgs.get(&entry.seq).cloned() else {
            return Ok(TimerDispatchOutcome::Obsolete);
        };
        if idx.state != MsgState::Delayed
            || idx.receipt_gen != entry.receipt_gen
            || idx.visibility_timer_id != Some(entry.timer_id)
        {
            return Ok(TimerDispatchOutcome::Obsolete);
        }
        idx.state = MsgState::Ready;
        idx.visibility_timer_id = None;
        let group_clone = idx.group_id.clone();
        shard.msgs.insert(entry.seq, idx);
        enqueue_ready_in_shard(&mut shard, queue.fifo, entry.seq, group_clone.as_deref());
        self.delayed_count.fetch_sub(1, Ordering::Relaxed);
        self.ready_count.fetch_add(1, Ordering::Relaxed);
        self.waiters.notify_waiters();
        Ok(TimerDispatchOutcome::Applied(None))
    }

    fn handle_visibility_expire(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
        cell_idx: usize,
    ) -> SqsResult<TimerDispatchOutcome> {
        let _op_guard = self.msg_ops.lock(cell_idx, entry.seq);
        let is_move_claim = {
            let shard = self.cells[cell_idx].lock();
            let Some(idx) = shard.msgs.get(&entry.seq) else {
                return Ok(TimerDispatchOutcome::Obsolete);
            };
            if idx.state != MsgState::Inflight
                || idx.receipt_gen != entry.receipt_gen
                || idx.visibility_timer_id != Some(entry.timer_id)
            {
                return Ok(TimerDispatchOutcome::Obsolete);
            }
            idx.move_claim != MoveClaim::None
        };
        let Some((stored, raw)) =
            self.durable
                .get_message_raw(&self.qhash, entry.cell, entry.seq)?
        else {
            self.forget_deleted(queue, cell_idx, entry.seq, entry.receipt_gen);
            return Ok(TimerDispatchOutcome::Applied(None));
        };
        // A claim may have committed without a reply, leaving the previous timer
        // installed. Honor the durable lease before exposing or moving the message.
        if !is_move_claim
            && stored
                .execution
                .is_some_and(|a| a.receipt_gen == entry.receipt_gen)
            && stored.receipt_gen == entry.receipt_gen
            && stored.visible_at_ms > self.clock.now_ms()
        {
            return match self.publish_visibility(
                queue,
                (entry.cell, entry.seq, entry.receipt_gen),
                true,
                stored.visible_at_ms,
                false,
                false,
            ) {
                Ok(()) => Ok(TimerDispatchOutcome::Applied(None)),
                Err(err) if err.code == SqsErrorCode::MessageNotInflight => {
                    Ok(TimerDispatchOutcome::Obsolete)
                }
                Err(err) => Err(err),
            };
        }
        if !is_move_claim
            && let Some(rp) = queue.redrive_policy.as_ref()
            && stored.receive_count >= rp.max_receive_count
        {
            let mut shard = self.cells[cell_idx].lock();
            let Some(idx) = shard.msgs.get_mut(&entry.seq) else {
                return Ok(TimerDispatchOutcome::Obsolete);
            };
            if idx.state != MsgState::Inflight
                || idx.receipt_gen != entry.receipt_gen
                || idx.visibility_timer_id != Some(entry.timer_id)
            {
                return Ok(TimerDispatchOutcome::Obsolete);
            }
            // Claim exclusive DLQ-move ownership: clear the timer and advance `receipt_gen` so
            // stale receipt handles fail closed and refill skips this record until
            // `remove_after_dlq_move` (or `abort_dlq_move`) completes.
            idx.visibility_timer_id = None;
            idx.receipt_gen = idx.receipt_gen.saturating_add(1);
            let dlq_gen = idx.receipt_gen;
            self.receive_attempts
                .invalidate_message(entry.cell, entry.seq);
            return Ok(TimerDispatchOutcome::Applied(Some(Box::new(
                ExpiredDlqCandidate {
                    cell: entry.cell,
                    seq: entry.seq,
                    receipt_gen: dlq_gen,
                    record: stored,
                    raw,
                },
            ))));
        }

        let mut shard = self.cells[cell_idx].lock();
        let non_inflight = shard.non_inflight_count();
        let Some(idx) = shard.msgs.get_mut(&entry.seq) else {
            return Ok(TimerDispatchOutcome::Obsolete);
        };
        if idx.state != MsgState::Inflight
            || idx.receipt_gen != entry.receipt_gen
            || idx.visibility_timer_id != Some(entry.timer_id)
        {
            return Ok(TimerDispatchOutcome::Obsolete);
        }
        let prev_claim = std::mem::replace(&mut idx.move_claim, MoveClaim::None);
        let spill = prev_claim != MoveClaim::None && non_inflight >= self.max_resident_per_cell;
        idx.visibility_timer_id = None;
        idx.receipt_gen = idx.receipt_gen.saturating_add(1);
        if !spill {
            idx.state = MsgState::Ready;
        }
        let group_clone = idx.group_id.clone();
        if queue.fifo
            && let Some(ref g) = group_clone
            && let Some(lane) = shard.fifo_groups.get_mut(g)
        {
            lane.inflight_count = lane.inflight_count.saturating_sub(1);
        }
        if spill {
            shard.msgs.remove(&entry.seq);
            shard.record_spill(entry.seq);
        } else {
            enqueue_ready_in_shard(&mut shard, queue.fifo, entry.seq, group_clone.as_deref());
        }
        self.receive_attempts
            .invalidate_message(entry.cell, entry.seq);
        drop(shard);
        self.inflight_count.fetch_sub(1, Ordering::Relaxed);
        self.ready_count.fetch_add(1, Ordering::Relaxed);
        if prev_claim != MoveClaim::None {
            self.finish_move_claims(1);
        }
        self.waiters.notify_waiters();
        Ok(TimerDispatchOutcome::Applied(None))
    }

    /// Validate DLQ-move ownership and load the payload under the per-message operation gate
    /// (without holding any source-queue lock across the cross-queue DLQ send).
    pub fn load_dlq_payload(&self, cand: &ExpiredDlqCandidate) -> SqsResult<Option<String>> {
        let _write_guard = self.acquire_write_guard()?;
        let cell_idx = (cand.cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, cand.seq);
        {
            let shard = self.cells[cell_idx].lock();
            if shard
                .msgs
                .get(&cand.seq)
                .is_none_or(|idx| idx.receipt_gen != cand.receipt_gen)
            {
                return Ok(None);
            }
        }
        self.durable.load_payload(&cand.record.payload).map(Some)
    }

    /// Commit the guarded source delete after a successful DLQ send, then remove the runtime
    /// index and release the slab payload only if this delete won the CAS.
    pub fn remove_after_dlq_move(
        &self,
        queue: &QueueRecord,
        cand: &ExpiredDlqCandidate,
    ) -> SqsResult<()> {
        let _write_guard = self.acquire_write_guard()?;
        let cell_idx = (cand.cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, cand.seq);
        let deleted =
            self.durable
                .delete_message_if_eq(&self.qhash, cand.cell, cand.seq, &cand.raw)?;
        self.forget_deleted(queue, cell_idx, cand.seq, cand.receipt_gen);
        if deleted {
            self.durable.release_payload(&cand.record.payload);
        }
        Ok(())
    }

    /// Release the runtime DLQ-move reservation if `redrive_to_dlq` aborts before deleting the
    /// source record so `inflight_count` and FIFO group lanes do not wedge.
    pub fn abort_dlq_move(&self, queue: &QueueRecord, cand: &ExpiredDlqCandidate) {
        let Ok(_write_guard) = self.acquire_write_guard() else {
            return;
        };
        let cell_idx = (cand.cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, cand.seq);
        self.forget_deleted(queue, cell_idx, cand.seq, cand.receipt_gen);
    }
}
