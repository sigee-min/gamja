//! ReceiveMessage coordinator and shared message, timer, and recovery primitives.

mod ack;
mod fresh;
mod replay;

use super::{
    CellShard, MsgIndex, MsgState, QueueRuntime, TentativePopGuard,
    attempt::validate_receive_request_attempt_id,
    codec::{MoveClaim, StoredMessageRecord},
    enqueue_ready_in_shard,
    peek::{build_system_attributes, filter_requested_attrs, filter_requested_msg_attrs},
    wheel::TimerKind,
};
use crate::catalog::QueueRecord;
use contracts::sqs::{
    ClaimMessageByCursorReq, ReceiveMessageReq, ReceiveResponseBudget, SqsError, SqsMessage,
    SqsResult,
};
use std::sync::atomic::Ordering;

impl QueueRuntime {
    /// Pop up to `max_messages` ready messages immediately across sharded cells.
    pub fn try_receive(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.receive(queue, req, MoveClaim::None, None)
    }

    /// Both redrive APIs use the receive authority; external cursor claims keep a lease timer.
    pub(crate) fn receive_for_move(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
        exact: Option<&ClaimMessageByCursorReq>,
    ) -> SqsResult<Vec<SqsMessage>> {
        let claim = if exact.is_some() {
            MoveClaim::ExternalExact
        } else {
            MoveClaim::Internal
        };
        self.receive(queue, req, claim, exact)
    }

    fn receive(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
        move_claim: MoveClaim,
        cursor_req: Option<&ClaimMessageByCursorReq>,
    ) -> SqsResult<Vec<SqsMessage>> {
        let _write_guard = self.acquire_write_guard()?;
        let exact = match cursor_req {
            Some(_) if queue.fifo => {
                return Err(SqsError::invalid_param(
                    "Cursor moves require a Standard queue",
                ));
            }
            Some(c) => Some((
                super::peek::decode_peek_cursor(&c.cursor)?,
                c.message_id.as_str(),
            )),
            None => None,
        };
        let max = if exact.is_some() {
            1
        } else {
            let count = req.max_number_of_messages.unwrap_or(1);
            if !(1..=10).contains(&count) {
                return Err(SqsError::invalid_param(
                    "MaxNumberOfMessages must be 1..=10",
                ));
            }
            count as usize
        };
        let vis_timeout = req.visibility_timeout.unwrap_or(queue.visibility_timeout);
        if vis_timeout > contracts::sqs::MAX_VISIBILITY_TIMEOUT_SECS {
            return Err(SqsError::invalid_param(
                "VisibilityTimeout must be 0..=43200",
            ));
        }

        let attempt_id = (move_claim == MoveClaim::None)
            .then_some(req.receive_request_attempt_id.as_deref())
            .flatten();
        let _attempt_guard = if let Some(id) = attempt_id {
            validate_receive_request_attempt_id(queue.fifo, id)?;
            let guard = self.attempt_gates.lock_key(id);
            if let Some(existing) = self.receive_attempts.get(id, self.clock.now_ms())
                && let Some(replayed) =
                    replay::try_replay_attempt(self, queue, req, id, &existing, vis_timeout)?
            {
                return Ok(replayed);
            }
            Some(guard)
        } else {
            None
        };
        let record_attempt = attempt_id.is_some() && vis_timeout > 0;
        let (now, out, delivered) = fresh::receive_fresh(
            self,
            queue,
            req,
            fresh::FreshReceivePlan {
                exact,
                move_claim,
                max,
                vis_timeout,
                record_attempt,
            },
        )?;
        if let Some(id) = attempt_id
            && !delivered.is_empty()
            && delivered.len() == out.len()
        {
            self.receive_attempts.record(id, now, delivered);
        }
        Ok(out)
    }
}

// --- Shared message, timer, and recovery primitives (called by `fresh` and `replay`) ---

fn prepare_message(
    rt: &QueueRuntime,
    (cell, seq, receipt_gen): (u16, u64, u64),
    stored: &StoredMessageRecord,
    fifo: bool,
    req: &ReceiveMessageReq,
    budget: &mut ReceiveResponseBudget,
) -> SqsResult<SqsMessage> {
    let body = rt.durable.load_payload(&stored.payload)?;
    let mut attrs = build_system_attributes(stored, fifo);
    filter_requested_attrs(&mut attrs, req);
    let mut msg_attrs = stored.message_attributes.clone();
    filter_requested_msg_attrs(&mut msg_attrs, &req.message_attribute_names);
    let candidate = SqsMessage {
        execution: stored.execution,
        message_id: stored.message_id.clone(),
        receipt_handle: encode_receipt_handle(&rt.pk, cell, seq, receipt_gen),
        md5_of_body: stored.md5_of_body.clone(),
        body,
        attributes: attrs,
        md5_of_message_attributes: stored.md5_of_attributes.clone(),
        message_attributes: msg_attrs,
    };
    if budget
        .try_admit(&candidate)
        .map_err(SqsError::from_model_error)?
    {
        Ok(candidate)
    } else {
        Err(SqsError::over_limit(
            "SQS message exceeds ReceiveMessage RPC response memory/wire budget",
        ))
    }
}

fn encode_receipt_handle(pk: &str, cell: u16, seq: u64, receipt_gen: u64) -> String {
    format!(
        "{}:{}:{}:{}",
        model::hex::encode(pk.as_bytes()),
        cell,
        seq,
        receipt_gen
    )
}

pub(in crate::cell) fn install_visibility_timer(
    rt: &QueueRuntime,
    idx: &mut MsgIndex,
    (cell, seq): (u16, u64),
    deadline: u64,
) -> u64 {
    let mut wheel = rt.wheel.lock();
    let tid = wheel.schedule(
        deadline,
        rt.timer_spec(cell, seq, idx.receipt_gen, TimerKind::VisibilityExpire),
    );
    if let Some(old) = idx.visibility_timer_id.replace(tid) {
        wheel.cancel(old);
    }
    idx.visible_at_ms = deadline;
    tid
}

#[derive(Clone, Copy)]
pub(in crate::cell) enum ReleaseTarget {
    ReadyQueue,
    Spill,
}

#[derive(Clone, Copy)]
pub(in crate::cell) enum ReleaseTimer {
    Fired,
    Cancel,
}

#[derive(Clone, Copy)]
pub(in crate::cell) struct InflightRelease {
    pub(in crate::cell) deadline: Option<u64>,
    pub(in crate::cell) receipt_gen: Option<u64>,
    pub(in crate::cell) target: ReleaseTarget,
    pub(in crate::cell) timer: ReleaseTimer,
}

pub(in crate::cell) fn release_inflight_to_ready(
    rt: &QueueRuntime,
    shard: &mut CellShard,
    fifo: bool,
    seq: u64,
    release: InflightRelease,
) -> Option<(u64, bool)> {
    let idx = shard.msgs.get_mut(&seq)?;
    let old_timer = idx.visibility_timer_id.take();
    let was_claim = std::mem::replace(&mut idx.move_claim, MoveClaim::None) != MoveClaim::None;
    if let Some(d) = release.deadline {
        idx.visible_at_ms = d;
    }
    let receipt_gen = release
        .receipt_gen
        .unwrap_or_else(|| idx.receipt_gen.saturating_add(1));
    idx.receipt_gen = receipt_gen;
    idx.state = MsgState::Ready;
    let group_id = idx.group_id.clone();
    shard.release_fifo_inflight(fifo, group_id.as_deref());
    match release.target {
        ReleaseTarget::Spill => {
            shard.msgs.remove(&seq);
            shard.record_spill(seq);
        }
        ReleaseTarget::ReadyQueue => {
            enqueue_ready_in_shard(shard, fifo, seq, group_id.as_deref());
        }
    }
    if matches!(release.timer, ReleaseTimer::Cancel)
        && let Some(tid) = old_timer
    {
        rt.wheel.lock().cancel(tid);
    }
    Some((receipt_gen, was_claim))
}

pub(in crate::cell) fn publish_ready(rt: &QueueRuntime, count: usize, claims: usize) {
    if count > 0 {
        rt.inflight_count.fetch_sub(count, Ordering::Relaxed);
        rt.ready_count.fetch_add(count, Ordering::Relaxed);
        rt.finish_move_claims(claims);
        rt.waiters.notify_waiters();
    }
}

fn drop_missing_inflight(
    rt: &QueueRuntime,
    cell_idx: usize,
    fifo: bool,
    seq: u64,
    reservation: &mut TentativePopGuard<'_>,
) {
    let (existed, was_claim, notify_fifo) = {
        let mut shard = rt.cells[cell_idx].lock();
        let removed = shard.msgs.remove(&seq);
        let was_claim = removed
            .as_ref()
            .is_some_and(|i| i.move_claim != MoveClaim::None);
        let notify = removed
            .as_ref()
            .is_some_and(|i| shard.release_fifo_inflight(fifo, i.group_id.as_deref()));
        reservation.release_in_shard(&mut shard, 1);
        (removed.is_some(), was_claim, notify)
    };
    if existed {
        rt.inflight_count.fetch_sub(1, Ordering::Relaxed);
    }
    if was_claim {
        rt.finish_move_claims(1);
    }
    if notify_fifo || was_claim {
        rt.waiters.notify_waiters();
    }
}

fn requeue_uncommitted(
    rt: &QueueRuntime,
    cell_idx: usize,
    (fifo, exact): (bool, bool),
    items: &[(u64, u64, Option<String>)],
    reservation: &mut TentativePopGuard<'_>,
) {
    if items.is_empty() {
        return;
    }
    let mut restored = 0usize;
    let mut restored_claims = 0usize;
    {
        let mut shard = rt.cells[cell_idx].lock();
        reservation.release_all_in_shard(&mut shard);
        for (seq, _, group_id) in items.iter().rev() {
            if exact {
                let (spilled, was_claim) =
                    ack::spill_failed_exact(&mut shard, *seq, rt.max_resident_per_cell);
                if spilled {
                    restored += 1;
                    restored_claims += usize::from(was_claim);
                    continue;
                }
            }
            if let Some(idx) = shard.msgs.get_mut(seq)
                && idx.state == MsgState::Inflight
            {
                idx.state = MsgState::Ready;
                if std::mem::replace(&mut idx.move_claim, MoveClaim::None) != MoveClaim::None {
                    restored_claims += 1;
                }
                if fifo && let Some(g) = group_id {
                    let is_new = !shard.fifo_groups.contains_key(g);
                    let lane = shard.fifo_groups.entry(g.clone()).or_default();
                    lane.inflight_count = lane.inflight_count.saturating_sub(1);
                    lane.ready.push_front(*seq);
                    if is_new {
                        shard.fifo_group_order.push_front(g.clone());
                    }
                } else {
                    shard.standard_ready.push_front(*seq);
                }
                restored += 1;
            }
        }
    }
    publish_ready(rt, restored, restored_claims);
}
