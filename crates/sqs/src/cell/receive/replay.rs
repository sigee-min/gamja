//! FIFO `ReceiveRequestAttemptId` replay transitions (independent leaf; never calls coordinator or fresh).

use super::{
    InflightRelease, ReleaseTarget, ReleaseTimer, install_visibility_timer, prepare_message,
    publish_ready, release_inflight_to_ready,
};
use crate::{
    catalog::QueueRecord,
    cell::{
        MsgState, NUM_CELLS, QueueRuntime,
        attempt::AttemptRecord,
        codec::{MoveClaim, StoredMessageRecord},
    },
};
use contracts::sqs::{ReceiveMessageReq, ReceiveResponseBudget, SqsError, SqsMessage, SqsResult};

/// Atomically validate and replay an active FIFO receive attempt, resetting visibility without
/// incrementing receive counts or issuing new receipt handles. Returns `Ok(None)` if any
/// message was modified, deleted, expired, or redelivered so the caller falls through to a
/// normal receive.
pub(super) fn try_replay_attempt(
    rt: &QueueRuntime,
    queue: &QueueRecord,
    req: &ReceiveMessageReq,
    attempt_id: &str,
    attempt: &AttemptRecord,
    vis_timeout: u32,
) -> SqsResult<Option<Vec<SqsMessage>>> {
    let stripe_keys: Vec<(usize, u64)> = attempt
        .items
        .iter()
        .map(|item| (usize::from(item.cell) % NUM_CELLS, item.seq))
        .collect();
    let _op_guards = rt.msg_ops.lock_many(&stripe_keys);

    let now = rt.clock.now_ms();
    if !rt.receive_attempts.is_live(attempt_id, attempt.token, now) {
        return Ok(None);
    }

    let retention_ms = u64::from(queue.message_retention_period) * 1000;
    let mut budget = ReceiveResponseBudget::default();
    let mut prepared: Vec<(usize, StoredMessageRecord, Vec<u8>, SqsMessage)> =
        Vec::with_capacity(attempt.items.len());

    // Phase 1: Validate every message in memory and durable storage before mutating anything.
    let invalidate = || {
        rt.receive_attempts
            .remove_if_token(attempt_id, attempt.token);
        Ok(None)
    };
    for item in &attempt.items {
        let cell_idx = usize::from(item.cell) % NUM_CELLS;
        let still_unmodified = rt.cells[cell_idx]
            .lock()
            .msgs
            .get(&item.seq)
            .is_some_and(|idx| {
                idx.state == MsgState::Inflight
                    && idx.move_claim == MoveClaim::None
                    && idx.receipt_gen == item.receipt_gen
                    && idx.visibility_timer_id == Some(item.visibility_timer_id)
                    && idx.visible_at_ms == item.visible_at_ms
                    && idx.visible_at_ms > now
            });
        if !still_unmodified {
            return invalidate();
        }
        let Some((stored, raw)) = rt.durable.get_message_raw(&rt.qhash, item.cell, item.seq)?
        else {
            return invalidate();
        };
        if stored.message_id != item.message_id
            || stored.receipt_gen != item.receipt_gen
            || stored.receive_count != item.receive_count
            || stored.visible_at_ms != item.visible_at_ms
            || stored.visible_at_ms <= now
            || stored.sent_ts_ms.saturating_add(retention_ms) <= now
            || stored.move_claim != MoveClaim::None
        {
            return invalidate();
        }
        let candidate = prepare_message(
            rt,
            (item.cell, item.seq, item.receipt_gen),
            &stored,
            queue.fifo,
            req,
            &mut budget,
        )?;
        prepared.push((cell_idx, stored, raw, candidate));
    }

    // Phase 2: Reset visibility durably and swap runtime timers (or release on timeout=0).
    let new_deadline = now.saturating_add(u64::from(vis_timeout) * 1000);
    let mut out = Vec::with_capacity(prepared.len());
    let mut committed_any = false;
    let mut released = 0usize;
    let mut timer_updates = Vec::with_capacity(prepared.len());

    for (i, (cell_idx, mut stored, raw, candidate)) in prepared.into_iter().enumerate() {
        let item = &attempt.items[i];
        stored.visible_at_ms = new_deadline;
        if vis_timeout == 0 {
            stored.receipt_gen = item.receipt_gen.saturating_add(1);
        }
        match rt.durable.update_message_if_eq(&rt.qhash, &stored, &raw) {
            Ok(true) => committed_any = true,
            Ok(false) => {
                rt.receive_attempts
                    .remove_if_token(attempt_id, attempt.token);
                if !committed_any {
                    return Ok(None);
                }
                return Err(SqsError::internal(
                    "ReceiveMessage replay lost guarded commit to concurrent record rewrite",
                ));
            }
            Err(err) => {
                if committed_any {
                    rt.receive_attempts
                        .remove_if_token(attempt_id, attempt.token);
                }
                return Err(err);
            }
        }
        let mut shard = rt.cells[cell_idx].lock();
        if vis_timeout == 0 {
            if release_inflight_to_ready(
                rt,
                &mut shard,
                queue.fifo,
                item.seq,
                InflightRelease {
                    deadline: Some(new_deadline),
                    receipt_gen: Some(stored.receipt_gen),
                    target: ReleaseTarget::ReadyQueue,
                    timer: ReleaseTimer::Cancel,
                },
            )
            .is_some()
            {
                released += 1;
            }
        } else if let Some(idx) = shard.msgs.get_mut(&item.seq) {
            let tid = install_visibility_timer(rt, idx, (item.cell, item.seq), new_deadline);
            timer_updates.push((tid, new_deadline));
        }
        out.push(candidate);
    }
    if vis_timeout == 0 {
        rt.receive_attempts
            .remove_if_token(attempt_id, attempt.token);
        publish_ready(rt, released, 0);
    } else {
        rt.wheel_wake.notify_one();
        rt.receive_attempts
            .update_replay(attempt_id, attempt.token, &timer_updates);
    }
    Ok(Some(out))
}
