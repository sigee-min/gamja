//! Fresh SQS delivery and move-claim state transitions (independent leaf; never calls coordinator or replay).

use super::{
    ack, drop_missing_inflight, encode_receipt_handle, install_visibility_timer, prepare_message,
    publish_ready, release_inflight_to_ready, requeue_uncommitted,
};
use crate::{
    catalog::QueueRecord,
    cell::{
        CellShard, MsgState, NUM_CELLS, QueueRuntime, TentativePopGuard,
        attempt::AttemptItem,
        codec::MoveClaim,
        refill::{is_due, recharge, spill_is_delayed, uncharge},
    },
};
use contracts::sqs::{ReceiveMessageReq, ReceiveResponseBudget, SqsError, SqsMessage, SqsResult};
use std::sync::atomic::Ordering;

fn account_popped(rt: &QueueRuntime, shard: &mut CellShard, count: usize, moving: bool) {
    if count == 0 {
        return;
    }
    shard.tentative_pop_count = shard.tentative_pop_count.saturating_add(count);
    rt.ready_count.fetch_sub(count, Ordering::Relaxed);
    rt.inflight_count.fetch_add(count, Ordering::Relaxed);
    if moving {
        rt.move_claim_count.fetch_add(count, Ordering::SeqCst);
    }
}

/// Requeue after a failed claim. An exact claim of a delayed record that returns to spill takes
/// its delayed charge back. A caller holding the message's op gate keeps it across this call: the
/// requeue wakes receivers, and one that deleted the message would make it look spilled.
fn requeue_claim(
    rt: &QueueRuntime,
    cell_idx: usize,
    selection: (bool, bool),
    items: &[(u64, u64, Option<String>)],
    reservation: &mut TentativePopGuard<'_>,
    delayed_seq: Option<u64>,
) -> SqsResult<()> {
    requeue_uncommitted(rt, cell_idx, selection, items, reservation);
    if let Some(seq) = delayed_seq
        && !rt.cells[cell_idx].lock().msgs.contains_key(&seq)
    {
        recharge(&rt.ready_count, &rt.delayed_count)?;
    }
    Ok(())
}

pub(super) struct FreshReceivePlan<'a> {
    pub(super) exact: Option<((u16, u64), &'a str)>,
    pub(super) move_claim: MoveClaim,
    pub(super) max: usize,
    pub(super) vis_timeout: u32,
    pub(super) record_attempt: bool,
}

pub(super) fn receive_fresh(
    rt: &QueueRuntime,
    queue: &QueueRecord,
    req: &ReceiveMessageReq,
    plan: FreshReceivePlan<'_>,
) -> SqsResult<(u64, Vec<SqsMessage>, Vec<AttemptItem>)> {
    let moving = plan.move_claim != MoveClaim::None;
    let now = rt.clock.now_ms();
    let retention_ms = u64::from(queue.message_retention_period) * 1000;
    let vis_deadline = now.saturating_add(u64::from(plan.vis_timeout) * 1000);
    let start_cell = plan.exact.map_or_else(
        || rt.rr_cell.fetch_add(1, Ordering::Relaxed) % NUM_CELLS,
        |((cell, _), _)| usize::from(cell),
    );
    let selection = (queue.fifo, plan.exact.is_some());
    let mut out = Vec::with_capacity(plan.max);
    let mut delivered = if plan.record_attempt {
        Vec::with_capacity(plan.max)
    } else {
        Vec::new()
    };
    let mut budget = ReceiveResponseBudget::default();

    for offset in 0..if plan.exact.is_some() { 1 } else { NUM_CELLS } {
        if out.len() >= plan.max {
            break;
        }
        let cell_idx = (start_cell + offset) % NUM_CELLS;
        // Set when an exact claim selects a record that spills as delayed.
        let mut delayed_seq = None;
        macro_rules! abort_cell {
            ($rest:expr, $res:expr, $err:expr) => {{
                let mut res = $res;
                requeue_claim(rt, cell_idx, selection, $rest, &mut res, delayed_seq)?;
                return if out.is_empty() {
                    Err($err)
                } else {
                    Ok((now, out, delivered))
                };
            }};
        }
        // Exact selection can reach spilled records behind unrelated resident entries.
        let _refill_gate = plan.exact.map(|_| rt.refill_gates[cell_idx].lock());
        let exact_gate = plan
            .exact
            .map(|((cell, seq), _)| rt.msg_ops.lock(usize::from(cell), seq));
        let selected = if let Some(((cell, seq), id)) = plan.exact {
            let Some((stored, _)) = rt.durable.get_message_raw(&rt.qhash, cell, seq)? else {
                return Ok((now, out, delivered));
            };
            if stored.message_id != id || stored.visible_at_ms > now {
                return Ok((now, out, delivered));
            }
            Some(stored)
        } else {
            None
        };
        let (mut popped, needs_refill) = {
            let mut shard = rt.cells[cell_idx].lock();
            let items = if let Some(stored) = selected.as_ref() {
                let delayed = spill_is_delayed(&stored.into(), rt.recovered_at_ms);
                delayed_seq = delayed.then_some(stored.seq);
                let spilled = !shard.msgs.contains_key(&stored.seq);
                let items = ack::pop_exact_standard(&mut shard, stored, plan.move_claim);
                if spilled && delayed {
                    if let Err(err) = uncharge(&rt.delayed_count) {
                        shard.msgs.remove(&stored.seq);
                        return Err(err);
                    }
                    rt.ready_count.fetch_add(1, Ordering::Relaxed);
                }
                items
            } else {
                ack::pop_from_shard(
                    &mut shard,
                    queue.fifo,
                    plan.max - out.len(),
                    plan.move_claim,
                )
            };
            account_popped(rt, &mut shard, items.len(), moving);
            let can_refill = shard.non_inflight_count() < rt.max_resident_per_cell
                || shard.msgs.values().any(|m| m.state == MsgState::Delayed);
            let need = plan.exact.is_none()
                && items.len() < (plan.max - out.len())
                && can_refill
                && (shard.spill_cursor_seq.is_some() || shard.has_due_delayed_retry(now));
            (items, need)
        };
        drop(exact_gate);
        let mut reservation = TentativePopGuard::new(rt, cell_idx, popped.len());
        let mut refill = needs_refill;
        // A gated group leaves the resident set, so one more pass can reach another of the cell.
        for _ in 0..2 {
            if refill {
                if let Err(err) = rt.refill_cell_from_store(queue, cell_idx) {
                    abort_cell!(&popped, reservation, err);
                }
                let mut shard = rt.cells[cell_idx].lock();
                let more = ack::pop_from_shard(
                    &mut shard,
                    queue.fifo,
                    plan.max - out.len() - popped.len(),
                    plan.move_claim,
                );
                if !more.is_empty() {
                    account_popped(rt, &mut shard, more.len(), moving);
                    reservation.add(more.len());
                    popped.extend(more);
                }
            }
            if !queue.fifo || popped.is_empty() {
                break;
            }
            refill = match rt.gate_fifo_predecessors(cell_idx, &mut popped, &mut reservation) {
                Ok(gated) => gated,
                Err(err) => {
                    abort_cell!(&popped, reservation, err);
                }
            };
            if !refill {
                break;
            }
        }
        for (idx_pos, (seq, receipt_gen, _)) in popped.iter().cloned().enumerate() {
            let op_guard = rt.msg_ops.lock(cell_idx, seq);
            // Confirm the popped entry was not deleted before we entered the op gate
            // (possible only for a prior VisibilityTimeout=0 receipt sharing `receipt_gen`).
            {
                let mut shard = rt.cells[cell_idx].lock();
                let still_ours = shard.msgs.get(&seq).is_some_and(|idx| {
                    idx.state == MsgState::Inflight
                        && idx.receipt_gen == receipt_gen
                        && idx.visibility_timer_id.is_none()
                });
                if !still_ours {
                    reservation.release_in_shard(&mut shard, 1);
                    continue;
                }
            }
            // Pre-commit failures release remaining tentative pops.
            let stored = match rt.durable.get_message_raw(&rt.qhash, cell_idx as u16, seq) {
                Ok(stored) => stored,
                Err(err) => {
                    abort_cell!(&popped[idx_pos..], reservation, err);
                }
            };
            let Some((mut stored, raw)) = stored else {
                drop_missing_inflight(rt, cell_idx, queue.fifo, seq, &mut reservation);
                continue;
            };
            if plan.exact.is_some_and(|(_, id)| stored.message_id != id)
                || (moving
                    && (stored.is_active_inflight(now)
                        || !is_due(queue.fifo, &(&stored).into(), now)))
            {
                requeue_claim(
                    rt,
                    cell_idx,
                    selection,
                    &popped[idx_pos..],
                    &mut reservation,
                    delayed_seq,
                )?;
                return Ok((now, out, delivered));
            }
            if stored.sent_ts_ms.saturating_add(retention_ms) <= now {
                let deleted =
                    match rt
                        .durable
                        .delete_message_if_eq(&rt.qhash, cell_idx as u16, seq, &raw)
                    {
                        Ok(deleted) => deleted,
                        Err(err) => {
                            // Preserve retry state without releasing the slab payload.
                            abort_cell!(&popped[idx_pos..], reservation, err);
                        }
                    };
                if deleted {
                    rt.durable.release_payload(&stored.payload);
                }
                drop_missing_inflight(rt, cell_idx, queue.fifo, seq, &mut reservation);
                continue;
            }
            if !moving {
                stored.receive_count = stored.receive_count.saturating_add(1);
                if stored.first_receive_ts_ms.is_none() {
                    stored.first_receive_ts_ms = Some(now);
                }
                stored.last_receive_ts_ms = Some(now);
            }
            let prospective_gen = if moving || plan.vis_timeout == 0 {
                receipt_gen.saturating_add(1)
            } else {
                receipt_gen
            };
            stored.visible_at_ms = vis_deadline;
            stored.receipt_gen = prospective_gen;
            stored.move_claim = if moving && plan.vis_timeout > 0 {
                plan.move_claim
            } else {
                MoveClaim::None
            };

            // Admit the response before advancing the durable receive count.
            let mut candidate = match prepare_message(
                rt,
                (cell_idx as u16, seq, prospective_gen),
                &stored,
                queue.fifo,
                req,
                &mut budget,
            ) {
                Ok(c) => c,
                Err(err) => {
                    abort_cell!(&popped[idx_pos..], reservation, err);
                }
            };
            let err = match rt.durable.update_message_if_eq(&rt.qhash, &stored, &raw) {
                Ok(true) => None,
                Ok(false) => {
                    // Record disappeared or changed beneath us (e.g. external writer);
                    // never resurrect a deleted record.
                    match rt.durable.get_message_raw(&rt.qhash, cell_idx as u16, seq) {
                        Ok(None) => {
                            drop_missing_inflight(rt, cell_idx, queue.fifo, seq, &mut reservation);
                            continue;
                        }
                        Ok(Some(_)) => Some(SqsError::internal(
                            "ReceiveMessage lost guarded commit to concurrent record rewrite",
                        )),
                        Err(err) => Some(err),
                    }
                }
                Err(err) => Some(err),
            };
            if let Some(err) = err {
                abort_cell!(&popped[idx_pos..], reservation, err);
            }

            // Durable commit point: publish the receive to the runtime (timer or Ready lane).
            let mut recorded_tid = None;
            let mut released_gen = None;
            {
                let mut shard = rt.cells[cell_idx].lock();
                if plan.move_claim == MoveClaim::Internal {
                    if let Some(idx) = shard.msgs.get_mut(&seq) {
                        idx.receipt_gen = prospective_gen;
                        idx.visible_at_ms = vis_deadline;
                    }
                } else if plan.vis_timeout == 0 {
                    released_gen = release_inflight_to_ready(
                        rt,
                        &mut shard,
                        queue.fifo,
                        seq,
                        vis_deadline,
                        None,
                    );
                } else if let Some(idx) = shard.msgs.get_mut(&seq) {
                    idx.receipt_gen = prospective_gen;
                    recorded_tid = Some(install_visibility_timer(
                        rt,
                        idx,
                        (cell_idx as u16, seq),
                        vis_deadline,
                    ));
                }
                reservation.release_in_shard(&mut shard, 1);
            }
            if plan.move_claim != MoveClaim::Internal {
                if plan.vis_timeout == 0 {
                    publish_ready(rt, 1, 0);
                    if let Some(g) = released_gen
                        && g != prospective_gen
                    {
                        candidate.receipt_handle =
                            encode_receipt_handle(&rt.pk, cell_idx as u16, seq, g);
                    }
                } else {
                    rt.wheel_wake.notify_one();
                    if plan.record_attempt
                        && let Some(tid) = recorded_tid
                    {
                        delivered.push(AttemptItem {
                            cell: cell_idx as u16,
                            seq,
                            receipt_gen: prospective_gen,
                            receive_count: stored.receive_count,
                            visibility_timer_id: tid,
                            visible_at_ms: vis_deadline,
                            message_id: stored.message_id.clone(),
                        });
                    }
                }
            }

            drop(op_guard);
            out.push(candidate);
        }
    }
    Ok((now, out, delivered))
}
