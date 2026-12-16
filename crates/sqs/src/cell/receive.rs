//! ReceiveMessage, DeleteMessage, and ChangeMessageVisibility operations over sharded queue cells.

mod ack;

use super::{
    MsgState, NUM_CELLS, QueueRuntime, TentativePopGuard,
    attempt::{AttemptItem, AttemptRecord, validate_receive_request_attempt_id},
    codec::{MoveClaim, StoredMessageRecord},
    enqueue_ready_in_shard,
    peek::{build_system_attributes, filter_requested_attrs, filter_requested_msg_attrs},
    wheel::{TimerKind, TimerSpec},
};
use crate::catalog::QueueRecord;
use contracts::sqs::{
    ClaimMessageByCursorReq, ReceiveMessageReq, ReceiveResponseBudget, SqsError, SqsMessage,
    SqsResult,
};
use std::sync::atomic::Ordering;

#[derive(Clone, Copy)]
enum ReceiveKind<'a> {
    Delivery,
    Move(Option<&'a ClaimMessageByCursorReq>),
}

impl QueueRuntime {
    /// Pop up to `max_messages` ready messages immediately across sharded cells.
    pub fn try_receive(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.receive(queue, req, ReceiveKind::Delivery)
    }

    /// Both redrive APIs use the receive authority; external cursor claims keep a lease timer.
    pub(crate) fn receive_for_move(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
        exact: Option<&ClaimMessageByCursorReq>,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.receive(queue, req, ReceiveKind::Move(exact))
    }

    fn receive(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
        kind: ReceiveKind<'_>,
    ) -> SqsResult<Vec<SqsMessage>> {
        let _write_guard = self.acquire_write_guard()?;
        let move_claim = match kind {
            ReceiveKind::Delivery => MoveClaim::None,
            ReceiveKind::Move(None) => MoveClaim::Internal,
            ReceiveKind::Move(Some(_)) => MoveClaim::ExternalExact,
        };
        let exact = match kind {
            ReceiveKind::Move(Some(req)) => {
                if queue.fifo {
                    return Err(SqsError::invalid_param(
                        "Cursor moves require a Standard queue",
                    ));
                }
                Some((
                    super::peek::decode_peek_cursor(&req.cursor)?,
                    req.message_id.as_str(),
                ))
            }
            _ => None,
        };
        let max = if exact.is_some() {
            1
        } else {
            req.max_number_of_messages.unwrap_or(1).clamp(1, 10) as usize
        };
        let vis_timeout = req.visibility_timeout.unwrap_or(queue.visibility_timeout);
        if vis_timeout > contracts::sqs::MAX_VISIBILITY_TIMEOUT_SECS {
            return Err(SqsError::invalid_param(
                "VisibilityTimeout must be 0..=43200",
            ));
        }

        let attempt_id = match kind {
            ReceiveKind::Delivery => req.receive_request_attempt_id.as_deref(),
            ReceiveKind::Move(_) => None,
        };
        if let Some(id) = attempt_id {
            validate_receive_request_attempt_id(queue.fifo, id)?;
            let _attempt_guard = self.attempt_gates.lock(id);
            if let Some(existing) = self.receive_attempts.get(id, self.clock.now_ms())
                && let Some(replayed) =
                    self.try_replay_attempt(queue, req, id, &existing, vis_timeout)?
            {
                return Ok(replayed);
            }
            let mut delivered = (vis_timeout > 0).then(|| Vec::with_capacity(max));
            let (now, out) = self.receive_fresh(
                queue,
                req,
                exact,
                move_claim,
                max,
                vis_timeout,
                &mut delivered,
            )?;
            if let Some(items) = delivered
                && !items.is_empty()
                && items.len() == out.len()
            {
                self.receive_attempts.record(id, now, items);
            }
            return Ok(out);
        }

        let mut no_attempt = None;
        let (_, out) = self.receive_fresh(
            queue,
            req,
            exact,
            move_claim,
            max,
            vis_timeout,
            &mut no_attempt,
        )?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn receive_fresh(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
        exact: Option<((u16, u64), &str)>,
        move_claim: MoveClaim,
        max: usize,
        vis_timeout: u32,
        delivered: &mut Option<Vec<AttemptItem>>,
    ) -> SqsResult<(u64, Vec<SqsMessage>)> {
        let moving = move_claim != MoveClaim::None;
        let now = self.clock.now_ms();
        let retention_ms = u64::from(queue.message_retention_period) * 1000;
        let vis_deadline = now.saturating_add(u64::from(vis_timeout) * 1000);
        let start_cell = exact.map_or_else(
            || self.rr_cell.fetch_add(1, Ordering::Relaxed) % NUM_CELLS,
            |((cell, _), _)| usize::from(cell),
        );
        let mut out = Vec::with_capacity(max);
        let mut budget = ReceiveResponseBudget::default();

        for offset in 0..if exact.is_some() { 1 } else { NUM_CELLS } {
            if out.len() >= max {
                break;
            }
            let cell_idx = (start_cell + offset) % NUM_CELLS;
            // Exact selection can reach spilled records behind unrelated resident entries.
            let exact_gate =
                exact.map(|((cell, seq), _)| self.msg_ops.lock(usize::from(cell), seq));
            let selected = if let Some(((cell, seq), id)) = exact {
                let Some((stored, _)) = self.durable.get_message_raw(&self.qhash, cell, seq)?
                else {
                    return Ok((now, out));
                };
                if stored.message_id != id || stored.visible_at_ms > now {
                    return Ok((now, out));
                }
                Some(stored)
            } else {
                None
            };
            let (mut popped, needs_refill) = {
                let mut shard = self.cells[cell_idx].lock();
                let items = if let Some(stored) = selected.as_ref() {
                    ack::pop_exact_standard(&mut shard, stored, move_claim)
                } else {
                    ack::pop_from_shard(&mut shard, queue.fifo, max - out.len(), move_claim)
                };
                if !items.is_empty() {
                    shard.tentative_pop_count =
                        shard.tentative_pop_count.saturating_add(items.len());
                    self.ready_count.fetch_sub(items.len(), Ordering::Relaxed);
                    self.inflight_count
                        .fetch_add(items.len(), Ordering::Relaxed);
                    if moving {
                        self.move_claim_count
                            .fetch_add(items.len(), Ordering::SeqCst);
                    }
                }
                let can_refill = shard.non_inflight_count() < self.max_resident_per_cell
                    || shard.msgs.values().any(|m| m.state == MsgState::Delayed);
                let need = exact.is_none()
                    && items.len() < (max - out.len())
                    && can_refill
                    && (shard.spill_cursor_seq.is_some() || shard.has_due_delayed_retry(now));
                (items, need)
            };
            drop(exact_gate);
            let mut reservation = TentativePopGuard::new(self, cell_idx, popped.len());
            if needs_refill {
                if let Err(err) = self.refill_cell_from_store(queue, cell_idx) {
                    return self
                        .abort_uncommitted(
                            cell_idx,
                            (queue.fifo, exact.is_some()),
                            &popped,
                            reservation,
                            out,
                            err,
                        )
                        .map(|msgs| (now, msgs));
                }
                let mut shard = self.cells[cell_idx].lock();
                let more = ack::pop_from_shard(
                    &mut shard,
                    queue.fifo,
                    max - out.len() - popped.len(),
                    move_claim,
                );
                if !more.is_empty() {
                    shard.tentative_pop_count =
                        shard.tentative_pop_count.saturating_add(more.len());
                    reservation.add(more.len());
                    self.ready_count.fetch_sub(more.len(), Ordering::Relaxed);
                    self.inflight_count.fetch_add(more.len(), Ordering::Relaxed);
                    if moving {
                        self.move_claim_count
                            .fetch_add(more.len(), Ordering::SeqCst);
                    }
                    popped.extend(more);
                }
            }
            if queue.fifo
                && !popped.is_empty()
                && let Err(err) =
                    self.gate_fifo_predecessors(cell_idx, &mut popped, &mut reservation)
            {
                return self
                    .abort_uncommitted(
                        cell_idx,
                        (queue.fifo, exact.is_some()),
                        &popped,
                        reservation,
                        out,
                        err,
                    )
                    .map(|msgs| (now, msgs));
            }
            for (idx_pos, (seq, mut receipt_gen, group_id)) in popped.iter().cloned().enumerate() {
                let op_guard = self.msg_ops.lock(cell_idx, seq);
                // Confirm the popped entry was not deleted before we entered the op gate
                // (possible only for a prior VisibilityTimeout=0 receipt sharing `receipt_gen`).
                {
                    let mut shard = self.cells[cell_idx].lock();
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
                let stored = match self
                    .durable
                    .get_message_raw(&self.qhash, cell_idx as u16, seq)
                {
                    Ok(stored) => stored,
                    Err(err) => {
                        drop(op_guard);
                        let rest = &popped[idx_pos..];
                        return self
                            .abort_uncommitted(
                                cell_idx,
                                (queue.fifo, exact.is_some()),
                                rest,
                                reservation,
                                out,
                                err,
                            )
                            .map(|msgs| (now, msgs));
                    }
                };
                let Some((mut stored, raw)) = stored else {
                    self.drop_missing_inflight(
                        cell_idx,
                        queue.fifo,
                        seq,
                        group_id.as_deref(),
                        &mut reservation,
                    );
                    continue;
                };
                if exact.is_some_and(|(_, id)| stored.message_id != id)
                    || (moving && stored.visible_at_ms > now)
                {
                    drop(op_guard);
                    self.requeue_uncommitted(
                        cell_idx,
                        (queue.fifo, exact.is_some()),
                        &popped[idx_pos..],
                        &mut reservation,
                    );
                    return Ok((now, out));
                }
                if stored.sent_ts_ms.saturating_add(retention_ms) <= now {
                    let deleted = match self.durable.delete_message_if_eq(
                        &self.qhash,
                        cell_idx as u16,
                        seq,
                        &raw,
                    ) {
                        Ok(deleted) => deleted,
                        Err(err) => {
                            // Preserve retry state without releasing the slab payload.
                            drop(op_guard);
                            let rest = &popped[idx_pos..];
                            return self
                                .abort_uncommitted(
                                    cell_idx,
                                    (queue.fifo, exact.is_some()),
                                    rest,
                                    reservation,
                                    out,
                                    err,
                                )
                                .map(|msgs| (now, msgs));
                        }
                    };
                    if deleted {
                        self.durable.release_payload(&stored.payload);
                    }
                    self.drop_missing_inflight(
                        cell_idx,
                        queue.fifo,
                        seq,
                        group_id.as_deref(),
                        &mut reservation,
                    );
                    continue;
                }
                let body = match self.durable.load_payload(&stored.payload) {
                    Ok(body) => body,
                    Err(err) => {
                        drop(op_guard);
                        let rest = &popped[idx_pos..];
                        return self
                            .abort_uncommitted(
                                cell_idx,
                                (queue.fifo, exact.is_some()),
                                rest,
                                reservation,
                                out,
                                err,
                            )
                            .map(|msgs| (now, msgs));
                    }
                };
                if !moving {
                    stored.receive_count = stored.receive_count.saturating_add(1);
                    if stored.first_receive_ts_ms.is_none() {
                        stored.first_receive_ts_ms = Some(now);
                    }
                    stored.last_receive_ts_ms = Some(now);
                }
                let prospective_gen = if moving || vis_timeout == 0 {
                    receipt_gen.saturating_add(1)
                } else {
                    receipt_gen
                };
                stored.visible_at_ms = vis_deadline;
                stored.receipt_gen = prospective_gen;
                stored.move_claim = if moving && vis_timeout > 0 {
                    move_claim
                } else {
                    MoveClaim::None
                };

                let mut attrs = build_system_attributes(&stored, queue.fifo);
                filter_requested_attrs(&mut attrs, req);
                let mut msg_attrs = stored.message_attributes.clone();
                filter_requested_msg_attrs(&mut msg_attrs, &req.message_attribute_names);

                let mut candidate = SqsMessage {
                    execution: stored.execution,
                    message_id: stored.message_id.clone(),
                    receipt_handle: encode_receipt_handle(
                        &self.pk,
                        cell_idx as u16,
                        seq,
                        prospective_gen,
                    ),
                    md5_of_body: stored.md5_of_body.clone(),
                    body,
                    attributes: attrs,
                    md5_of_message_attributes: stored.md5_of_attributes.clone(),
                    message_attributes: msg_attrs,
                };

                // Admit the response before advancing the durable receive count.
                let admitted = budget
                    .try_admit(&candidate)
                    .map_err(SqsError::from_model_error);
                let committed = match admitted {
                    Ok(true) => self
                        .durable
                        .update_message_if_eq(&self.qhash, &stored, &raw),
                    Ok(false) => Err(SqsError::over_limit(
                        "SQS message exceeds ReceiveMessage RPC response memory/wire budget",
                    )),
                    Err(err) => Err(err),
                };
                match committed {
                    Ok(true) => {}
                    Ok(false) => {
                        // Record disappeared or changed beneath us (e.g. external writer);
                        // never resurrect a deleted record.
                        match self
                            .durable
                            .get_message_raw(&self.qhash, cell_idx as u16, seq)
                        {
                            Ok(None) => {
                                self.drop_missing_inflight(
                                    cell_idx,
                                    queue.fifo,
                                    seq,
                                    group_id.as_deref(),
                                    &mut reservation,
                                );
                                continue;
                            }
                            Ok(Some(_)) => {
                                drop(op_guard);
                                let rest = &popped[idx_pos..];
                                return self
                                    .abort_uncommitted(
                                        cell_idx,
                                        (queue.fifo, exact.is_some()),
                                        rest,
                                        reservation,
                                        out,
                                        SqsError::internal(
                                            "ReceiveMessage lost guarded commit to concurrent record rewrite",
                                        ),
                                    )
                                    .map(|msgs| (now, msgs));
                            }
                            Err(err) => {
                                drop(op_guard);
                                let rest = &popped[idx_pos..];
                                return self
                                    .abort_uncommitted(
                                        cell_idx,
                                        (queue.fifo, exact.is_some()),
                                        rest,
                                        reservation,
                                        out,
                                        err,
                                    )
                                    .map(|msgs| (now, msgs));
                            }
                        }
                    }
                    Err(err) => {
                        drop(op_guard);
                        let rest = &popped[idx_pos..];
                        return self
                            .abort_uncommitted(
                                cell_idx,
                                (queue.fifo, exact.is_some()),
                                rest,
                                reservation,
                                out,
                                err,
                            )
                            .map(|msgs| (now, msgs));
                    }
                }

                // Durable commit point: publish the receive to the runtime (timer or Ready lane).
                if move_claim == MoveClaim::Internal {
                    let mut shard = self.cells[cell_idx].lock();
                    if let Some(idx) = shard.msgs.get_mut(&seq) {
                        idx.receipt_gen = prospective_gen;
                        idx.visible_at_ms = vis_deadline;
                    }
                    reservation.release_in_shard(&mut shard, 1);
                } else if vis_timeout == 0 {
                    let mut shard = self.cells[cell_idx].lock();
                    if let Some(idx) = shard.msgs.get_mut(&seq) {
                        idx.receipt_gen = idx.receipt_gen.saturating_add(1);
                        receipt_gen = idx.receipt_gen;
                        idx.state = MsgState::Ready;
                        idx.visible_at_ms = vis_deadline;
                        if queue.fifo
                            && let Some(ref g) = group_id
                            && let Some(lane) = shard.fifo_groups.get_mut(g)
                        {
                            lane.inflight_count = lane.inflight_count.saturating_sub(1);
                        }
                        enqueue_ready_in_shard(&mut shard, queue.fifo, seq, group_id.as_deref());
                    }
                    reservation.release_in_shard(&mut shard, 1);
                    drop(shard);
                    self.inflight_count.fetch_sub(1, Ordering::Relaxed);
                    self.ready_count.fetch_add(1, Ordering::Relaxed);
                    self.waiters.notify_waiters();
                    if receipt_gen != prospective_gen {
                        candidate.receipt_handle =
                            encode_receipt_handle(&self.pk, cell_idx as u16, seq, receipt_gen);
                    }
                } else {
                    let mut recorded_tid = None;
                    {
                        let mut shard = self.cells[cell_idx].lock();
                        if let Some(idx) = shard.msgs.get_mut(&seq) {
                            idx.receipt_gen = prospective_gen;
                            let tid = self.wheel.lock().schedule(
                                vis_deadline,
                                TimerSpec {
                                    queue_pk: self.pk.clone(),
                                    queue_generation: self.generation,
                                    cell: cell_idx as u16,
                                    seq,
                                    receipt_gen: prospective_gen,
                                    kind: TimerKind::VisibilityExpire,
                                },
                            );
                            idx.visibility_timer_id = Some(tid);
                            idx.visible_at_ms = vis_deadline;
                            recorded_tid = Some(tid);
                        }
                        reservation.release_in_shard(&mut shard, 1);
                    }
                    self.wheel_wake.notify_one();
                    if let (Some(items), Some(tid)) = (delivered.as_mut(), recorded_tid) {
                        items.push(AttemptItem {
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

                drop(op_guard);
                out.push(candidate);
            }
        }
        Ok((now, out))
    }

    /// Atomically validate and replay an active FIFO receive attempt, resetting visibility without
    /// incrementing receive counts or issuing new receipt handles. Returns `Ok(None)` if any
    /// message was modified, deleted, expired, or redelivered so the caller falls through to a
    /// normal receive.
    fn try_replay_attempt(
        &self,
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
        let _op_guards = self.msg_ops.lock_many(&stripe_keys);

        let now = self.clock.now_ms();
        if !self
            .receive_attempts
            .is_live(attempt_id, attempt.token, now)
        {
            return Ok(None);
        }

        let retention_ms = u64::from(queue.message_retention_period) * 1000;
        let mut budget = ReceiveResponseBudget::default();
        let mut prepared: Vec<(usize, StoredMessageRecord, Vec<u8>, SqsMessage)> =
            Vec::with_capacity(attempt.items.len());

        // Phase 1: Validate every message in memory and durable storage before mutating anything.
        for item in &attempt.items {
            let cell_idx = usize::from(item.cell) % NUM_CELLS;
            {
                let shard = self.cells[cell_idx].lock();
                let still_unmodified = shard.msgs.get(&item.seq).is_some_and(|idx| {
                    idx.state == MsgState::Inflight
                        && idx.move_claim == MoveClaim::None
                        && idx.receipt_gen == item.receipt_gen
                        && idx.visibility_timer_id == Some(item.visibility_timer_id)
                        && idx.visible_at_ms == item.visible_at_ms
                        && idx.visible_at_ms > now
                });
                if !still_unmodified {
                    drop(shard);
                    self.receive_attempts
                        .remove_if_token(attempt_id, attempt.token);
                    return Ok(None);
                }
            }
            let Some((stored, raw)) =
                self.durable
                    .get_message_raw(&self.qhash, item.cell, item.seq)?
            else {
                self.receive_attempts
                    .remove_if_token(attempt_id, attempt.token);
                return Ok(None);
            };
            if stored.message_id != item.message_id
                || stored.receipt_gen != item.receipt_gen
                || stored.receive_count != item.receive_count
                || stored.visible_at_ms != item.visible_at_ms
                || stored.visible_at_ms <= now
                || stored.sent_ts_ms.saturating_add(retention_ms) <= now
                || stored.move_claim != MoveClaim::None
            {
                self.receive_attempts
                    .remove_if_token(attempt_id, attempt.token);
                return Ok(None);
            }
            let body = self.durable.load_payload(&stored.payload)?;
            let mut attrs = build_system_attributes(&stored, queue.fifo);
            filter_requested_attrs(&mut attrs, req);
            let mut msg_attrs = stored.message_attributes.clone();
            filter_requested_msg_attrs(&mut msg_attrs, &req.message_attribute_names);
            let candidate = SqsMessage {
                execution: stored.execution,
                message_id: stored.message_id.clone(),
                receipt_handle: encode_receipt_handle(
                    &self.pk,
                    item.cell,
                    item.seq,
                    item.receipt_gen,
                ),
                md5_of_body: stored.md5_of_body.clone(),
                body,
                attributes: attrs,
                md5_of_message_attributes: stored.md5_of_attributes.clone(),
                message_attributes: msg_attrs,
            };
            if !budget
                .try_admit(&candidate)
                .map_err(SqsError::from_model_error)?
            {
                return Err(SqsError::over_limit(
                    "SQS message exceeds ReceiveMessage RPC response memory/wire budget",
                ));
            }
            prepared.push((cell_idx, stored, raw, candidate));
        }

        // Phase 2: Reset visibility durably and swap runtime timers (or release on timeout=0).
        let new_deadline = now.saturating_add(u64::from(vis_timeout) * 1000);
        let mut out = Vec::with_capacity(prepared.len());
        let mut committed_any = false;

        if vis_timeout == 0 {
            let mut released = 0usize;
            for (i, (cell_idx, mut stored, raw, candidate)) in prepared.into_iter().enumerate() {
                let item = &attempt.items[i];
                stored.visible_at_ms = new_deadline;
                stored.receipt_gen = item.receipt_gen.saturating_add(1);
                match self
                    .durable
                    .update_message_if_eq(&self.qhash, &stored, &raw)
                {
                    Ok(true) => committed_any = true,
                    Ok(false) => {
                        self.receive_attempts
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
                            self.receive_attempts
                                .remove_if_token(attempt_id, attempt.token);
                        }
                        return Err(err);
                    }
                }
                {
                    let mut shard = self.cells[cell_idx].lock();
                    if let Some(idx) = shard.msgs.get_mut(&item.seq) {
                        let old_timer = idx.visibility_timer_id.take();
                        idx.state = MsgState::Ready;
                        idx.visible_at_ms = new_deadline;
                        idx.receipt_gen = stored.receipt_gen;
                        let group_id = idx.group_id.clone();
                        if queue.fifo
                            && let Some(ref g) = group_id
                            && let Some(lane) = shard.fifo_groups.get_mut(g)
                        {
                            lane.inflight_count = lane.inflight_count.saturating_sub(1);
                        }
                        enqueue_ready_in_shard(
                            &mut shard,
                            queue.fifo,
                            item.seq,
                            group_id.as_deref(),
                        );
                        if let Some(tid) = old_timer {
                            self.wheel.lock().cancel(tid);
                        }
                        released += 1;
                    }
                }
                out.push(candidate);
            }
            self.receive_attempts
                .remove_if_token(attempt_id, attempt.token);
            if released > 0 {
                self.inflight_count.fetch_sub(released, Ordering::Relaxed);
                self.ready_count.fetch_add(released, Ordering::Relaxed);
                self.waiters.notify_waiters();
            }
            return Ok(Some(out));
        }

        let mut timer_updates = Vec::with_capacity(prepared.len());
        for (i, (cell_idx, mut stored, raw, candidate)) in prepared.into_iter().enumerate() {
            let item = &attempt.items[i];
            stored.visible_at_ms = new_deadline;
            match self
                .durable
                .update_message_if_eq(&self.qhash, &stored, &raw)
            {
                Ok(true) => committed_any = true,
                Ok(false) => {
                    self.receive_attempts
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
                        self.receive_attempts
                            .remove_if_token(attempt_id, attempt.token);
                    }
                    return Err(err);
                }
            }
            let new_tid = {
                let mut shard = self.cells[cell_idx].lock();
                if let Some(idx) = shard.msgs.get_mut(&item.seq) {
                    let old_timer = idx.visibility_timer_id.take();
                    idx.visible_at_ms = new_deadline;
                    let mut wheel = self.wheel.lock();
                    let tid = wheel.schedule(
                        new_deadline,
                        TimerSpec {
                            queue_pk: self.pk.clone(),
                            queue_generation: self.generation,
                            cell: item.cell,
                            seq: item.seq,
                            receipt_gen: item.receipt_gen,
                            kind: TimerKind::VisibilityExpire,
                        },
                    );
                    if let Some(old) = old_timer {
                        wheel.cancel(old);
                    }
                    idx.visibility_timer_id = Some(tid);
                    Some(tid)
                } else {
                    None
                }
            };
            if let Some(tid) = new_tid {
                timer_updates.push((tid, new_deadline));
            }
            out.push(candidate);
        }
        self.wheel_wake.notify_one();
        self.receive_attempts
            .update_replay(attempt_id, attempt.token, &timer_updates);
        Ok(Some(out))
    }

    fn drop_missing_inflight(
        &self,
        cell_idx: usize,
        fifo: bool,
        seq: u64,
        group_id: Option<&str>,
        reservation: &mut TentativePopGuard<'_>,
    ) {
        let mut notify_fifo = false;
        let (removed, was_claim) = {
            let mut shard = self.cells[cell_idx].lock();
            let removed = shard.msgs.remove(&seq);
            let existed = removed.is_some();
            let was_claim = removed.is_some_and(|idx| idx.move_claim != MoveClaim::None);
            if existed
                && fifo
                && let Some(g) = group_id
                && let Some(lane) = shard.fifo_groups.get_mut(g)
            {
                lane.inflight_count = lane.inflight_count.saturating_sub(1);
                if lane.inflight_count == 0
                    && (!lane.ready.is_empty()
                        || shard.spill_cursor_seq.is_some()
                        || shard.delayed_retry_seq.is_some())
                {
                    notify_fifo = true;
                }
            }
            reservation.release_in_shard(&mut shard, 1);
            (existed, was_claim)
        };
        if removed {
            self.inflight_count.fetch_sub(1, Ordering::Relaxed);
        }
        if was_claim {
            self.finish_move_claims(1);
        }
        if notify_fifo || was_claim {
            self.waiters.notify_waiters();
        }
    }

    /// Single failure exit of `try_receive`: release every popped-but-uncommitted message back to
    /// Ready exactly as it was, then return the already committed batch (its receive counts are
    /// durable, so its receipts must be delivered) or `err` when nothing was committed.
    fn abort_uncommitted(
        &self,
        cell_idx: usize,
        selection: (bool, bool),
        uncommitted: &[(u64, u64, Option<String>)],
        mut reservation: TentativePopGuard<'_>,
        out: Vec<SqsMessage>,
        err: SqsError,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.requeue_uncommitted(cell_idx, selection, uncommitted, &mut reservation);
        if out.is_empty() { Err(err) } else { Ok(out) }
    }

    fn requeue_uncommitted(
        &self,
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
            let mut shard = self.cells[cell_idx].lock();
            reservation.release_all_in_shard(&mut shard);
            for (seq, _, group_id) in items.iter().rev() {
                if exact {
                    let (spilled, was_claim) =
                        ack::spill_failed_exact(&mut shard, *seq, self.max_resident_per_cell);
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
        if restored > 0 {
            self.inflight_count.fetch_sub(restored, Ordering::Relaxed);
            self.ready_count.fetch_add(restored, Ordering::Relaxed);
            self.finish_move_claims(restored_claims);
            self.waiters.notify_waiters();
        }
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
