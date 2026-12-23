//! Demand-paged bounded refill of SQS cell working sets from durable KV storage.

use super::{
    CellShard, EXPIRED_DELETE_BATCH_SIZE, MsgIndex, MsgState, NUM_CELLS, QueueRuntime,
    codec::{MoveClaim, PayloadStorage, StoredMessageRecordRef, initial_receipt_gen},
    enqueue_delayed_in_shard, enqueue_ready_in_shard,
    store::{CellDurableStore, msg_key, queue_hash},
    wheel::{TimerKind, TimerSpec, TimingWheel},
};
use crate::catalog::QueueRecord;
use contracts::sqs::{SqsError, SqsResult};
use model::time::Clock;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::sync::Notify;

const MAX_REFILL_SCAN_PAGES: usize = 16;

pub(super) enum RefillTimerResult {
    Applied(usize),
    Obsolete,
}

struct ExpiredRecord {
    cell_idx: usize,
    seq: u64,
    key: Vec<u8>,
    payload: PayloadStorage,
    delayed: bool,
}

/// Which count holds a record outside the resident set: delayed only while it was never delivered
/// or claimed and becomes eligible after both its send and this runtime's recovery, else ready.
pub(super) fn spill_is_delayed(msg: &StoredMessageRecordRef<'_>, recovered_at_ms: u64) -> bool {
    msg.receive_count == 0
        && msg.receipt_gen == initial_receipt_gen()
        && msg.visible_at_ms > msg.sent_ts_ms.max(recovered_at_ms)
}

/// Whether a record without a lease may be delivered now. In a FIFO queue the sequence owns the
/// order, so a stamp ahead of the clock holds a message back only when a delay was asked for.
pub(super) fn is_due(fifo: bool, msg: &StoredMessageRecordRef<'_>, now_ms: u64) -> bool {
    msg.visible_at_ms <= now_ms || fifo && !spill_is_delayed(msg, now_ms)
}

/// Removes one charge. An empty count no longer matches its records.
pub(super) fn uncharge(count: &AtomicUsize) -> SqsResult<()> {
    count
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
        .map(drop)
        .map_err(|_| SqsError::internal("SQS message count does not cover a spilled record"))
}

/// Moves one charge to the record's new class, which is charged even when the old count is empty.
pub(super) fn recharge(from: &AtomicUsize, to: &AtomicUsize) -> SqsResult<()> {
    let taken = uncharge(from);
    to.fetch_add(1, Ordering::Relaxed);
    taken
}

fn flush_cold_open_expired(
    durable: &CellDurableStore,
    cells: &[Mutex<CellShard>],
    expired: &mut Vec<ExpiredRecord>,
    ready_cnt: &mut usize,
    delayed_cnt: &mut usize,
) {
    if expired.is_empty() {
        return;
    }
    let keys: Vec<Vec<u8>> = expired.iter().map(|e| e.key.clone()).collect();
    if durable.delete_keys_batch(&keys).is_ok() {
        for rec in expired.drain(..) {
            durable.release_payload(&rec.payload);
        }
    } else {
        // Durable delete failed: never release slab extents; preserve spill retry state.
        for rec in expired.drain(..) {
            cells[rec.cell_idx].lock().record_spill(rec.seq);
            if rec.delayed {
                *delayed_cnt += 1;
            } else {
                *ready_cnt += 1;
            }
        }
    }
}

pub(crate) struct RuntimeDeps {
    pub(crate) wheel: Arc<Mutex<TimingWheel>>,
    pub(crate) wheel_wake: Arc<Notify>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) max_resident_per_cell: usize,
    pub(crate) max_receive_attempts: usize,
}

impl QueueRuntime {
    /// Streaming bounded-memory cold open: populates at most `max_resident_per_cell` non-inflight
    /// entries per cell shard and records `spill_cursor_seq` for demand-paged refill.
    pub fn open_with_resident_cap(
        queue: &QueueRecord,
        durable: CellDurableStore,
        wheel: Arc<Mutex<TimingWheel>>,
        wheel_wake: Arc<Notify>,
        clock: Arc<dyn Clock>,
        max_resident_per_cell: usize,
    ) -> SqsResult<Self> {
        let live = durable.open_generation(queue_hash(&queue.storage_key))?;
        Self::recover(
            queue,
            durable,
            live,
            RuntimeDeps {
                wheel,
                wheel_wake,
                clock,
                max_resident_per_cell,
                max_receive_attempts: super::DEFAULT_MAX_RECEIVE_ATTEMPTS_PER_QUEUE,
            },
        )
    }

    pub(crate) fn recover(
        queue: &QueueRecord,
        durable: CellDurableStore,
        live: super::store::LiveGeneration,
        deps: RuntimeDeps,
    ) -> SqsResult<Self> {
        let cap = deps.max_resident_per_cell.max(1);
        let qhash = live.qhash;
        let now = deps.clock.now_ms();
        let retention_ms = u64::from(queue.message_retention_period) * 1000;

        let cells: Vec<Mutex<CellShard>> = (0..NUM_CELLS)
            .map(|_| Mutex::new(CellShard::default()))
            .collect();
        let mut max_seq = 0u64;
        let mut max_fifo_seq = 0u64;
        let mut expired: Vec<ExpiredRecord> = Vec::with_capacity(EXPIRED_DELETE_BATCH_SIZE);
        let mut ready_cnt = 0usize;
        let mut inflight_cnt = 0usize;
        let mut delayed_cnt = 0usize;
        let mut move_claim_cnt = 0usize;
        let spec = |cell, seq, receipt_gen, kind| TimerSpec {
            queue_pk: queue.pk.clone(),
            queue_generation: queue.generation,
            cell,
            seq,
            receipt_gen,
            kind,
        };

        durable.visit_queue_messages(&qhash, |mut msg| {
            max_seq = max_seq.max(msg.seq);
            if let Some(ref seq_str) = msg.sequence_number
                && let Ok(n) = seq_str.parse::<u64>()
            {
                max_fifo_seq = max_fifo_seq.max(n);
            }
            let cell_idx = (msg.cell as usize) % NUM_CELLS;
            let delayed = spill_is_delayed(&(&msg).into(), now);
            if msg.sent_ts_ms.saturating_add(retention_ms) <= now {
                expired.push(ExpiredRecord {
                    cell_idx,
                    seq: msg.seq,
                    key: msg_key(&qhash, msg.cell, msg.seq),
                    payload: msg.payload,
                    delayed,
                });
                if expired.len() >= EXPIRED_DELETE_BATCH_SIZE {
                    flush_cold_open_expired(
                        &durable,
                        &cells,
                        &mut expired,
                        &mut ready_cnt,
                        &mut delayed_cnt,
                    );
                }
                return Ok(());
            }

            let mut shard = cells[cell_idx].lock();
            if msg.is_active_inflight(now) {
                let recovered_gen = msg.receipt_gen.max(1);
                let tid = deps.wheel.lock().schedule(
                    msg.visible_at_ms,
                    spec(
                        msg.cell,
                        msg.seq,
                        recovered_gen,
                        TimerKind::VisibilityExpire,
                    ),
                );
                if queue.fifo
                    && let Some(ref g) = msg.group_id
                {
                    let is_new = !shard.fifo_groups.contains_key(g);
                    shard
                        .fifo_groups
                        .entry(g.clone())
                        .or_default()
                        .inflight_count += 1;
                    if is_new {
                        shard.fifo_group_order.push_back(g.clone());
                    }
                }
                if msg.move_claim != MoveClaim::None {
                    move_claim_cnt += 1;
                }
                shard.insert_msg(
                    msg.seq,
                    MsgIndex {
                        group_id: msg.group_id,
                        state: MsgState::Inflight,
                        receipt_gen: recovered_gen,
                        visibility_timer_id: Some(tid),
                        visible_at_ms: msg.visible_at_ms,
                        move_claim: msg.move_claim,
                    },
                );
                inflight_cnt += 1;
            } else if shard.spill_cursor_seq.is_none() && shard.non_inflight_count() < cap {
                let due = is_due(queue.fifo, &(&msg).into(), now);
                let (state, receipt_gen, vis_timer) = if due {
                    if msg.receive_count > 0 && msg.first_receive_ts_ms.is_some() {
                        msg.visible_at_ms = now;
                    }
                    let recovered_gen = msg.recovered_ready_gen();
                    enqueue_ready_in_shard(
                        &mut shard,
                        queue.fifo,
                        msg.seq,
                        msg.group_id.as_deref(),
                    );
                    ready_cnt += 1;
                    (MsgState::Ready, recovered_gen, None)
                } else {
                    let recovered_gen = msg.receipt_gen.max(1);
                    let tid = deps.wheel.lock().schedule(
                        msg.visible_at_ms,
                        spec(msg.cell, msg.seq, recovered_gen, TimerKind::DelayPromote),
                    );
                    delayed_cnt += 1;
                    let group = msg.group_id.as_deref();
                    enqueue_delayed_in_shard(&mut shard, queue.fifo, msg.seq, group);
                    (MsgState::Delayed, recovered_gen, Some(tid))
                };
                shard.insert_msg(
                    msg.seq,
                    MsgIndex {
                        group_id: msg.group_id,
                        state,
                        receipt_gen,
                        visibility_timer_id: vis_timer,
                        visible_at_ms: msg.visible_at_ms,
                        move_claim: MoveClaim::None,
                    },
                );
            } else {
                shard.spill_cursor_seq = Some(
                    shard
                        .spill_cursor_seq
                        .map_or(msg.seq, |cur| cur.min(msg.seq)),
                );
                if delayed {
                    delayed_cnt += 1;
                } else {
                    ready_cnt += 1;
                }
                if !is_due(queue.fifo, &(&msg).into(), now) {
                    shard.earliest_spilled_delay_ms = Some(
                        shard
                            .earliest_spilled_delay_ms
                            .map_or(msg.visible_at_ms, |cur| cur.min(msg.visible_at_ms)),
                    );
                }
            }
            Ok(())
        })?;

        flush_cold_open_expired(
            &durable,
            &cells,
            &mut expired,
            &mut ready_cnt,
            &mut delayed_cnt,
        );
        let _ = durable.sweep_expired_dedups(&qhash, now);

        for (cell_idx, cell_lock) in cells.iter().enumerate() {
            let mut shard = cell_lock.lock();
            if let Some(deadline) = shard.earliest_spilled_delay_ms {
                let tid = deps
                    .wheel
                    .lock()
                    .schedule(deadline, spec(cell_idx as u16, 0, 0, TimerKind::CellRefill));
                shard.refill_timer_id = Some(tid);
            }
        }

        if inflight_cnt > 0 || delayed_cnt > 0 {
            deps.wheel_wake.notify_one();
        }

        Ok(Self {
            pk: queue.pk.clone(),
            logical_queue_hash: queue_hash(&queue.pk),
            generation: queue.generation,
            qhash,
            live,
            durable,
            cells,
            wheel: deps.wheel,
            wheel_wake: deps.wheel_wake,
            clock: deps.clock,
            waiters: Arc::new(Notify::new()),
            max_resident_per_cell: cap,
            next_seq: AtomicU64::new(max_seq.max(max_fifo_seq).saturating_add(1)),
            writer_id: super::fifo_order::new_writer_id(&queue.pk, now),
            fifo_publish: super::msg_gate::MsgOpStripes::new(),
            attempt_gates: super::msg_gate::MsgOpStripes::new(),
            receive_attempts: super::attempt::ReceiveAttemptTable::new(deps.max_receive_attempts),
            msg_ops: super::msg_gate::MsgOpStripes::new(),
            rr_cell: AtomicUsize::new(0),
            ready_count: AtomicUsize::new(ready_cnt),
            inflight_count: AtomicUsize::new(inflight_cnt),
            delayed_count: AtomicUsize::new(delayed_cnt),
            move_claim_count: AtomicUsize::new(move_claim_cnt),
            move_claim_epoch: AtomicU64::new(0),
            fenced: AtomicBool::new(false),
            write_fence: parking_lot::RwLock::new(false),
            recovered_at_ms: now,
            refill_gates: std::array::from_fn(|_| Mutex::new(())),
        })
    }

    /// Demand-page up to the remaining resident budget for `cell_idx` from durable KV storage,
    /// prioritizing immediately visible records over resident delayed entries without exceeding
    /// `max_resident_per_cell`.
    pub(crate) fn refill_cell_from_store(
        &self,
        queue: &QueueRecord,
        cell_idx: usize,
    ) -> SqsResult<usize> {
        match self.refill_cell_from_store_inner(queue, cell_idx, None)? {
            RefillTimerResult::Applied(n) => Ok(n),
            RefillTimerResult::Obsolete => Ok(0),
        }
    }

    pub(super) fn refill_cell_from_store_for_timer(
        &self,
        queue: &QueueRecord,
        cell_idx: usize,
        timer_id: u64,
    ) -> SqsResult<RefillTimerResult> {
        self.refill_cell_from_store_inner(queue, cell_idx, Some(timer_id))
    }

    fn refill_cell_from_store_inner(
        &self,
        queue: &QueueRecord,
        cell_idx: usize,
        firing_refill_timer: Option<u64>,
    ) -> SqsResult<RefillTimerResult> {
        let _gate = self.refill_gates[cell_idx].lock();
        let now = self.clock.now_ms();
        let (start_seq, free_slots, evictable_delayed, due_delayed) = {
            let mut shard = self.cells[cell_idx].lock();
            if let Some(tid) = firing_refill_timer
                && shard.refill_timer_id != Some(tid)
            {
                return Ok(RefillTimerResult::Obsolete);
            }
            let due_delayed = firing_refill_timer.is_some() || shard.has_due_delayed_retry(now);
            let start = match (
                shard.spill_cursor_seq,
                due_delayed.then_some(shard.delayed_retry_seq).flatten(),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let Some(start) = start else {
                if let Some(tid) = firing_refill_timer
                    && shard.refill_timer_id == Some(tid)
                {
                    shard.refill_timer_id = None;
                    shard.earliest_spilled_delay_ms = None;
                }
                return Ok(RefillTimerResult::Applied(0));
            };
            let free = self
                .max_resident_per_cell
                .saturating_sub(shard.non_inflight_count());
            let evictable = shard
                .msgs
                .values()
                .filter(|m| m.state == MsgState::Delayed)
                .count();
            if free == 0 && evictable == 0 {
                if let Some(tid) = firing_refill_timer
                    && shard.refill_timer_id == Some(tid)
                {
                    shard.refill_timer_id = None;
                    shard.earliest_spilled_delay_ms = None;
                    shard.promote_delayed_retry();
                }
                return Ok(RefillTimerResult::Applied(0));
            }
            shard.pending_spill_seq = None;
            (start, free, evictable, due_delayed)
        };

        let retention_ms = u64::from(queue.message_retention_period) * 1000;
        let desired_ready = free_slots.saturating_add(evictable_delayed);
        let page_limit = desired_ready.clamp(32, volume::tree::MAX_SCAN);

        let mut scan_from = start_seq;
        let mut expired_candidates = Vec::new();
        let mut eligible = Vec::new();
        let mut delayed = Vec::new();
        let mut next_cursor: Option<u64> = None;
        // Per FIFO group met in this scan, a message that holds the later ones in the store.
        let mut holds: HashMap<String, Option<u64>> = HashMap::new();
        let mut has_more_after_scan = false;
        let mut last_scanned_seq: Option<u64> = None;

        for _ in 0..MAX_REFILL_SCAN_PAGES {
            let (records, has_more) = self.durable.scan_cell_messages_from(
                &self.qhash,
                cell_idx as u16,
                scan_from,
                page_limit,
            )?;
            has_more_after_scan = has_more;
            let page_last = records.last().map(|r| r.seq);
            if let Some(last) = page_last {
                last_scanned_seq = Some(last);
            }
            for msg in records {
                let group = msg.group_id.as_deref().filter(|_| queue.fifo);
                if msg.sent_ts_ms.saturating_add(retention_ms) <= now {
                    expired_candidates.push(msg);
                } else if msg.is_active_inflight(now) {
                    continue;
                } else if !is_due(queue.fifo, &(&msg).into(), now) {
                    if let Some(g) = group {
                        holds
                            .entry(g.to_owned())
                            .or_default()
                            .get_or_insert(msg.seq);
                    }
                    delayed.push(msg);
                } else if let Some(g) = group
                    && self.is_held(cell_idx, &mut holds, g, msg.seq)?
                {
                    next_cursor = Some(next_cursor.map_or(msg.seq, |cur| cur.min(msg.seq)));
                } else {
                    eligible.push(msg);
                }
            }
            if !has_more || eligible.len() >= desired_ready {
                break;
            }
            let Some(next) = page_last.and_then(|l| l.checked_add(1)) else {
                break;
            };
            scan_from = next;
        }

        let mut expired_to_delete = Vec::new();
        let mut loaded_ready = 0usize;
        let mut delay_timers_to_schedule: Vec<(u64, u64, u64)> = Vec::new();
        let mut timers_to_cancel: Vec<u64> = Vec::new();
        let mut earliest_unloaded_delay: Option<u64> = None;
        let mut schedule_refill_at: Option<u64> = None;
        let mut old_refill_timer: Option<u64> = None;
        let mut new_refill_tid: Option<u64> = None;
        let mut wake_wheel = false;
        let mut evicted = Vec::new();
        // A mismatch is reported only after every committed change of this refill is complete.
        let mut accounting = Ok(());

        {
            let mut shard = self.cells[cell_idx].lock();
            if let Some(tid) = firing_refill_timer {
                if shard.refill_timer_id == Some(tid) {
                    shard.refill_timer_id = None;
                    shard.earliest_spilled_delay_ms = None;
                    if shard.delayed_retry_seq.is_some_and(|s| s >= start_seq) {
                        shard.delayed_retry_seq = None;
                    }
                }
            } else if due_delayed {
                if shard.delayed_retry_seq.is_some_and(|s| s >= start_seq) {
                    shard.delayed_retry_seq = None;
                }
                if shard.earliest_spilled_delay_ms.is_some_and(|d| d <= now) {
                    shard.earliest_spilled_delay_ms = None;
                    if let Some(old) = shard.refill_timer_id.take() {
                        timers_to_cancel.push(old);
                    }
                }
            }

            for msg in expired_candidates {
                if shard.msgs.contains_key(&msg.seq) {
                    continue;
                }
                let delayed = spill_is_delayed(&(&msg).into(), self.recovered_at_ms);
                expired_to_delete.push(ExpiredRecord {
                    cell_idx,
                    seq: msg.seq,
                    key: msg_key(&self.qhash, msg.cell, msg.seq),
                    payload: msg.payload,
                    delayed,
                });
            }

            // Prioritize immediately visible records first, evicting resident delayed entries
            // back to durable KV when needed so delayed entries never head-of-line block them.
            for msg in eligible {
                if shard.msgs.contains_key(&msg.seq) {
                    continue;
                }
                if shard.non_inflight_count() >= self.max_resident_per_cell {
                    let Some((evict_seq, idx)) = shard.evict_delayed_for_ready() else {
                        next_cursor = Some(next_cursor.map_or(msg.seq, |cur| cur.min(msg.seq)));
                        continue;
                    };
                    if let Some(tid) = idx.visibility_timer_id {
                        timers_to_cancel.push(tid);
                    }
                    if queue.fifo
                        && let Some(g) = &idx.group_id
                    {
                        shard.raise_fifo_floor(g, evict_seq);
                    }
                    evicted.push(evict_seq);
                    let evict_vis_ms = idx.visible_at_ms;
                    if evict_vis_ms <= now {
                        next_cursor = Some(next_cursor.map_or(evict_seq, |cur| cur.min(evict_seq)));
                    } else {
                        shard.record_delayed_retry(evict_seq);
                        earliest_unloaded_delay = Some(
                            earliest_unloaded_delay
                                .map_or(evict_vis_ms, |cur| cur.min(evict_vis_ms)),
                        );
                    }
                }
                if spill_is_delayed(&(&msg).into(), self.recovered_at_ms) {
                    accounting = accounting.and(recharge(&self.delayed_count, &self.ready_count));
                }
                let recovered_gen = msg.recovered_ready_gen();
                enqueue_ready_in_shard(&mut shard, queue.fifo, msg.seq, msg.group_id.as_deref());
                shard.insert_msg(
                    msg.seq,
                    MsgIndex {
                        group_id: msg.group_id,
                        state: MsgState::Ready,
                        receipt_gen: recovered_gen,
                        visibility_timer_id: None,
                        visible_at_ms: msg.visible_at_ms,
                        move_claim: MoveClaim::None,
                    },
                );
                loaded_ready += 1;
            }

            for msg in delayed {
                if shard.msgs.contains_key(&msg.seq) {
                    continue;
                }
                if shard.non_inflight_count() >= self.max_resident_per_cell {
                    // Track skipped delayed records separately so forward scan progress advances
                    // past a deep delayed backlog instead of rescanning the same prefix.
                    shard.record_delayed_retry(msg.seq);
                    if queue.fifo
                        && let Some(g) = &msg.group_id
                    {
                        shard.raise_fifo_floor(g, msg.seq);
                    }
                    earliest_unloaded_delay = Some(
                        earliest_unloaded_delay
                            .map_or(msg.visible_at_ms, |cur| cur.min(msg.visible_at_ms)),
                    );
                    continue;
                }
                // Resident state wins: after a clock rollback this spill was charged ready.
                if !spill_is_delayed(&(&msg).into(), self.recovered_at_ms) {
                    accounting = accounting.and(recharge(&self.ready_count, &self.delayed_count));
                }
                let recovered_gen = msg.receipt_gen.max(1);
                delay_timers_to_schedule.push((msg.seq, recovered_gen, msg.visible_at_ms));
                let group = msg.group_id.as_deref();
                enqueue_delayed_in_shard(&mut shard, queue.fifo, msg.seq, group);
                shard.insert_msg(
                    msg.seq,
                    MsgIndex {
                        group_id: msg.group_id,
                        state: MsgState::Delayed,
                        receipt_gen: recovered_gen,
                        visibility_timer_id: None,
                        visible_at_ms: msg.visible_at_ms,
                        move_claim: MoveClaim::None,
                    },
                );
            }

            if next_cursor.is_none()
                && has_more_after_scan
                && let Some(last) = last_scanned_seq
            {
                next_cursor = last.checked_add(1);
            }
            shard.spill_cursor_seq = match (next_cursor, shard.pending_spill_seq.take()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if let Some(d) = earliest_unloaded_delay {
                let updated = shard.earliest_spilled_delay_ms.map_or(d, |cur| cur.min(d));
                let needs_reschedule = shard.earliest_spilled_delay_ms.is_none_or(|cur| d < cur)
                    || shard.refill_timer_id.is_none();
                shard.earliest_spilled_delay_ms = Some(updated);
                if needs_reschedule {
                    old_refill_timer = shard.refill_timer_id.take();
                    schedule_refill_at = Some(updated);
                }
            }

            if !timers_to_cancel.is_empty()
                || !delay_timers_to_schedule.is_empty()
                || old_refill_timer.is_some()
                || schedule_refill_at.is_some()
            {
                let mut w = self.wheel.lock();
                for tid in timers_to_cancel {
                    w.cancel(tid);
                }
                if let Some(old) = old_refill_timer {
                    w.cancel(old);
                }
                for (seq, receipt_gen, deadline) in delay_timers_to_schedule {
                    let tid = w.schedule(
                        deadline,
                        self.timer_spec(cell_idx as u16, seq, receipt_gen, TimerKind::DelayPromote),
                    );
                    if let Some(idx) = shard.msgs.get_mut(&seq) {
                        idx.visibility_timer_id = Some(tid);
                    }
                }
                if let Some(deadline) = schedule_refill_at {
                    let tid = w.schedule(
                        deadline,
                        self.timer_spec(cell_idx as u16, 0, 0, TimerKind::CellRefill),
                    );
                    shard.refill_timer_id = Some(tid);
                    new_refill_tid = Some(tid);
                }
                wake_wheel = true;
            }
        }

        // Outside the shard lock: only a refill or an exact claim moves these charges, and both
        // wait for this refill's gate.
        for seq in evicted {
            accounting = accounting.and(self.charge_spilled(cell_idx as u16, seq, true));
        }

        if wake_wheel {
            self.wheel_wake.notify_one();
        }
        if loaded_ready > 0 {
            self.waiters.notify_waiters();
        }

        if !expired_to_delete.is_empty() {
            let mut rest = expired_to_delete.into_iter();
            while rest.len() > 0 {
                let chunk: Vec<ExpiredRecord> =
                    rest.by_ref().take(EXPIRED_DELETE_BATCH_SIZE).collect();
                let keys: Vec<Vec<u8>> = chunk.iter().map(|e| e.key.clone()).collect();
                match self.durable.delete_keys_batch(&keys) {
                    Ok(()) => {
                        for rec in chunk {
                            self.durable.release_payload(&rec.payload);
                            accounting = accounting.and(uncharge(if rec.delayed {
                                &self.delayed_count
                            } else {
                                &self.ready_count
                            }));
                        }
                    }
                    Err(err) => {
                        // Durable delete failed for this chunk: never release slab extents for
                        // uncommitted chunks; preserve spill retry state and refill timer ownership.
                        let mut shard = self.cells[cell_idx].lock();
                        for rec in chunk.into_iter().chain(rest) {
                            shard.record_spill(rec.seq);
                        }
                        if let Some(tid) = firing_refill_timer
                            && shard.refill_timer_id == new_refill_tid
                        {
                            if let Some(new_tid) = new_refill_tid {
                                self.wheel.lock().cancel(new_tid);
                            }
                            shard.refill_timer_id = Some(tid);
                        }
                        return Err(err);
                    }
                }
            }
        }

        accounting.map(|()| RefillTimerResult::Applied(loaded_ready))
    }

    /// A resident entry returned to spill, where its record decides the charge; `delayed` names
    /// the count that holds it now. The caller holds the cell's refill gate.
    pub(super) fn charge_spilled(&self, cell: u16, seq: u64, delayed: bool) -> SqsResult<()> {
        match self.durable.get_message_raw(&self.qhash, cell, seq)? {
            Some((msg, _)) if spill_is_delayed(&(&msg).into(), self.recovered_at_ms) != delayed => {
                let (from, to) = if delayed {
                    (&self.delayed_count, &self.ready_count)
                } else {
                    (&self.ready_count, &self.delayed_count)
                };
                recharge(from, to)
            }
            _ => Ok(()),
        }
    }

    pub fn cancel_all_timers(&self) {
        let mut timers = Vec::new();
        for cell_lock in &self.cells {
            let mut shard = cell_lock.lock();
            for idx in shard.msgs.values_mut() {
                if let Some(t) = idx.visibility_timer_id.take() {
                    timers.push(t);
                }
            }
            if let Some(t) = shard.refill_timer_id.take() {
                timers.push(t);
            }
        }
        self.cancel_timers(timers);
    }
}

pub(super) fn format_message_id(
    qhash: &[u8; 8],
    cell: u16,
    seq: u64,
    ts_ms: u64,
    group_id: Option<&str>,
    md5_body: &str,
) -> String {
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update(qhash);
    h.update(cell.to_be_bytes());
    h.update(seq.to_be_bytes());
    h.update(ts_ms.to_be_bytes());
    if let Some(g) = group_id {
        h.update(g.as_bytes());
    }
    h.update(md5_body.as_bytes());
    let d = h.finalize();
    use model::hex::encode as hex;
    format!(
        "{}-{}-{}-{}-{}",
        hex(&d[0..4]),
        hex(&d[4..6]),
        hex(&d[6..8]),
        hex(&d[8..10]),
        hex(&d[10..16])
    )
}
