//! Sharded queue cells (`NUM_CELLS = 16`) with Standard & FIFO lanes, 5m SHA-256 dedup,
//! reactive `tokio::sync::Notify` Long Polling, and timing-wheel visibility/delay management.

pub(crate) mod attempt;
pub mod codec;
pub mod fifo_order;
pub(crate) use attempt::DEFAULT_MAX_RECEIVE_ATTEMPTS_PER_QUEUE;
pub(crate) use fifo_order::{enqueue_delayed_in_shard, enqueue_ready_in_shard};
mod msg_gate;
mod peek;
pub mod receive;
mod refill;
pub(crate) use refill::RuntimeDeps;
pub mod store;
mod store_scan;
mod tentative_pop;
mod timers;
pub(crate) use timers::TimerDispatchOutcome;
pub mod wheel;

use crate::{
    catalog::QueueRecord,
    md5::{md5_of_attributes, md5_of_body},
};
pub use codec::SendMessageInput;
use codec::{
    MoveClaim, StoredDedupRecordRef, StoredMessageRecord, StoredMessageRecordRef,
    initial_receipt_gen,
};
use contracts::sqs::{SendMessageResp, SqsError, SqsResult};
use model::time::Clock;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use store::{CellDurableStore, dedup_key, transfer_key};
use tentative_pop::TentativePopGuard;
use tokio::sync::Notify;
use wheel::{TimerKind, TimerSpec, TimingWheel};

pub const NUM_CELLS: usize = 16;
/// Default maximum non-inflight resident message index entries kept in RAM per cell shard.
pub const DEFAULT_MAX_RESIDENT_PER_CELL: usize = 256;
const FIFO_DEDUP_WINDOW_MS: u64 = 300_000;
/// Conditional send commit attempts for transfer dedup and FIFO group head contention.
const MAX_CONDITIONAL_SEND_ATTEMPTS: usize = 64;
pub(crate) const DELETE_SCAN_WINDOW: usize = 256;

#[derive(Clone, Debug)]
pub(crate) struct MsgIndex {
    pub(crate) group_id: Option<String>,
    pub(crate) state: MsgState,
    pub(crate) receipt_gen: u64,
    pub(crate) visibility_timer_id: Option<u64>,
    pub(crate) visible_at_ms: u64,
    pub(crate) move_claim: MoveClaim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MsgState {
    Delayed,
    Ready,
    Inflight,
}

#[derive(Default)]
pub(crate) struct FifoGroupLane {
    pub(crate) ready: VecDeque<u64>,
    /// Resident delayed messages of the group; the lowest holds every later one back.
    pub(crate) delayed: BTreeSet<u64>,
    pub(crate) inflight_count: usize,
}

#[derive(Default)]
pub(crate) struct CellShard {
    pub(crate) msgs: HashMap<u64, MsgIndex>,
    pub(crate) standard_ready: VecDeque<u64>,
    pub(crate) fifo_groups: HashMap<String, FifoGroupLane>,
    pub(crate) fifo_group_order: VecDeque<String>,
    /// Per-group `seq` up to which a durable message may be missing from `msgs` (committed by
    /// another runtime, or a delayed one left in the store); receive verifies up to it.
    pub(crate) fifo_floor: HashMap<String, u64>,
    /// Lowest durable `seq` in this cell not currently loaded in `msgs`.
    pub(crate) spill_cursor_seq: Option<u64>,
    /// Lowest durable `seq` of an unloaded delayed message waiting for `earliest_spilled_delay_ms`.
    pub(crate) delayed_retry_seq: Option<u64>,
    /// Lowest `seq` spilled by concurrent sends while a refill scan is in flight.
    pub(crate) pending_spill_seq: Option<u64>,
    /// Single coalesced timer for the earliest spilled delayed message in this cell.
    pub(crate) refill_timer_id: Option<u64>,
    pub(crate) earliest_spilled_delay_ms: Option<u64>,
    /// Tentatively popped entries in `try_receive` whose response-budget admission and
    /// durable commit have not completed yet; reserved against `max_resident_per_cell`.
    pub(crate) tentative_pop_count: usize,
}

impl CellShard {
    pub(crate) fn non_inflight_count(&self) -> usize {
        self.msgs
            .values()
            .filter(|m| m.state != MsgState::Inflight)
            .count()
            .saturating_add(self.tentative_pop_count)
    }

    pub(crate) fn record_spill(&mut self, seq: u64) {
        self.spill_cursor_seq = Some(self.spill_cursor_seq.map_or(seq, |cur| cur.min(seq)));
        self.pending_spill_seq = Some(self.pending_spill_seq.map_or(seq, |cur| cur.min(seq)));
    }

    pub(crate) fn raise_fifo_floor(&mut self, group: &str, seq: u64) {
        let floor = self.fifo_floor.entry(group.to_owned()).or_insert(seq);
        *floor = (*floor).max(seq);
    }

    pub(crate) fn record_delayed_retry(&mut self, seq: u64) {
        self.delayed_retry_seq = Some(self.delayed_retry_seq.map_or(seq, |cur| cur.min(seq)));
    }

    pub(crate) fn has_due_delayed_retry(&self, now_ms: u64) -> bool {
        self.delayed_retry_seq.is_some()
            && self.earliest_spilled_delay_ms.is_none_or(|d| d <= now_ms)
    }

    pub(crate) fn promote_delayed_retry(&mut self) {
        if let Some(seq) = self.delayed_retry_seq.take() {
            self.spill_cursor_seq = Some(self.spill_cursor_seq.map_or(seq, |cur| cur.min(seq)));
        }
    }

    /// Evict the latest-due resident `Delayed` entry back to durable KV so an immediately
    /// visible message can enter the working set without exceeding `max_resident_per_cell`.
    pub(crate) fn evict_delayed_for_ready(&mut self) -> Option<(u64, MsgIndex)> {
        let victim_seq = self
            .msgs
            .iter()
            .filter(|(_, idx)| idx.state == MsgState::Delayed)
            .max_by_key(|&(seq, idx)| (idx.visible_at_ms, *seq))
            .map(|(&seq, _)| seq)?;
        let idx = self.msgs.remove(&victim_seq)?;
        if let Some(g) = &idx.group_id
            && let Some(lane) = self.fifo_groups.get_mut(g)
        {
            lane.delayed.remove(&victim_seq);
        }
        Some((victim_seq, idx))
    }

    pub(crate) fn release_fifo_inflight(&mut self, fifo: bool, group_id: Option<&str>) -> bool {
        if !fifo {
            return false;
        }
        let Some(lane) = group_id.and_then(|g| self.fifo_groups.get_mut(g)) else {
            return false;
        };
        lane.inflight_count = lane.inflight_count.saturating_sub(1);
        lane.inflight_count == 0
            && (!lane.ready.is_empty()
                || self.spill_cursor_seq.is_some()
                || self.delayed_retry_seq.is_some())
    }

    pub(crate) fn insert_msg(&mut self, seq: u64, index: MsgIndex) {
        self.msgs.insert(seq, index);
    }
}

/// Sharded in-memory + durable cell runtime for a single SQS queue.
pub struct QueueRuntime {
    pub(crate) generation: u64,
    pub pk: String,
    // Public IDs use the logical queue key. Only storage keys include the random generation.
    logical_queue_hash: [u8; 8],
    live: store::LiveGeneration,
    pub qhash: [u8; 8],
    pub(crate) durable: CellDurableStore,
    pub(crate) cells: Vec<Mutex<CellShard>>,
    pub(crate) wheel: Arc<Mutex<TimingWheel>>,
    pub(crate) wheel_wake: Arc<Notify>,
    pub(crate) clock: Arc<dyn Clock>,
    pub waiters: Arc<Notify>,
    pub(crate) max_resident_per_cell: usize,
    /// Queue-wide message `seq`; for FIFO queues it is also the SequenceNumber.
    pub(crate) next_seq: AtomicU64,
    pub(crate) writer_id: u64,
    pub(crate) fifo_publish: msg_gate::MsgOpStripes,
    pub(crate) attempt_gates: msg_gate::MsgOpStripes,
    pub(crate) receive_attempts: attempt::ReceiveAttemptTable,
    pub(crate) msg_ops: msg_gate::MsgOpStripes,
    pub(crate) rr_cell: AtomicUsize,
    pub(crate) ready_count: AtomicUsize,
    pub(crate) inflight_count: AtomicUsize,
    pub(crate) delayed_count: AtomicUsize,
    pub(crate) move_claim_count: AtomicUsize,
    pub(crate) move_claim_epoch: AtomicU64,
    pub(crate) fenced: AtomicBool,
    pub(crate) write_fence: parking_lot::RwLock<bool>,
    /// The clock sample cold open classified this queue's records with.
    pub(crate) recovered_at_ms: u64,
    /// Held across a cell's refill or exact claim, so a spilled record is accounted once.
    /// Taken before `msg_ops` and the cell shard.
    pub(crate) refill_gates: [Mutex<()>; NUM_CELLS],
}

#[derive(Clone, Debug)]
pub struct ExpiredDlqCandidate {
    pub cell: u16,
    pub seq: u64,
    pub receipt_gen: u64,
    pub record: StoredMessageRecord,
    pub raw: Vec<u8>,
}

impl QueueRuntime {
    pub(crate) fn timer_spec(
        &self,
        cell: u16,
        seq: u64,
        receipt_gen: u64,
        kind: TimerKind,
    ) -> TimerSpec {
        TimerSpec {
            queue_pk: self.pk.clone(),
            queue_generation: self.generation,
            cell,
            seq,
            receipt_gen,
            kind,
        }
    }

    pub(crate) fn cancel_timers(&self, timers: impl IntoIterator<Item = u64>) {
        let mut iter = timers.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let mut w = self.wheel.lock();
        for tid in iter {
            w.cancel(tid);
        }
    }

    fn schedule_refill_if_earlier(&self, shard: &mut CellShard, cell: u16, deadline: u64) -> bool {
        if shard
            .earliest_spilled_delay_ms
            .is_some_and(|cur| deadline >= cur)
        {
            return false;
        }
        shard.earliest_spilled_delay_ms = Some(deadline);
        let old_refill = shard.refill_timer_id.take();
        let mut w = self.wheel.lock();
        if let Some(old) = old_refill {
            w.cancel(old);
        }
        shard.refill_timer_id =
            Some(w.schedule(deadline, self.timer_spec(cell, 0, 0, TimerKind::CellRefill)));
        true
    }

    pub fn open(
        queue: &QueueRecord,
        durable: CellDurableStore,
        wheel: Arc<Mutex<TimingWheel>>,
        wheel_wake: Arc<Notify>,
        clock: Arc<dyn Clock>,
    ) -> SqsResult<Self> {
        Self::open_with_resident_cap(
            queue,
            durable,
            wheel,
            wheel_wake,
            clock,
            DEFAULT_MAX_RESIDENT_PER_CELL,
        )
    }

    pub fn resident_message_count(&self) -> usize {
        self.cells.iter().map(|c| c.lock().msgs.len()).sum()
    }

    pub fn approximate_counts(&self) -> (usize, usize, usize) {
        (
            self.ready_count.load(Ordering::Relaxed),
            self.inflight_count.load(Ordering::Relaxed),
            self.delayed_count.load(Ordering::Relaxed),
        )
    }

    pub fn send_message<'a>(
        &self,
        queue: &QueueRecord,
        req: impl Into<SendMessageInput<'a>>,
    ) -> SqsResult<SendMessageResp> {
        self.send_message_inner(queue, req.into(), None)
    }

    pub(crate) fn send_message_by_id<'a>(
        &self,
        queue: &QueueRecord,
        req: impl Into<SendMessageInput<'a>>,
        dedup_id: &str,
    ) -> SqsResult<()> {
        self.send_message_inner(queue, req.into(), Some(dedup_id))
            .map(|_| ())
    }

    fn send_message_inner(
        &self,
        queue: &QueueRecord,
        req: SendMessageInput<'_>,
        durable_dedup_id: Option<&str>,
    ) -> SqsResult<SendMessageResp> {
        let _write_guard = self.acquire_write_guard()?;
        let body_len = req.message_body.len();
        if body_len > queue.max_message_size {
            return Err(SqsError::invalid_param(format!(
                "Message size {body_len} exceeds queue MaximumMessageSize {}",
                queue.max_message_size
            )));
        }

        let delay_secs = req.delay_seconds.unwrap_or(queue.delay_seconds);
        if delay_secs > contracts::sqs::MAX_DELAY_SECS {
            return Err(SqsError::invalid_param("DelaySeconds must be 0..=900"));
        }

        let md5_body = md5_of_body(req.message_body);
        let md5_attrs = md5_of_attributes(req.message_attributes);
        let md5_sys = md5_of_attributes(req.message_system_attributes);

        let (group_id, fifo_dedup_id) = if queue.fifo {
            let group = req
                .message_group_id
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SqsError::missing_param(
                        "The request must contain the parameter MessageGroupId.",
                    )
                })?;
            if delay_secs > 0 && req.delay_seconds.is_some() {
                return Err(SqsError::invalid_param(
                    "Value for parameter DelaySeconds is invalid for FIFO queues",
                ));
            }
            let dedup_id = match req
                .message_deduplication_id
                .filter(|s| !s.is_empty())
                .or(durable_dedup_id)
            {
                Some(d) => d.to_owned(),
                None if queue.content_based_dedup => {
                    let hash = Sha256::digest(req.message_body.as_bytes());
                    model::hex::encode(hash.as_slice())
                }
                None => {
                    return Err(SqsError::invalid_param(
                        "The queue should either have ContentBasedDeduplication enabled or MessageDeduplicationId provided explicitly",
                    ));
                }
            };
            (Some(group.to_owned()), Some(dedup_id))
        } else {
            (req.message_group_id.map(str::to_owned), None)
        };
        let dedup_info = if let Some(id) = durable_dedup_id {
            Some((
                transfer_key(&self.qhash, id),
                contracts::sqs::DURABLE_SEND_DEDUP_LIFETIME_MS,
            ))
        } else {
            let scope = group_id
                .as_deref()
                .filter(|_| queue.dedup_scope == "messageGroup");
            fifo_dedup_id.as_deref().map(|id| {
                (
                    dedup_key(&self.qhash, scope.unwrap_or_default(), id),
                    FIFO_DEDUP_WINDOW_MS,
                )
            })
        };

        let max_attempts = if dedup_info.is_some() {
            MAX_CONDITIONAL_SEND_ATTEMPTS
        } else {
            1
        };

        // Lock order: write_fence -> (FIFO group publish stripe | per-message op stripe)
        // -> cell shard -> timing wheel.
        let _publish_guard = group_id
            .as_deref()
            .filter(|_| queue.fifo)
            .map(|g| self.fifo_publish.lock_key(g));
        for _ in 0..max_attempts {
            let now = self.clock.now_ms();
            let expected_dedup_raw = if let Some((ref dkey, _)) = dedup_info {
                match self.durable.get_dedup_raw(dkey)? {
                    Some((existing, _)) if existing.expires_at_ms > now => {
                        return Ok(existing.into());
                    }
                    Some((_, raw)) => Some(raw),
                    None => None,
                }
            } else {
                None
            };

            let (seq, fifo_ticket) = match group_id.as_deref() {
                Some(g) if queue.fifo => {
                    let (seq, ticket) = self.begin_fifo_publish(g)?;
                    (seq, Some(ticket))
                }
                _ => (self.next_seq.fetch_add(1, Ordering::Relaxed), None),
            };
            let cell_idx = match &group_id {
                Some(g) if queue.fifo => {
                    let h = blake3::hash(g.as_bytes());
                    usize::from(h.as_bytes()[0]) % NUM_CELLS
                }
                _ => self.rr_cell.fetch_add(1, Ordering::Relaxed) % NUM_CELLS,
            };
            let cell = cell_idx as u16;
            // Exact Standard cursor selection can observe the durable row before runtime
            // publication. Use the same message gate through both commit and publication.
            let _standard_op = (!queue.fifo).then(|| self.msg_ops.lock(cell_idx, seq));
            let sequence_number = fifo_ticket.as_ref().map(|_| format!("{seq:020}"));
            let message_id = refill::format_message_id(
                &self.logical_queue_hash,
                cell,
                seq,
                now,
                group_id.as_deref(),
                &md5_body,
            );
            let (payload, slab_guard) = self.durable.store_payload_staged(req.message_body)?;
            let visible_at_ms = now.saturating_add(u64::from(delay_secs) * 1000);

            let stored = StoredMessageRecordRef {
                seq,
                cell,
                message_id: &message_id,
                sent_ts_ms: now,
                visible_at_ms,
                receive_count: 0,
                first_receive_ts_ms: None,
                last_receive_ts_ms: None,
                receipt_gen: initial_receipt_gen(),
                move_claim: MoveClaim::None,
                execution: None,
                group_id: group_id.as_deref(),
                dedup_id: fifo_dedup_id.as_deref(),
                sequence_number: sequence_number.as_deref(),
                md5_of_body: &md5_body,
                md5_of_attributes: md5_attrs.as_deref(),
                md5_of_system_attributes: md5_sys.as_deref(),
                message_attributes: req.message_attributes,
                message_system_attributes: req.message_system_attributes,
                payload: &payload,
            };

            if let Some((dkey, dedup_window_ms)) = &dedup_info {
                let dedup_rec = StoredDedupRecordRef {
                    expires_at_ms: now.saturating_add(*dedup_window_ms),
                    message_id: &message_id,
                    sequence_number: sequence_number.as_deref(),
                    md5_of_body: &md5_body,
                    md5_of_attributes: md5_attrs.as_deref(),
                    md5_of_system_attributes: md5_sys.as_deref(),
                };
                let head_cas = fifo_ticket.as_ref().map(|ticket| fifo_order::GroupHeadCas {
                    key: &ticket.head_key,
                    expected_raw: ticket.expected_raw.as_deref(),
                    next: codec::StoredGroupHeadRecord {
                        last_seq: seq,
                        writer_id: self.writer_id,
                    },
                });
                let committed = self.durable.put_message_with_dedup_ref(
                    &self.live,
                    &stored,
                    dkey,
                    &dedup_rec,
                    expected_dedup_raw.as_deref(),
                    head_cas.as_ref(),
                )?;
                if !committed {
                    drop(slab_guard);
                    let recheck_now = self.clock.now_ms();
                    if let Some(winner) = self.durable.get_dedup(dkey)?
                        && winner.expires_at_ms > recheck_now
                    {
                        return Ok(winner.into());
                    }
                    self.resync_sequences_from_store()?;
                    std::thread::yield_now();
                    continue;
                }
            } else {
                self.durable.put_message_ref(&self.live, &stored)?;
            }

            let _ = slab_guard.disarm_after_kv_commit();

            let mut wake_wheel = false;
            {
                let mut shard = self.cells[cell_idx].lock();
                if let (Some(floor), Some(g)) = (
                    fifo_ticket.as_ref().and_then(|t| t.foreign_floor),
                    group_id.as_deref(),
                ) {
                    shard.raise_fifo_floor(g, floor);
                }
                if shard.spill_cursor_seq.is_none()
                    && shard.non_inflight_count() < self.max_resident_per_cell
                {
                    let (state, visibility_timer_id) = if delay_secs > 0 {
                        let tid = self.wheel.lock().schedule(
                            visible_at_ms,
                            self.timer_spec(
                                cell,
                                seq,
                                initial_receipt_gen(),
                                TimerKind::DelayPromote,
                            ),
                        );
                        wake_wheel = true;
                        self.delayed_count.fetch_add(1, Ordering::Relaxed);
                        enqueue_delayed_in_shard(&mut shard, queue.fifo, seq, group_id.as_deref());
                        (MsgState::Delayed, Some(tid))
                    } else {
                        enqueue_ready_in_shard(&mut shard, queue.fifo, seq, group_id.as_deref());
                        self.ready_count.fetch_add(1, Ordering::Relaxed);
                        (MsgState::Ready, None)
                    };
                    shard.insert_msg(
                        seq,
                        MsgIndex {
                            group_id,
                            state,
                            receipt_gen: initial_receipt_gen(),
                            visibility_timer_id,
                            visible_at_ms,
                            move_claim: MoveClaim::None,
                        },
                    );
                } else {
                    shard.record_spill(seq);
                    let charge = if refill::spill_is_delayed(&stored, self.recovered_at_ms) {
                        &self.delayed_count
                    } else {
                        &self.ready_count
                    };
                    charge.fetch_add(1, Ordering::Relaxed);
                    if delay_secs > 0 {
                        wake_wheel |=
                            self.schedule_refill_if_earlier(&mut shard, cell, visible_at_ms);
                    }
                }
            }

            if wake_wheel {
                self.wheel_wake.notify_one();
            }

            if delay_secs == 0 {
                self.waiters.notify_waiters();
            }

            return Ok(SendMessageResp {
                message_id,
                md5_of_message_body: md5_body,
                md5_of_message_attributes: md5_attrs,
                md5_of_message_system_attributes: md5_sys,
                sequence_number,
            });
        }

        Err(SqsError::internal(
            "Conditional send commit retry limit exceeded",
        ))
    }

    fn resync_sequences_from_store(&self) -> SqsResult<()> {
        let (max_seq, max_fifo_seq) = self.durable.max_queue_sequences(&self.qhash)?;
        self.next_seq.fetch_max(
            max_seq.max(max_fifo_seq).saturating_add(1),
            Ordering::Relaxed,
        );
        Ok(())
    }

    pub fn purge(&self) -> SqsResult<()> {
        if self.is_fenced() {
            return Err(SqsError::non_existent_queue());
        }
        let fenced = self.write_fence.write();
        if *fenced {
            return Err(SqsError::non_existent_queue());
        }
        self.durable
            .purge_records(&self.qhash, self.recovered_at_ms, |row| {
                if !self.forget_index(row.cell_idx, row.seq, None, true) {
                    let count = if row.delayed {
                        &self.delayed_count
                    } else {
                        &self.ready_count
                    };
                    let _ = refill::uncharge(count);
                }
            })?;
        self.clear_resident();
        Ok(())
    }

    pub(super) fn clear_resident(&self) {
        let mut timers = Vec::new();
        for cell_lock in &self.cells {
            let mut shard = cell_lock.lock();
            for (_, idx) in shard.msgs.drain() {
                if let Some(t) = idx.visibility_timer_id {
                    timers.push(t);
                }
            }
            if let Some(t) = shard.refill_timer_id.take() {
                timers.push(t);
            }
            shard.standard_ready.clear();
            shard.fifo_groups.clear();
            shard.fifo_group_order.clear();
            shard.fifo_floor.clear();
            shard.spill_cursor_seq = None;
            shard.delayed_retry_seq = None;
            shard.pending_spill_seq = None;
            shard.earliest_spilled_delay_ms = None;
        }
        self.cancel_timers(timers);
        self.ready_count.store(0, Ordering::Relaxed);
        self.inflight_count.store(0, Ordering::Relaxed);
        self.delayed_count.store(0, Ordering::Relaxed);
        self.receive_attempts.clear();
        self.reset_move_claims();
    }
}
