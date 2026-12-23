//! Durable per-`MessageGroupId` FIFO ordering authority shared by every writer of a queue store.
//!
//! Each FIFO group owns one durable head record (`SQS1\0g\0 || qhash || blake3(group)[..16]`)
//! holding the highest committed message `seq` of the group and the writer that committed it.
//! A send commits its message, dedup record, and the advanced head in one conditional KV batch
//! guarded on the head bytes it observed, so durable commit order equals SequenceNumber order
//! per group across every `QueueRuntime` sharing the store (`seq` *is* the SequenceNumber).
//!
//! Delivery is gated by the same authority: the lane of a group keeps its resident delayed
//! messages, the lowest of which holds every later one. Where a durable message may be missing
//! from the runtime (a send observed another writer's head, or a delayed one stayed in the store)
//! the cell records a floor, and no later message is delivered or loaded past an earlier one that
//! is delayed or not loaded.
//!
//! Lock order: `write_fence` -> (`fifo_publish` | `MsgOpStripes`) -> cell shard -> timing
//! wheel. Receive, ack, timers, and refill never take a publish stripe.

use super::{
    CellShard, FifoGroupLane, MsgState, QueueRuntime, TentativePopGuard,
    codec::{CellKvRecord, StoredGroupHeadRecord},
    store::CellDurableStore,
};
use contracts::sqs::{SqsError, SqsResult};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
};

const GROUP_HEAD_TAG: &[u8] = b"SQS1\0g\0";
const PREDECESSOR_SCAN_PAGE: usize = 128;

pub fn group_head_prefix(qhash: &[u8; 8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(GROUP_HEAD_TAG.len() + 8);
    k.extend_from_slice(GROUP_HEAD_TAG);
    k.extend_from_slice(qhash);
    k
}

pub fn group_head_key(qhash: &[u8; 8], group: &str) -> Vec<u8> {
    let mut k = group_head_prefix(qhash);
    k.extend_from_slice(&blake3::hash(group.as_bytes()).as_bytes()[..16]);
    k
}

/// Conditional group-head transition committed atomically with a FIFO message.
pub struct GroupHeadCas<'a> {
    pub key: &'a [u8],
    /// Exact head bytes observed before sequence assignment (`None` = head must be absent).
    pub expected_raw: Option<&'a [u8]>,
    pub next: StoredGroupHeadRecord,
}

/// Head observation taken under the group's publish stripe before sequence assignment.
pub(crate) struct FifoPublishTicket {
    pub(crate) head_key: Vec<u8>,
    pub(crate) expected_raw: Option<Vec<u8>>,
    /// Highest committed `seq` of the group written by another runtime, if the head is foreign.
    pub(crate) foreign_floor: Option<u64>,
}

/// Process-unique writer identity distinguishing runtimes that share one queue store.
pub(crate) fn new_writer_id(queue_pk: &str, now_ms: u64) -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut h = blake3::Hasher::new();
    h.update(queue_pk.as_bytes());
    h.update(&now_ms.to_be_bytes());
    h.update(&std::process::id().to_be_bytes());
    h.update(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&h.finalize().as_bytes()[..8]);
    u64::from_be_bytes(out)
}

impl CellDurableStore {
    pub(crate) fn get_group_head_raw(
        &self,
        key: &[u8],
    ) -> SqsResult<Option<(StoredGroupHeadRecord, Vec<u8>)>> {
        self.get_record_raw(
            key,
            "expected SQS FIFO group head record",
            |rec| match rec {
                CellKvRecord::GroupHead(head) => Some(head),
                _ => None,
            },
        )
    }

    /// Delete every FIFO group head of `qhash` in bounded 256-key batches.
    pub(crate) fn purge_group_heads(&self, qhash: &[u8; 8]) -> SqsResult<()> {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(256);
        let mut callback_err: Option<SqsError> = None;
        snap.scan_prefix_iter(&group_head_prefix(qhash), 128)
            .visit(|key, _| {
                if callback_err.is_some() {
                    return Ok(());
                }
                keys.push(key.to_vec());
                if keys.len() >= 256 {
                    if let Err(e) = self.delete_keys_batch(&keys) {
                        callback_err = Some(e);
                    }
                    keys.clear();
                }
                Ok(())
            })
            .map_err(SqsError::from_model_error)?;
        if let Some(err) = callback_err {
            return Err(err);
        }
        if !keys.is_empty() {
            self.delete_keys_batch(&keys)?;
        }
        Ok(())
    }
}

impl QueueRuntime {
    /// Observe the durable group head and allocate a `seq` strictly above it. Callers hold the
    /// group's publish stripe and commit with [`GroupHeadCas`] built from the returned ticket.
    pub(crate) fn begin_fifo_publish(&self, group: &str) -> SqsResult<(u64, FifoPublishTicket)> {
        let head_key = group_head_key(&self.qhash, group);
        let observed = self.durable.get_group_head_raw(&head_key)?;
        let mut foreign_floor = None;
        if let Some((head, _)) = &observed {
            self.next_seq
                .fetch_max(head.last_seq.saturating_add(1), Ordering::Relaxed);
            if head.writer_id != self.writer_id {
                foreign_floor = Some(head.last_seq);
            }
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        Ok((
            seq,
            FifoPublishTicket {
                head_key,
                expected_raw: observed.map(|(_, raw)| raw),
                foreign_floor,
            },
        ))
    }

    /// Withhold popped FIFO messages that sit above an earlier durable message of their group
    /// that is delayed or not loaded, returning them to the store.
    ///
    /// Every popped message of a floored group is checked, not just the first: a batch may pop
    /// `[1, 3]` of an interleaved `A -> B -> A` group while the foreign `2` is still unknown here.
    pub(crate) fn gate_fifo_predecessors(
        &self,
        cell_idx: usize,
        popped: &mut Vec<(u64, u64, Option<String>)>,
        reservation: &mut TentativePopGuard<'_>,
    ) -> SqsResult<bool> {
        let mut gated = false;
        // (group, floor, highest popped seq of the group)
        let floored: Vec<(String, u64, u64)> = {
            let shard = self.cells[cell_idx].lock();
            let mut out: Vec<(String, u64, u64)> = Vec::new();
            for (seq, _, group) in popped.iter() {
                let Some(g) = group else { continue };
                if let Some(entry) = out.iter_mut().find(|(og, _, _)| og == g) {
                    entry.2 = entry.2.max(*seq);
                } else if let Some(&floor) = shard.fifo_floor.get(g) {
                    out.push((g.clone(), floor, *seq));
                }
            }
            out
        };
        for (group, floor, max_popped) in floored {
            let bound = floor.min(max_popped.saturating_sub(1));
            match self.lowest_held_predecessor(cell_idx, &group, bound)? {
                Some(held) => {
                    let (blocked, kept): (Vec<_>, Vec<_>) =
                        std::mem::take(popped).into_iter().partition(|(seq, _, g)| {
                            *seq > held && g.as_deref() == Some(group.as_str())
                        });
                    *popped = kept;
                    self.spill_gated(cell_idx, (&group, held), &blocked, reservation)?;
                    gated = true;
                }
                None if bound == floor => {
                    let mut shard = self.cells[cell_idx].lock();
                    if shard.fifo_floor.get(&group) == Some(&floor) {
                        shard.fifo_floor.remove(&group);
                    }
                }
                None => {}
            }
        }
        Ok(gated)
    }

    /// Whether a refill must leave `seq` in the store because an earlier message of its group is
    /// delayed or not loaded. `holds` caches the answer per group for one ascending scan.
    pub(super) fn is_held(
        &self,
        cell_idx: usize,
        holds: &mut HashMap<String, Option<u64>>,
        group: &str,
        seq: u64,
    ) -> SqsResult<bool> {
        if let Some(hold) = holds.get(group) {
            return Ok(hold.is_some_and(|held| held < seq));
        }
        let (resident, floor) = {
            let shard = self.cells[cell_idx].lock();
            let lane = shard.fifo_groups.get(group);
            let resident = lane.and_then(|l| l.delayed.first().copied());
            (resident, shard.fifo_floor.get(group).copied())
        };
        let mut hold = resident.filter(|&held| held < seq);
        if hold.is_none()
            && let Some(floor) = floor
        {
            let bound = floor.min(seq.saturating_sub(1));
            hold = self.lowest_held_predecessor(cell_idx, group, bound)?;
        }
        holds.insert(group.to_owned(), hold);
        Ok(hold.is_some_and(|held| held < seq))
    }

    /// Lowest durable `seq <= bound` of `group` in this cell that is delayed or not loaded.
    fn lowest_held_predecessor(
        &self,
        cell_idx: usize,
        group: &str,
        bound: u64,
    ) -> SqsResult<Option<u64>> {
        let mut start = 0u64;
        loop {
            let (page, more) = self.durable.scan_cell_messages_from(
                &self.qhash,
                cell_idx as u16,
                start,
                PREDECESSOR_SCAN_PAGE,
            )?;
            let mut done = !more;
            let mut candidates = Vec::new();
            for m in &page {
                if m.seq > bound {
                    done = true;
                    break;
                }
                if m.group_id.as_deref() == Some(group) {
                    candidates.push(m.seq);
                }
            }
            if !candidates.is_empty() {
                let shard = self.cells[cell_idx].lock();
                // Pages ascend by `seq`, so the first held candidate is the lowest one.
                if let Some(&held) = candidates.iter().find(|s| {
                    let entry = shard.msgs.get(s);
                    entry.is_none_or(|idx| idx.state == MsgState::Delayed)
                }) {
                    return Ok(Some(held));
                }
            }
            match page.last() {
                Some(last) if !done => start = last.seq.saturating_add(1),
                _ => return Ok(None),
            }
        }
    }

    /// Return every resident message of the group behind `held` to the store, so a refill can
    /// load the earlier one into the freed slots. Long pollers are not woken: the group stays
    /// blocked, so a wake-up would only spin.
    fn spill_gated(
        &self,
        cell_idx: usize,
        (group, held): (&str, u64),
        popped: &[(u64, u64, Option<String>)],
        reservation: &mut TentativePopGuard<'_>,
    ) -> SqsResult<()> {
        let _gate = self.refill_gates[cell_idx].lock();
        let (mut spilled, mut claims) = (Vec::new(), 0usize);
        let restored = {
            let mut shard = self.cells[cell_idx].lock();
            reservation.release_in_shard(&mut shard, popped.len());
            for (seq, _, _) in popped {
                if let Some(idx) = shard.msgs.get(seq)
                    && idx.state == MsgState::Inflight
                {
                    claims += usize::from(idx.move_claim != super::codec::MoveClaim::None);
                    spilled.push(*seq);
                }
            }
            let restored = spilled.len();
            if let Some(lane) = shard.fifo_groups.get_mut(group) {
                lane.inflight_count = lane.inflight_count.saturating_sub(restored);
                let behind = lane.ready.partition_point(|&s| s < held);
                spilled.extend(lane.ready.split_off(behind));
            }
            for &seq in &spilled {
                shard.msgs.remove(&seq);
                shard.record_spill(seq);
            }
            restored
        };
        self.inflight_count.fetch_sub(restored, Ordering::Relaxed);
        self.ready_count.fetch_add(restored, Ordering::Relaxed);
        if claims > 0 {
            self.finish_move_claims(claims);
            self.waiters.notify_waiters();
        }
        let mut charged = Ok(());
        for seq in spilled {
            charged = charged.and(self.charge_spilled(cell_idx as u16, seq, false));
        }
        charged
    }
}

/// Append a ready message to its lane. FIFO lanes stay sorted by `seq` (= SequenceNumber)
/// whatever order sends, refills, and visibility expiries arrive in.
pub(crate) fn enqueue_ready_in_shard(
    shard: &mut CellShard,
    fifo: bool,
    seq: u64,
    group_id: Option<&str>,
) {
    if fifo && let Some(g) = group_id {
        let lane = lane_mut(shard, g);
        lane.delayed.remove(&seq);
        let pos = lane.ready.partition_point(|&s| s < seq);
        lane.ready.insert(pos, seq);
    } else {
        shard.standard_ready.push_back(seq);
    }
}

/// Record a resident delayed message in its FIFO lane, where it holds the later ones.
pub(crate) fn enqueue_delayed_in_shard(
    shard: &mut CellShard,
    fifo: bool,
    seq: u64,
    group_id: Option<&str>,
) {
    if fifo && let Some(g) = group_id {
        lane_mut(shard, g).delayed.insert(seq);
    }
}

fn lane_mut<'a>(shard: &'a mut CellShard, group: &str) -> &'a mut FifoGroupLane {
    if !shard.fifo_groups.contains_key(group) {
        shard.fifo_group_order.push_back(group.to_owned());
    }
    shard.fifo_groups.entry(group.to_owned()).or_default()
}
