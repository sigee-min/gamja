//! Durable per-`MessageGroupId` FIFO ordering authority shared by every writer of a queue store.
//!
//! Each FIFO group owns one durable head record (`SQS1\0g\0 || qhash || blake3(group)[..16]`)
//! holding the highest committed message `seq` of the group and the writer that committed it.
//! A send commits its message, dedup record, and the advanced head in one conditional KV batch
//! guarded on the head bytes it observed, so durable commit order equals SequenceNumber order
//! per group across every `QueueRuntime` sharing the store (`seq` *is* the SequenceNumber).
//!
//! Receive visibility is gated by the same authority: when a send observed a head committed by
//! a different writer, the cell records that foreign floor and no later message of the group is
//! delivered while an earlier durable message of the group is still unknown to this runtime.
//!
//! Lock order: `write_fence` -> (`FifoPublishStripes` | `MsgOpStripes`) -> cell shard -> timing
//! wheel. Receive, ack, timers, and refill never take a publish stripe.

use super::{
    CellShard, MsgState, QueueRuntime, TentativePopGuard,
    codec::{CellKvRecord, StoredGroupHeadRecord, decode_cell_record},
    store::CellDurableStore,
};
use contracts::sqs::{SqsError, SqsResult};
use parking_lot::{Mutex, MutexGuard};
use std::sync::atomic::{AtomicU64, Ordering};

const GROUP_HEAD_TAG: &[u8] = b"SQS1\0g\0";
const FIFO_PUBLISH_STRIPES: usize = 64;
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

/// Fixed in-process publish stripes serializing head read, durable commit, and lane append of
/// one FIFO group so lane append order equals durable commit order inside a runtime.
pub(crate) struct FifoPublishStripes {
    stripes: Box<[Mutex<()>]>,
}

impl FifoPublishStripes {
    pub(crate) fn new() -> Self {
        Self {
            stripes: (0..FIFO_PUBLISH_STRIPES).map(|_| Mutex::new(())).collect(),
        }
    }

    pub(crate) fn lock(&self, group: &str) -> MutexGuard<'_, ()> {
        let h = blake3::hash(group.as_bytes());
        self.stripes[usize::from(h.as_bytes()[0]) % self.stripes.len()].lock()
    }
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
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        snap.get_with(key, |slice| match decode_cell_record(slice)? {
            CellKvRecord::GroupHead(head) => Ok((head, slice.to_vec())),
            CellKvRecord::Message(_) | CellKvRecord::Dedup(_) => Err(model::Error::corruption(
                "expected SQS FIFO group head record",
            )),
        })
        .map_err(SqsError::from_model_error)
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
    /// (written by another runtime) that this runtime has not loaded, requeueing them in order.
    ///
    /// Every popped message of a floored group is checked, not just the first: a batch may pop
    /// `[1, 3]` of an interleaved `A -> B -> A` group while the foreign `2` is still unknown here.
    pub(crate) fn gate_fifo_predecessors(
        &self,
        cell_idx: usize,
        popped: &mut Vec<(u64, u64, Option<String>)>,
        reservation: &mut TentativePopGuard<'_>,
    ) -> SqsResult<()> {
        // (group, foreign floor, highest popped seq of the group)
        let floored: Vec<(String, u64, u64)> = {
            let shard = self.cells[cell_idx].lock();
            let mut out: Vec<(String, u64, u64)> = Vec::new();
            for (seq, _, group) in popped.iter() {
                let Some(g) = group else { continue };
                if let Some(entry) = out.iter_mut().find(|(og, _, _)| og == g) {
                    entry.2 = entry.2.max(*seq);
                } else if let Some(&floor) = shard.fifo_foreign_floor.get(g) {
                    out.push((g.clone(), floor, *seq));
                }
            }
            out
        };
        for (group, floor, max_popped) in floored {
            let bound = floor.min(max_popped.saturating_sub(1));
            match self.lowest_unknown_predecessor(cell_idx, &group, bound)? {
                Some(unknown) => {
                    let (blocked, kept): (Vec<_>, Vec<_>) =
                        std::mem::take(popped).into_iter().partition(|(seq, _, g)| {
                            *seq > unknown && g.as_deref() == Some(group.as_str())
                        });
                    *popped = kept;
                    self.requeue_gated(cell_idx, &blocked, reservation);
                }
                None if bound == floor => {
                    let mut shard = self.cells[cell_idx].lock();
                    if shard.fifo_foreign_floor.get(&group) == Some(&floor) {
                        shard.fifo_foreign_floor.remove(&group);
                    }
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Lowest durable `seq <= bound` of `group` in this cell that is not loaded in the shard.
    fn lowest_unknown_predecessor(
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
                // Pages ascend by `seq`, so the first unknown candidate is the lowest one.
                if let Some(&unknown) = candidates.iter().find(|s| !shard.msgs.contains_key(s)) {
                    return Ok(Some(unknown));
                }
            }
            match page.last() {
                Some(last) if !done => start = last.seq.saturating_add(1),
                _ => return Ok(None),
            }
        }
    }

    /// Return gated messages to their lanes without waking long pollers: the group stays
    /// blocked until the earlier message is resolved, so a wake-up would only spin.
    fn requeue_gated(
        &self,
        cell_idx: usize,
        items: &[(u64, u64, Option<String>)],
        reservation: &mut TentativePopGuard<'_>,
    ) {
        if items.is_empty() {
            return;
        }
        let (restored, restored_claims) = {
            let mut shard = self.cells[cell_idx].lock();
            reservation.release_in_shard(&mut shard, items.len());
            restore_gated_in_shard(&mut shard, items)
        };
        self.inflight_count.fetch_sub(restored, Ordering::Relaxed);
        self.ready_count.fetch_add(restored, Ordering::Relaxed);
        if restored_claims > 0 {
            self.finish_move_claims(restored_claims);
            self.waiters.notify_waiters();
        }
    }
}

/// Flip still-inflight gated messages back to ready and re-insert them at their sorted lane
/// position. The shard lock was released during the predecessor scan, so a concurrent refill
/// or delay promotion may already have inserted a lower `seq` that must stay ahead of them.
/// Returns `(restored_messages, restored_move_claims)`.
fn restore_gated_in_shard(
    shard: &mut CellShard,
    items: &[(u64, u64, Option<String>)],
) -> (usize, usize) {
    let mut restored = 0usize;
    let mut restored_claims = 0usize;
    for (seq, _, group) in items {
        let Some(g) = group else { continue };
        match shard.msgs.get_mut(seq) {
            Some(idx) if idx.state == MsgState::Inflight => {
                idx.state = MsgState::Ready;
                if std::mem::replace(&mut idx.move_claim, super::codec::MoveClaim::None)
                    != super::codec::MoveClaim::None
                {
                    restored_claims += 1;
                }
            }
            _ => continue,
        }
        if let Some(lane) = shard.fifo_groups.get_mut(g.as_str()) {
            lane.inflight_count = lane.inflight_count.saturating_sub(1);
        }
        enqueue_ready_in_shard(shard, true, *seq, Some(g));
        restored += 1;
    }
    (restored, restored_claims)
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
        let is_new = !shard.fifo_groups.contains_key(g);
        let ready = &mut shard.fifo_groups.entry(g.to_owned()).or_default().ready;
        let pos = ready.partition_point(|&s| s < seq);
        ready.insert(pos, seq);
        if is_new {
            shard.fifo_group_order.push_back(g.to_owned());
        }
    } else {
        shard.standard_ready.push_back(seq);
    }
}

