//! Bounded, queue-incarnation-scoped `ReceiveRequestAttemptId` tracking and retry serialization
//! for FIFO SQS queues.
//!
//! Lock order across `QueueRuntime`:
//! `write_fence` -> `attempt_gates` -> (`fifo_publish` | `msg_ops[ascending]`) -> `cells[cell_idx]`
//! -> (`wheel` | `receive_attempts`).
//! `receive_attempts` is a strict leaf lock and never acquires any other lock while held.

use contracts::sqs::{SqsError, SqsResult};
use parking_lot::{Mutex, MutexGuard};
use std::{
    collections::{HashMap, VecDeque},
    sync::atomic::{AtomicUsize, Ordering},
};

/// AWS SQS `ReceiveRequestAttemptId` deduplication window: 5 minutes from the original receive.
pub const RECEIVE_ATTEMPT_WINDOW_MS: u64 = 300_000;
/// Hard per-queue upper bound on concurrently retained receive attempts.
pub const DEFAULT_MAX_RECEIVE_ATTEMPTS_PER_QUEUE: usize = 1024;
/// AWS SQS maximum length for `ReceiveRequestAttemptId`.
pub const MAX_RECEIVE_REQUEST_ATTEMPT_ID_LEN: usize = 128;

const ATTEMPT_GATE_STRIPES: usize = 64;

/// Validate `ReceiveRequestAttemptId` consistently across JSON, Query, and internal callers:
/// only allowed on FIFO queues, 1..=128 printable ASCII graphic characters (`0x21..=0x7E`).
pub(crate) fn validate_receive_request_attempt_id(fifo: bool, attempt_id: &str) -> SqsResult<()> {
    if !fifo {
        return Err(SqsError::invalid_param(
            "ReceiveRequestAttemptId can only be specified for FIFO queues",
        ));
    }
    if attempt_id.is_empty()
        || attempt_id.len() > MAX_RECEIVE_REQUEST_ATTEMPT_ID_LEN
        || !attempt_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(SqsError::invalid_param(
            "ReceiveRequestAttemptId must be 1 to 128 alphanumeric or ASCII punctuation characters",
        ));
    }
    Ok(())
}

/// Fixed stripe table serializing concurrent `ReceiveMessage` retries sharing an attempt ID
/// without per-request allocations.
pub(crate) struct AttemptGates {
    stripes: [Mutex<()>; ATTEMPT_GATE_STRIPES],
}

impl AttemptGates {
    pub(crate) fn new() -> Self {
        Self {
            stripes: std::array::from_fn(|_| Mutex::new(())),
        }
    }

    pub(crate) fn lock(&self, attempt_id: &str) -> MutexGuard<'_, ()> {
        let h = blake3::hash(attempt_id.as_bytes());
        self.stripes[usize::from(h.as_bytes()[0]) % ATTEMPT_GATE_STRIPES].lock()
    }
}

/// Lightweight per-message metadata captured from the original FIFO delivery (no body cached).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptItem {
    pub(crate) cell: u16,
    pub(crate) seq: u64,
    pub(crate) receipt_gen: u64,
    pub(crate) receive_count: u32,
    pub(crate) visibility_timer_id: u64,
    pub(crate) visible_at_ms: u64,
    pub(crate) message_id: String,
}

/// One replayable FIFO receive attempt owned by a single [`super::QueueRuntime`] incarnation.
#[derive(Clone, Debug)]
pub(crate) struct AttemptRecord {
    pub(crate) token: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) items: Vec<AttemptItem>,
}

struct ReceiveAttemptMap {
    next_token: u64,
    max_entries: usize,
    by_id: HashMap<String, AttemptRecord>,
    by_msg: HashMap<(u16, u64), String>,
    fifo_order: VecDeque<(u64, String)>,
}

impl ReceiveAttemptMap {
    fn new(max_entries: usize) -> Self {
        Self {
            next_token: 1,
            max_entries: max_entries.max(1),
            by_id: HashMap::new(),
            by_msg: HashMap::new(),
            fifo_order: VecDeque::new(),
        }
    }

    fn remove_by_id(&mut self, attempt_id: &str) -> bool {
        let Some(removed) = self.by_id.remove(attempt_id) else {
            return false;
        };
        for item in &removed.items {
            if self
                .by_msg
                .get(&(item.cell, item.seq))
                .is_some_and(|owner| owner == attempt_id)
            {
                self.by_msg.remove(&(item.cell, item.seq));
            }
        }
        true
    }

    fn prune_expired_front(&mut self, now_ms: u64) {
        while let Some((tok, id)) = self.fifo_order.front() {
            match self.by_id.get(id) {
                None => {
                    self.fifo_order.pop_front();
                }
                Some(entry) if entry.token != *tok => {
                    self.fifo_order.pop_front();
                }
                Some(entry) if entry.expires_at_ms <= now_ms => {
                    let id = id.clone();
                    self.fifo_order.pop_front();
                    self.remove_by_id(&id);
                }
                Some(_) => break,
            }
        }
    }

    fn evict_to_capacity(&mut self, now_ms: u64) {
        self.prune_expired_front(now_ms);
        if self.by_id.len() >= self.max_entries {
            // Handle non-monotonic clocks by scanning for any remaining expired attempts first.
            let expired: Vec<String> = self
                .by_id
                .iter()
                .filter(|(_, e)| e.expires_at_ms <= now_ms)
                .map(|(k, _)| k.clone())
                .collect();
            for id in expired {
                self.remove_by_id(&id);
            }
        }
        while self.by_id.len() >= self.max_entries {
            let Some((tok, id)) = self.fifo_order.pop_front() else {
                break;
            };
            if self.by_id.get(&id).is_some_and(|e| e.token == tok) {
                self.remove_by_id(&id);
            }
        }
    }

    fn maybe_compact_order(&mut self) {
        let cap = self.max_entries.saturating_mul(2).max(64);
        if self.fifo_order.len() <= cap {
            return;
        }
        self.fifo_order
            .retain(|(tok, id)| self.by_id.get(id).is_some_and(|e| e.token == *tok));
    }
}

/// Queue-incarnation-scoped bounded attempt table with a lock-free empty fast path.
pub(crate) struct ReceiveAttemptTable {
    len: AtomicUsize,
    inner: Mutex<ReceiveAttemptMap>,
}

impl ReceiveAttemptTable {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            len: AtomicUsize::new(0),
            inner: Mutex::new(ReceiveAttemptMap::new(max_entries)),
        }
    }

    /// Look up an active attempt, evicting it if the 5-minute window has elapsed.
    pub(crate) fn get(&self, attempt_id: &str, now_ms: u64) -> Option<AttemptRecord> {
        if self.len.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut map = self.inner.lock();
        let entry = map.by_id.get(attempt_id)?;
        if entry.expires_at_ms <= now_ms {
            map.remove_by_id(attempt_id);
            map.maybe_compact_order();
            self.len.store(map.by_id.len(), Ordering::Release);
            return None;
        }
        Some(entry.clone())
    }

    /// Re-verify under `msg_ops` that the attempt is still present, unchanged, and within window.
    pub(crate) fn is_live(&self, attempt_id: &str, token: u64, now_ms: u64) -> bool {
        if self.len.load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut map = self.inner.lock();
        match map.by_id.get(attempt_id) {
            Some(entry) if entry.token == token && entry.expires_at_ms > now_ms => true,
            Some(entry) if entry.token == token => {
                map.remove_by_id(attempt_id);
                map.maybe_compact_order();
                self.len.store(map.by_id.len(), Ordering::Release);
                false
            }
            _ => false,
        }
    }

    /// Record a freshly delivered non-empty FIFO batch, enforcing the hard entry bound.
    pub(crate) fn record(&self, attempt_id: &str, created_at_ms: u64, items: Vec<AttemptItem>) {
        if items.is_empty() {
            return;
        }
        let mut map = self.inner.lock();
        map.remove_by_id(attempt_id);
        map.evict_to_capacity(created_at_ms);

        for item in &items {
            if let Some(prev_owner) = map.by_msg.get(&(item.cell, item.seq)).cloned() {
                map.remove_by_id(&prev_owner);
            }
        }
        let token = map.next_token;
        map.next_token = map.next_token.wrapping_add(1).max(1);
        let expires_at_ms = created_at_ms.saturating_add(RECEIVE_ATTEMPT_WINDOW_MS);
        for item in &items {
            map.by_msg
                .insert((item.cell, item.seq), attempt_id.to_owned());
        }
        map.by_id.insert(
            attempt_id.to_owned(),
            AttemptRecord {
                token,
                expires_at_ms,
                items,
            },
        );
        map.fifo_order.push_back((token, attempt_id.to_owned()));
        map.maybe_compact_order();
        self.len.store(map.by_id.len(), Ordering::Release);
    }

    /// Update each item's `(visibility_timer_id, visible_at_ms)` after a successful replay without
    /// extending the original 5-minute deduplication window.
    pub(crate) fn update_replay(&self, attempt_id: &str, token: u64, updates: &[(u64, u64)]) {
        let mut map = self.inner.lock();
        if let Some(entry) = map.by_id.get_mut(attempt_id)
            && entry.token == token
            && entry.items.len() == updates.len()
        {
            for (item, &(tid, deadline)) in entry.items.iter_mut().zip(updates.iter()) {
                item.visibility_timer_id = tid;
                item.visible_at_ms = deadline;
            }
        }
    }

    /// Remove an attempt only if its token matches (never clobbers a newer replacement).
    pub(crate) fn remove_if_token(&self, attempt_id: &str, token: u64) {
        if self.len.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut map = self.inner.lock();
        if map.by_id.get(attempt_id).is_some_and(|e| e.token == token) {
            map.remove_by_id(attempt_id);
            map.maybe_compact_order();
            self.len.store(map.by_id.len(), Ordering::Release);
        }
    }

    /// Invalidate any attempt referencing `(cell, seq)` (delete, visibility change, expiry, DLQ).
    /// Lock-free when no attempts are tracked.
    pub(crate) fn invalidate_message(&self, cell: u16, seq: u64) {
        if self.len.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut map = self.inner.lock();
        if let Some(owner) = map.by_msg.remove(&(cell, seq)) {
            map.remove_by_id(&owner);
            map.maybe_compact_order();
            self.len.store(map.by_id.len(), Ordering::Release);
        }
    }

    /// Drop every attempt for this queue incarnation (`PurgeQueue` / `drain_writers`).
    pub(crate) fn clear(&self) {
        if self.len.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut map = self.inner.lock();
        map.by_id.clear();
        map.by_msg.clear();
        map.fifo_order.clear();
        self.len.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::sqs::SqsErrorCode;

    fn item(cell: u16, seq: u64) -> AttemptItem {
        AttemptItem {
            cell,
            seq,
            receipt_gen: 1,
            receive_count: 1,
            visibility_timer_id: seq + 100,
            visible_at_ms: 30_000,
            message_id: format!("m-{cell}-{seq}"),
        }
    }

    #[test]
    fn validation_rejects_standard_queues_and_malformed_ids() {
        assert_eq!(
            validate_receive_request_attempt_id(false, "valid-id")
                .unwrap_err()
                .code,
            SqsErrorCode::InvalidParameterValue
        );
        for bad in [
            "",
            "with space",
            "tab\tid",
            "nl\nid",
            "ctrl\x7fid",
            "utf8-✓",
            &"a".repeat(129),
        ] {
            assert_eq!(
                validate_receive_request_attempt_id(true, bad)
                    .unwrap_err()
                    .code,
                SqsErrorCode::InvalidParameterValue,
                "bad={bad:?}"
            );
        }
        let all_punct: String = (0x21u8..=0x7Eu8).map(char::from).collect();
        assert!(all_punct.len() <= 128);
        validate_receive_request_attempt_id(true, &all_punct).unwrap();
        validate_receive_request_attempt_id(true, &"a".repeat(128)).unwrap();
    }

    #[test]
    fn hard_bound_evicts_oldest_and_compacts_order_queue() {
        let table = ReceiveAttemptTable::new(3);
        for i in 1..=5u64 {
            table.record(&format!("a{i}"), i * 1_000, vec![item(0, i)]);
        }
        assert!(table.get("a1", 5_000).is_none());
        assert!(table.get("a2", 5_000).is_none());
        assert!(table.get("a3", 5_000).is_some());
        assert!(table.get("a4", 5_000).is_some());
        assert!(table.get("a5", 5_000).is_some());
        assert_eq!(table.len.load(Ordering::Relaxed), 3);

        // Churn invalidations must keep fifo_order strictly bounded.
        for i in 10..250u64 {
            table.record(&format!("churn-{i}"), 10_000, vec![item(1, i)]);
            table.invalidate_message(1, i);
        }
        let map = table.inner.lock();
        assert!(map.fifo_order.len() <= 64);
    }

    #[test]
    fn multi_message_invalidation_removes_entire_attempt_and_all_message_links() {
        let table = ReceiveAttemptTable::new(8);
        table.record("batch", 1_000, vec![item(0, 1), item(1, 2), item(2, 3)]);
        table.invalidate_message(1, 2);
        assert!(table.get("batch", 1_000).is_none());
        assert_eq!(table.len.load(Ordering::Relaxed), 0);
        let map = table.inner.lock();
        assert!(map.by_msg.is_empty());
    }
}
