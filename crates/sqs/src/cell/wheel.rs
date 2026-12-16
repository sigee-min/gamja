//! In-RAM O(1) hashed timing wheel + overflow map for VisibilityTimeout, DelaySeconds, and
//! CellRefill, including bounded backoff retries and lock-free observability counters.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

pub const WHEEL_SLOTS: usize = 1024;
pub const TICK_MS: u64 = 50;
pub const TIMER_RETRY_INITIAL_BACKOFF_MS: u64 = TICK_MS;
pub const TIMER_RETRY_MAX_BACKOFF_MS: u64 = 5_000;
pub const DEFAULT_MAX_PENDING_TIMER_RETRIES: usize = 4_096;

/// Bounded exponential backoff for transient timer dispatch failures (`50ms..=5_000ms`).
pub const fn timer_retry_backoff_ms(attempt: u32) -> u64 {
    let shift = if attempt <= 1 {
        0
    } else if attempt - 1 > 16 {
        16
    } else {
        attempt - 1
    };
    let shifted = TIMER_RETRY_INITIAL_BACKOFF_MS.saturating_mul(1u64 << shift);
    if shifted > TIMER_RETRY_MAX_BACKOFF_MS {
        TIMER_RETRY_MAX_BACKOFF_MS
    } else {
        shifted
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerKind {
    DelayPromote,
    VisibilityExpire,
    CellRefill,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerSpec {
    pub queue_pk: String,
    pub queue_generation: u64,
    pub cell: u16,
    pub seq: u64,
    pub receipt_gen: u64,
    pub kind: TimerKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerEntry {
    pub timer_id: u64,
    pub deadline_ms: u64,
    pub queue_pk: String,
    pub queue_generation: u64,
    pub cell: u16,
    pub seq: u64,
    pub receipt_gen: u64,
    pub kind: TimerKind,
    pub retry_attempt: u32,
}

/// Snapshot of SQS timing-wheel retry observability gauges and counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerMetricsSnapshot {
    pub pending_retries: usize,
    pub max_pending_retries: usize,
    pub retries_scheduled_total: u64,
    pub retries_succeeded_total: u64,
    pub retries_dropped_total: u64,
    pub retries_cancelled_total: u64,
}

/// Lock-free atomic timer retry counters exported on `gamja-agent`'s `/metrics` endpoint.
#[derive(Debug)]
pub struct TimerMetrics {
    pending_retries: AtomicUsize,
    max_pending_retries: usize,
    retries_scheduled_total: AtomicU64,
    retries_succeeded_total: AtomicU64,
    retries_dropped_total: AtomicU64,
    retries_cancelled_total: AtomicU64,
}

impl TimerMetrics {
    pub(crate) fn new(max_pending_retries: usize) -> Self {
        Self {
            pending_retries: AtomicUsize::new(0),
            max_pending_retries,
            retries_scheduled_total: AtomicU64::new(0),
            retries_succeeded_total: AtomicU64::new(0),
            retries_dropped_total: AtomicU64::new(0),
            retries_cancelled_total: AtomicU64::new(0),
        }
    }

    pub fn snapshot(&self) -> TimerMetricsSnapshot {
        TimerMetricsSnapshot {
            pending_retries: self.pending_retries.load(Ordering::Relaxed),
            max_pending_retries: self.max_pending_retries,
            retries_scheduled_total: self.retries_scheduled_total.load(Ordering::Relaxed),
            retries_succeeded_total: self.retries_succeeded_total.load(Ordering::Relaxed),
            retries_dropped_total: self.retries_dropped_total.load(Ordering::Relaxed),
            retries_cancelled_total: self.retries_cancelled_total.load(Ordering::Relaxed),
        }
    }

    /// Render Prometheus/OpenMetrics lines appended to `gamja-agent` `/metrics`.
    pub fn render_openmetrics(&self) -> String {
        let s = self.snapshot();
        format!(
            "# HELP sqs_timer_pending_retries Currently queued SQS timer retries awaiting backoff.\n\
             # TYPE sqs_timer_pending_retries gauge\n\
             sqs_timer_pending_retries {}\n\
             # HELP sqs_timer_pending_retries_limit Maximum concurrently queued SQS timer retries.\n\
             # TYPE sqs_timer_pending_retries_limit gauge\n\
             sqs_timer_pending_retries_limit {}\n\
             # HELP sqs_timer_retries_scheduled_total SQS timer retries scheduled after transient failures.\n\
             # TYPE sqs_timer_retries_scheduled_total counter\n\
             sqs_timer_retries_scheduled_total {}\n\
             # HELP sqs_timer_retries_succeeded_total SQS timer retries completed after recovery.\n\
             # TYPE sqs_timer_retries_succeeded_total counter\n\
             sqs_timer_retries_succeeded_total {}\n\
             # HELP sqs_timer_retries_dropped_total SQS timer retries dropped at the pending retry limit.\n\
             # TYPE sqs_timer_retries_dropped_total counter\n\
             sqs_timer_retries_dropped_total {}\n\
             # HELP sqs_timer_retries_cancelled_total SQS timer retries cancelled or discarded as obsolete.\n\
             # TYPE sqs_timer_retries_cancelled_total counter\n\
             sqs_timer_retries_cancelled_total {}\n",
            s.pending_retries,
            s.max_pending_retries,
            s.retries_scheduled_total,
            s.retries_succeeded_total,
            s.retries_dropped_total,
            s.retries_cancelled_total,
        )
    }
}

/// Hashed timing wheel (`1024 * 50ms = 51.2s` O(1) ring + overflow `BTreeMap` for long timeouts).
pub struct TimingWheel {
    base_tick: u64,
    slots: Vec<VecDeque<TimerEntry>>,
    overflow: BTreeMap<u64, Vec<TimerEntry>>,
    active_tokens: HashMap<u64, u64>,
    retry_tokens: HashSet<u64>,
    /// Tokens checked out by `take_due`; `true` marks a cancellation observed while in flight.
    in_flight: HashMap<u64, bool>,
    max_pending_retries: usize,
    metrics: Arc<TimerMetrics>,
    next_timer_id: u64,
}

impl TimingWheel {
    pub fn new(now_ms: u64) -> Self {
        Self::with_max_pending_retries(now_ms, DEFAULT_MAX_PENDING_TIMER_RETRIES)
    }

    pub fn with_max_pending_retries(now_ms: u64, max_pending_retries: usize) -> Self {
        Self {
            base_tick: now_ms / TICK_MS,
            slots: (0..WHEEL_SLOTS).map(|_| VecDeque::new()).collect(),
            overflow: BTreeMap::new(),
            active_tokens: HashMap::new(),
            retry_tokens: HashSet::new(),
            in_flight: HashMap::new(),
            max_pending_retries,
            metrics: Arc::new(TimerMetrics::new(max_pending_retries)),
            next_timer_id: 1,
        }
    }

    pub fn metrics(&self) -> Arc<TimerMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn metrics_snapshot(&self) -> TimerMetricsSnapshot {
        self.metrics.snapshot()
    }

    pub fn pending_retry_count(&self) -> usize {
        self.retry_tokens.len()
    }

    /// Schedule a timer firing at `deadline_ms`, returning a `timer_id` token for O(1) cancellation.
    pub fn schedule(&mut self, deadline_ms: u64, spec: TimerSpec) -> u64 {
        let timer_id = self.next_timer_id;
        self.next_timer_id = self.next_timer_id.wrapping_add(1).max(1);
        let entry = TimerEntry {
            timer_id,
            deadline_ms,
            queue_pk: spec.queue_pk,
            queue_generation: spec.queue_generation,
            cell: spec.cell,
            seq: spec.seq,
            receipt_gen: spec.receipt_gen,
            kind: spec.kind,
            retry_attempt: 0,
        };
        self.insert_entry(entry);
        timer_id
    }

    fn insert_entry(&mut self, entry: TimerEntry) {
        self.active_tokens.insert(entry.timer_id, entry.deadline_ms);
        let slot_tick = (entry.deadline_ms / TICK_MS).max(self.base_tick);
        let delta = slot_tick.saturating_sub(self.base_tick);
        if (delta as usize) < WHEEL_SLOTS {
            let slot_idx = (slot_tick as usize) % WHEEL_SLOTS;
            self.slots[slot_idx].push_back(entry);
        } else {
            self.overflow
                .entry(entry.deadline_ms)
                .or_default()
                .push(entry);
        }
    }

    /// Cancel an active or in-flight timer in O(1).
    pub fn cancel(&mut self, timer_id: u64) {
        self.active_tokens.remove(&timer_id);
        if self.retry_tokens.remove(&timer_id) {
            self.metrics
                .pending_retries
                .store(self.retry_tokens.len(), Ordering::Relaxed);
            self.metrics
                .retries_cancelled_total
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some(cancelled) = self.in_flight.get_mut(&timer_id) {
            *cancelled = true;
        }
    }

    /// Count of scheduled non-cancelled timers currently in the wheel.
    pub fn active_count(&self) -> usize {
        self.active_tokens.len()
    }

    /// Earliest pending deadline (`ms`), or `None` if empty.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.active_tokens.values().copied().min()
    }

    /// Advance the wheel up to `now_ms`, returning all non-cancelled due entries.
    pub fn advance(&mut self, now_ms: u64) -> Vec<TimerEntry> {
        let mut due = Vec::new();
        let target_tick = now_ms / TICK_MS;
        let ticks_to_scan = target_tick.saturating_sub(self.base_tick);
        let max_steps = ticks_to_scan.min(WHEEL_SLOTS as u64);

        for step in 0..=max_steps {
            let tick = self.base_tick.saturating_add(step);
            let slot_idx = (tick as usize) % WHEEL_SLOTS;
            let mut slot = std::mem::take(&mut self.slots[slot_idx]);
            let mut keep = VecDeque::new();
            while let Some(entry) = slot.pop_front() {
                if !self.active_tokens.contains_key(&entry.timer_id) {
                    continue;
                }
                if entry.deadline_ms <= now_ms {
                    self.active_tokens.remove(&entry.timer_id);
                    self.retry_tokens.remove(&entry.timer_id);
                    due.push(entry);
                } else {
                    keep.push_back(entry);
                }
            }
            self.slots[slot_idx] = keep;
        }
        if target_tick > self.base_tick {
            self.base_tick = target_tick;
        }

        // Promote overflow entries that now fit strictly inside the ring or are already due.
        let horizon_ms = self
            .base_tick
            .saturating_add(WHEEL_SLOTS as u64)
            .saturating_mul(TICK_MS);
        let keys: Vec<u64> = self.overflow.range(..horizon_ms).map(|(k, _)| *k).collect();
        for k in keys {
            if let Some(entries) = self.overflow.remove(&k) {
                for entry in entries {
                    if !self.active_tokens.contains_key(&entry.timer_id) {
                        continue;
                    }
                    if entry.deadline_ms <= now_ms {
                        self.active_tokens.remove(&entry.timer_id);
                        self.retry_tokens.remove(&entry.timer_id);
                        due.push(entry);
                    } else {
                        let slot_tick = (entry.deadline_ms / TICK_MS).max(self.base_tick);
                        let slot_idx = (slot_tick as usize) % WHEEL_SLOTS;
                        self.slots[slot_idx].push_back(entry);
                    }
                }
            }
        }
        self.metrics
            .pending_retries
            .store(self.retry_tokens.len(), Ordering::Relaxed);
        due
    }

    /// Pop all due entries and track them as in flight so concurrent cancellations prevent
    /// obsolete retry rearming.
    pub(crate) fn take_due(&mut self, now_ms: u64) -> Vec<TimerEntry> {
        let due = self.advance(now_ms);
        for entry in &due {
            self.in_flight.insert(entry.timer_id, false);
        }
        due
    }

    /// Rearm a failed due timer under its existing `timer_id` with bounded exponential backoff,
    /// honoring concurrent cancellations and `max_pending_retries`.
    pub(crate) fn rearm_retry(&mut self, mut entry: TimerEntry, now_ms: u64) -> Option<u64> {
        let cancelled = self.in_flight.remove(&entry.timer_id).unwrap_or(false);
        if cancelled {
            self.metrics
                .retries_cancelled_total
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self.retry_tokens.len() >= self.max_pending_retries {
            self.metrics
                .retries_dropped_total
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        entry.retry_attempt = entry.retry_attempt.saturating_add(1);
        let retry_deadline = now_ms.saturating_add(timer_retry_backoff_ms(entry.retry_attempt));
        entry.deadline_ms = retry_deadline;
        self.retry_tokens.insert(entry.timer_id);
        self.insert_entry(entry);
        self.metrics
            .pending_retries
            .store(self.retry_tokens.len(), Ordering::Relaxed);
        self.metrics
            .retries_scheduled_total
            .fetch_add(1, Ordering::Relaxed);
        Some(retry_deadline)
    }

    /// Complete an in-flight dispatch without rearming.
    pub(crate) fn finish_dispatch(&mut self, entry: &TimerEntry, obsolete: bool) {
        self.in_flight.remove(&entry.timer_id);
        if entry.retry_attempt > 0 {
            if obsolete {
                self.metrics
                    .retries_cancelled_total
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.metrics
                    .retries_succeeded_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Release any remaining in-flight tokens if a dispatch loop unwinds early.
    pub(crate) fn release_in_flight<I: IntoIterator<Item = u64>>(&mut self, timer_ids: I) {
        for tid in timer_ids {
            self.in_flight.remove(&tid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(queue_pk: &str, cell: u16, seq: u64, kind: TimerKind) -> TimerSpec {
        TimerSpec {
            queue_pk: queue_pk.into(),
            queue_generation: 1,
            cell,
            seq,
            receipt_gen: 1,
            kind,
        }
    }

    #[test]
    fn wheel_fires_short_and_long_timers_and_respects_cancellation() {
        let mut w = TimingWheel::new(1_000);
        let t_cancel = w.schedule(1_100, spec("q", 0, 1, TimerKind::VisibilityExpire));
        let _t_short = w.schedule(1_150, spec("q", 0, 2, TimerKind::DelayPromote));
        let _t_long = w.schedule(120_000, spec("q", 1, 3, TimerKind::VisibilityExpire));
        w.cancel(t_cancel);

        assert!(w.advance(1_050).is_empty());
        let fired1 = w.advance(1_200);
        assert_eq!(fired1.len(), 1);
        assert_eq!(fired1[0].seq, 2);

        let fired2 = w.advance(120_000);
        assert_eq!(fired2.len(), 1);
        assert_eq!(fired2[0].seq, 3);
        assert_eq!(w.next_deadline_ms(), None);
    }

    #[test]
    fn wheel_retry_backoff_is_bounded_and_respects_pending_cap_and_cancellation() {
        assert_eq!(timer_retry_backoff_ms(1), 50);
        assert_eq!(timer_retry_backoff_ms(2), 100);
        assert_eq!(timer_retry_backoff_ms(3), 200);
        assert_eq!(timer_retry_backoff_ms(7), 3_200);
        assert_eq!(timer_retry_backoff_ms(8), TIMER_RETRY_MAX_BACKOFF_MS);
        assert_eq!(timer_retry_backoff_ms(u32::MAX), TIMER_RETRY_MAX_BACKOFF_MS);

        let mut w = TimingWheel::with_max_pending_retries(1_025, 2);
        let t1 = w.schedule(1_075, spec("q", 0, 1, TimerKind::VisibilityExpire));
        let t2 = w.schedule(1_075, spec("q", 0, 2, TimerKind::VisibilityExpire));
        let t3 = w.schedule(1_075, spec("q", 0, 3, TimerKind::VisibilityExpire));

        // Fires on exact millisecond deadline even across non-aligned ticks.
        let due = w.take_due(1_075);
        assert_eq!(due.len(), 3);

        // Cancel t2 while in flight: rearm must drop it without consuming retry budget.
        w.cancel(t2);
        assert_eq!(w.rearm_retry(due[0].clone(), 1_075), Some(1_125));
        assert_eq!(w.rearm_retry(due[1].clone(), 1_075), None);
        assert_eq!(w.rearm_retry(due[2].clone(), 1_075), Some(1_125));
        assert_eq!(w.pending_retry_count(), 2);
        assert_eq!(w.active_count(), 2);

        // A third pending retry exceeds cap=2 and is dropped cleanly.
        let t4 = w.schedule(1_075, spec("q", 0, 4, TimerKind::DelayPromote));
        let extra = w.take_due(1_075);
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0].timer_id, t4);
        assert_eq!(w.rearm_retry(extra[0].clone(), 1_075), None);

        // Cancelling a queued retry decrements pending_retries immediately.
        w.cancel(t1);
        assert_eq!(w.pending_retry_count(), 1);
        let remaining = w.take_due(1_125);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].timer_id, t3);
        assert_eq!(remaining[0].retry_attempt, 1);
        w.finish_dispatch(&remaining[0], false);

        let m = w.metrics_snapshot();
        assert_eq!(m.pending_retries, 0);
        assert_eq!(m.max_pending_retries, 2);
        assert_eq!(m.retries_scheduled_total, 2);
        assert_eq!(m.retries_succeeded_total, 1);
        assert_eq!(m.retries_dropped_total, 1);
        assert_eq!(m.retries_cancelled_total, 2);
    }
}
