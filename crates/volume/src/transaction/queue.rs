//! Commit admission without changing the Store's single durable writer.
pub(super) mod probe;

use super::Store;
use crate::{Error, Result, budget};
use model::io::Class;
use std::{collections::BTreeMap, time::Duration};

const CLASSES: usize = Class::ALL.len();

/// A class's admissions and time spent waiting in the queue.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommitClassStats {
    pub queued: u64,
    pub started: u64,
    pub denied: u64,
    pub wait_ns: u64,
    pub max_wait_ns: u64,
    pub waiting: usize,
    pub peak_waiting: usize,
}

/// Snapshot of admission queue statistics.
///
/// Cumulative counters cover the lifetime of the queue owner. The owner is a
/// single [`Store`] for [`Store::commit_queue_stats`] or the shared
/// [`NodeJournalAdmission`](super::NodeJournalAdmission) coordinator for
/// [`Store::journal_queue_stats`]. Classes are ordered Block, S3, Nfs,
/// Background, Control, Other.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommitQueueStats {
    pub enabled: bool,
    pub waiting: usize,
    pub peak_waiting: usize,
    pub classes: [CommitClassStats; CLASSES],
}

struct Lane<W> {
    // Monotonic IDs keep FIFO order and allow removal by key in O(log n).
    // Tree nodes are covered by the existing per-waiter leases. Deletion
    // rebalances the tree so storage tracks live tickets.
    tickets: BTreeMap<u64, W>,
    stats: CommitClassStats,
}

pub(super) struct CommitQueue<W = ()> {
    lanes: [Lane<W>; CLASSES],
    next_ticket: u64,
    next_lane: usize,
    peak_waiting: usize,
    _memory: Option<budget::MemoryLease>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Ticket {
    lane: usize,
    id: u64,
}

impl<W> CommitQueue<W> {
    pub(super) fn new(memory: budget::MemoryLease) -> Self {
        Self::with_memory(Some(memory))
    }

    fn with_memory(memory: Option<budget::MemoryLease>) -> Self {
        Self {
            lanes: std::array::from_fn(|_| Lane {
                tickets: BTreeMap::new(),
                stats: CommitClassStats::default(),
            }),
            next_ticket: 0,
            next_lane: 0,
            peak_waiting: 0,
            _memory: memory,
        }
    }

    pub fn push_waiter(
        &mut self,
        class: Class,
        waiting: usize,
        limit: usize,
        exhausted: &'static str,
        waiter: W,
    ) -> Result<Ticket> {
        let selected = class as usize;
        // A full-sized queue leaves one descriptor available to each absent class.
        let reserved = if limit >= CLASSES {
            self.lanes
                .iter()
                .enumerate()
                .filter(|(i, lane)| *i != selected && lane.tickets.is_empty())
                .count()
        } else {
            0
        };
        if waiting >= limit.saturating_sub(reserved) {
            self.deny(class);
            return Err(Error::ResourceExhausted(exhausted.into()));
        }
        self.next_ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or_else(|| Store::raw_writer_contention(Store::WRITER_ADMISSION_EXHAUSTED))?;
        let queue = &mut self.lanes[selected];
        queue.tickets.insert(self.next_ticket, waiter);
        queue.stats.queued = queue.stats.queued.saturating_add(1);
        queue.stats.peak_waiting = queue.stats.peak_waiting.max(queue.tickets.len());
        self.peak_waiting = self.peak_waiting.max(waiting + 1);
        Ok(Ticket {
            lane: selected,
            id: self.next_ticket,
        })
    }

    pub fn is_next(&self, ticket: Ticket) -> bool {
        self.next().is_some_and(|(next, _)| next == ticket)
    }

    pub(super) fn next(&self) -> Option<(Ticket, &W)> {
        for offset in 0..CLASSES {
            let lane = (self.next_lane + offset) % CLASSES;
            if let Some((&id, waiter)) = self.lanes[lane].tickets.first_key_value() {
                return Some((Ticket { lane, id }, waiter));
            }
        }
        None
    }

    pub(super) fn waiters(&self) -> impl Iterator<Item = &W> {
        self.lanes.iter().flat_map(|lane| lane.tickets.values())
    }

    pub fn start(&mut self, class: Class) {
        self.start_lane(class as usize);
    }

    fn start_lane(&mut self, lane: usize) {
        let stats = &mut self.lanes[lane].stats;
        stats.started = stats.started.saturating_add(1);
        self.next_lane = (lane + 1) % CLASSES;
    }

    pub fn deny(&mut self, class: Class) {
        let stats = &mut self.lanes[class as usize].stats;
        stats.denied = stats.denied.saturating_add(1);
    }

    pub fn finish(&mut self, ticket: Ticket, waited: Duration, accepted: bool) {
        let queue = &mut self.lanes[ticket.lane];
        if accepted {
            assert_eq!(
                queue.tickets.pop_first().map(|(id, _)| id),
                Some(ticket.id),
                "wrong writer ticket"
            );
        } else {
            assert!(
                queue.tickets.remove(&ticket.id).is_some(),
                "missing canceled writer ticket"
            );
            queue.stats.denied = queue.stats.denied.saturating_add(1);
        }
        if queue.tickets.is_empty() {
            // Drop any empty root allocation before the last waiter's lease ends.
            queue.tickets.clear();
        }
        let ns = u64::try_from(waited.as_nanos()).unwrap_or(u64::MAX);
        queue.stats.wait_ns = queue.stats.wait_ns.saturating_add(ns);
        queue.stats.max_wait_ns = queue.stats.max_wait_ns.max(ns);
        if accepted {
            self.start_lane(ticket.lane);
        }
    }

    pub(super) fn snapshot(&self, waiting: usize) -> CommitQueueStats {
        CommitQueueStats {
            enabled: true,
            waiting,
            peak_waiting: self.peak_waiting,
            classes: std::array::from_fn(|i| {
                let lane = &self.lanes[i];
                CommitClassStats {
                    waiting: lane.tickets.len(),
                    ..lane.stats
                }
            }),
        }
    }
}

impl CommitQueue {
    /// Construct an unconditional per-`Store` fair commit queue owned inside `Admission`.
    pub(super) fn new_unleased() -> Self {
        Self::with_memory(None)
    }

    pub fn push(
        &mut self,
        class: Class,
        waiting: usize,
        limit: usize,
        exhausted: &'static str,
    ) -> Result<Ticket> {
        self.push_waiter(class, waiting, limit, exhausted, ())
    }
}

impl Store {
    /// Snapshot this `Store`'s fair writer commit queue, active for the lifetime of the `Store`.
    pub fn commit_queue_stats(&self) -> CommitQueueStats {
        let Ok(admission) = self.inner.lock_admission() else {
            return CommitQueueStats::default();
        };
        admission.queue.snapshot(admission.waiters)
    }
}

