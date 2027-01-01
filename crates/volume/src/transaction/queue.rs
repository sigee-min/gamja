//! Commit admission without changing the Store's single durable writer.
pub(super) mod probe;

use super::Store;
use crate::{Error, Result, budget};
use model::io::Class;
use std::collections::BTreeMap;

const CLASSES: usize = Class::ALL.len();

pub(super) struct CommitQueue<W = ()> {
    // Monotonic IDs keep FIFO order and allow removal by key in O(log n).
    // Tree nodes are covered by the existing per-waiter leases. Deletion
    // rebalances the tree so storage tracks live tickets.
    lanes: [BTreeMap<u64, W>; CLASSES],
    next_ticket: u64,
    next_lane: usize,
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
            lanes: std::array::from_fn(|_| BTreeMap::new()),
            next_ticket: 0,
            next_lane: 0,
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
                .filter(|(i, lane)| *i != selected && lane.is_empty())
                .count()
        } else {
            0
        };
        if waiting >= limit.saturating_sub(reserved) {
            return Err(Error::ResourceExhausted(exhausted.into()));
        }
        self.next_ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or_else(|| Store::raw_writer_contention(Store::WRITER_ADMISSION_EXHAUSTED))?;
        self.lanes[selected].insert(self.next_ticket, waiter);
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
            if let Some((&id, waiter)) = self.lanes[lane].first_key_value() {
                return Some((Ticket { lane, id }, waiter));
            }
        }
        None
    }

    pub(super) fn waiters(&self) -> impl Iterator<Item = &W> {
        self.lanes.iter().flat_map(BTreeMap::values)
    }

    pub fn start(&mut self, class: Class) {
        self.start_lane(class as usize);
    }

    fn start_lane(&mut self, lane: usize) {
        self.next_lane = (lane + 1) % CLASSES;
    }

    pub fn finish(&mut self, ticket: Ticket, accepted: bool) {
        let lane = &mut self.lanes[ticket.lane];
        if accepted {
            assert_eq!(
                lane.pop_first().map(|(id, _)| id),
                Some(ticket.id),
                "wrong writer ticket"
            );
        } else {
            assert!(
                lane.remove(&ticket.id).is_some(),
                "missing canceled writer ticket"
            );
        }
        if lane.is_empty() {
            // Drop any empty root allocation before the last waiter's lease ends.
            lane.clear();
        }
        if accepted {
            self.start_lane(ticket.lane);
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
