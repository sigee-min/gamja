//! Orders in-flight Store approvals by their complete logical footprints.
mod executor;
#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
thread_local! {
    static DISPATCH: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

/// Run a synchronous client on the executor thread, waking the real dispatcher inline.
#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub fn with_dispatch<T>(wake: impl Fn() + 'static, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<std::rc::Rc<dyn Fn()>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            DISPATCH.set(self.0.take());
        }
    }
    let _reset = Reset(DISPATCH.replace(Some(std::rc::Rc::new(wake))));
    run()
}

#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
thread_local! {
    static ARRIVAL: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

/// Tell a simulator that an entry which has to wait holds its place.
#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub fn with_arrival<T>(seen: impl Fn() + 'static, run: impl FnOnce() -> T) -> T {
    let last = ARRIVAL.replace(Some(std::rc::Rc::new(seen)));
    let value = run();
    ARRIVAL.set(last);
    value
}

mod replay;
pub use executor::{BarrierGuard, BatchOutcomes, BatchPublication, Executor, Work};
pub use replay::{
    ApprovalJournal, BatchRecord, Checkpoint, Decision, LaneCheckpoint, LanePayload, LogEntry,
    LogRead, LogReadCursor, LogReadLimit, PageCost, Payload, PendingStatus, ProjectionOrigin,
    RecordPages, ReplicatedRecord, ReuseHold,
};

use crate::{Error, Result};
use std::{
    cmp::Ordering,
    ops::{Index, IndexMut},
};

/// Maximum number of mutually non-conflicting mutations grouped into one lane commit batch.
pub const MAX_BATCH: usize = 8;

/// Physical records across the two lanes.
pub(super) const WINDOW: usize = 2 * super::SLOTS as usize;
const _: () = assert!(MAX_BATCH > 0 && MAX_BATCH < super::SLOTS as usize);

/// Stack-allocated bounded batch container (1..=MAX_BATCH items, zero heap allocation).
#[derive(Debug)]
pub struct BatchItems<T> {
    items: [Option<T>; MAX_BATCH],
    len: usize,
}

impl<T> Default for BatchItems<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> BatchItems<T> {
    pub fn new() -> Self {
        Self {
            items: std::array::from_fn(|_| None),
            len: 0,
        }
    }

    pub fn single(item: T) -> Self {
        let mut batch = Self::new();
        batch.push(item);
        batch
    }

    pub fn push(&mut self, item: T) {
        assert!(self.len < MAX_BATCH, "approval batch exceeds MAX_BATCH");
        self.items[self.len] = Some(item);
        self.len += 1;
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> + Clone {
        self.items[..self.len].iter().flatten()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.items[..self.len].iter_mut().flatten()
    }
}

impl<T> Index<usize> for BatchItems<T> {
    type Output = T;

    fn index(&self, index: usize) -> &Self::Output {
        assert!(index < self.len, "batch index out of bounds");
        let Some(item) = self.items[index].as_ref() else {
            unreachable!("populated batch slot");
        };
        item
    }
}

impl<T> IndexMut<usize> for BatchItems<T> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        assert!(index < self.len, "batch index out of bounds");
        let Some(item) = self.items[index].as_mut() else {
            unreachable!("populated batch slot");
        };
        item
    }
}

pub struct BatchIntoIter<T> {
    items: [Option<T>; MAX_BATCH],
    index: usize,
    len: usize,
}

impl<T> Iterator for BatchIntoIter<T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.len {
            return None;
        }
        let item = self.items[self.index].take()?;
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.len - self.index;
        (remaining, Some(remaining))
    }
}

impl<T> ExactSizeIterator for BatchIntoIter<T> {}

impl<T> IntoIterator for BatchItems<T> {
    type Item = T;
    type IntoIter = BatchIntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        BatchIntoIter {
            items: self.items,
            index: 0,
            len: self.len,
        }
    }
}

pub struct Access<R> {
    pub resource: R,
    pub start: u64,
    pub end: u64,
    pub write: bool,
}

/// Who a decision is made for and the payload it keeps until it is released.
///
/// The charge lives on the schedule entry and nowhere else: every limit is summed
/// over the live entries, so releasing an entry is the one give-back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Charge {
    /// `None` is control work: it is limited by the free slots alone.
    pub service: Option<Service>,
    /// The tenant, or the resource scope where no tenant is known.
    pub owner: u64,
    pub bytes: usize,
}

impl Charge {
    pub const CONTROL: Self = Self {
        service: None,
        owner: 0,
        bytes: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Service {
    Block,
    Object,
    Files,
    Keyed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    schedule: u64,
    slot: u8,
    sequence: u64,
}

impl Receipt {
    pub fn sequence(self) -> u64 {
        self.sequence
    }
}

enum Phase<D> {
    Preparing,
    Prepared(D),
    BarrierWaiting,
    Running,
    /// Decided, and kept until the caller that ordered it has applied it.
    Settling,
}

struct Entry<F, D> {
    receipt: Receipt,
    footprint: F,
    charge: Charge,
    before: u64,
    after: u64,
    phase: Phase<D>,
    /// A barrier turned into a decision: its caller still has it.
    held: bool,
}

/// A Store executor registers each whole request before its body is prepared.
/// The caller supplies footprint storage charged to the existing request budget.
struct Schedule<F, D, const SLOTS: usize> {
    identity: u64,
    entries: Box<[Option<Entry<F, D>>]>,
    active: u64,
    closed: bool,
    ready: u64,
    barriers: u64,
    sequence: u64,
    next_ready: u32,
    /// The largest request body; byte limits are multiples of it.
    unit: usize,
}

impl<F, D, const SLOTS: usize> Schedule<F, D, SLOTS> {
    /// Slots that only control work can take.
    const CONTROL_SLOTS: usize = SLOTS / 8;
    /// Entries one service can hold, so another service still enters, and one
    /// owner can hold over all services, so another owner still enters.
    const SERVICE_SLOTS: usize = SLOTS - SLOTS / 4;
    /// Entries one owner can hold in a service, so another owner still enters it.
    const OWNER_SLOTS: usize = SLOTS - 3 * SLOTS / 8;

    fn new(last_sequence: u64, unit: usize) -> Result<Self> {
        if !(1..=64).contains(&SLOTS) {
            return Err(Error::InvalidArgument(
                "approval slots must be in 1..=64".into(),
            ));
        }
        Ok(Self {
            identity: super::next_owner()?,
            // Build directly on the heap so opening a shard never moves a full
            // slot array through each recovery frame on the caller’s stack.
            entries: std::iter::repeat_with(|| None).take(SLOTS).collect(),
            active: 0,
            closed: false,
            ready: 0,
            barriers: 0,
            sequence: last_sequence,
            next_ready: 0,
            unit,
        })
    }

    /// Refuse a data entry that would take the room kept for others.
    fn admit(&self, charge: Charge) -> Result<()> {
        let Some(service) = charge.service else {
            return Ok(());
        };
        let (mut data, mut shared, mut owned, mut own) = (0, 0, 0, 0);
        let (mut bytes, mut own_bytes) = (0usize, 0usize);
        for held in self.entries.iter().flatten().map(|entry| entry.charge) {
            let Some(other) = held.service else {
                continue;
            };
            data += 1;
            bytes = bytes.saturating_add(held.bytes);
            if held.owner == charge.owner {
                own += 1;
                own_bytes = own_bytes.saturating_add(held.bytes);
            }
            if other == service {
                shared += 1;
                owned += usize::from(held.owner == charge.owner);
            }
        }
        // A single request of any size the Store accepts always fits.
        let over = |held: usize, limit: usize| {
            held != 0 && held.saturating_add(charge.bytes) > self.unit.saturating_mul(limit)
        };
        if data >= SLOTS - Self::CONTROL_SLOTS
            || shared >= Self::SERVICE_SLOTS
            || owned >= Self::OWNER_SLOTS
            || own >= Self::SERVICE_SLOTS
            || over(bytes, 4)
            || over(own_bytes, 3)
        {
            return Err(Error::ResourceExhausted(
                "approval budget is occupied".into(),
            ));
        }
        Ok(())
    }

    fn register_canonical<R: Ord>(&mut self, footprint: F, charge: Charge) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        let accesses = footprint.as_ref();
        let slot = self.active.trailing_ones() as usize;
        if slot >= SLOTS {
            return Err(Error::ResourceExhausted(
                "approval request slots are occupied".into(),
            ));
        }
        self.admit(charge)?;
        let sequence = self.sequence.checked_add(1).ok_or_else(|| {
            Error::ResourceExhausted("approval receipt sequence exhausted".into())
        })?;
        let receipt = Receipt {
            schedule: self.identity,
            slot: slot as u8,
            sequence,
        };
        let bit = 1 << slot;
        let mut before = 0;
        visit_bits(self.active, |index, predecessor| {
            if let Some(entry) = self.entries[index].as_mut()
                && conflicts(accesses, entry.footprint.as_ref())
            {
                before |= predecessor;
                entry.after |= bit;
            }
        });
        self.entries[slot] = Some(Entry {
            receipt,
            footprint,
            charge,
            before,
            after: 0,
            phase: Phase::Preparing,
            held: false,
        });
        self.active |= bit;
        self.sequence = sequence;
        Ok(receipt)
    }

    fn register_barrier_waiting<R: Ord>(&mut self, footprint: F, charge: Charge) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        let receipt = self.register_canonical(footprint, charge)?;
        let entry = self.entry(receipt)?;
        entry.phase = Phase::BarrierWaiting;
        Ok(receipt)
    }

    fn try_activate_barrier(&mut self, receipt: Receipt) -> Result<bool> {
        let entry = self.entry(receipt)?;
        if !matches!(entry.phase, Phase::BarrierWaiting) {
            return Err(Error::Conflict(
                "approval receipt is not a waiting barrier".into(),
            ));
        }
        if entry.before != 0 {
            return Ok(false);
        }
        entry.phase = Phase::Running;
        Ok(true)
    }

    /// An active barrier becomes the decision it was ordered for: the same
    /// entry, footprint and charge, so nothing is acquired while it waited.
    /// It leaves when both the decision and the barrier's caller are done.
    fn convert(&mut self, receipt: Receipt) -> Result<()> {
        let entry = self.entry(receipt)?;
        if !matches!(entry.phase, Phase::Running) || entry.before != 0 {
            return Err(Error::Conflict("approval barrier is not active".into()));
        }
        entry.phase = Phase::Preparing;
        entry.held = true;
        Ok(())
    }

    fn prepare(&mut self, receipt: Receipt, decision: D, barrier: bool) -> Result<()> {
        let entry = self.entry(receipt)?;
        if !matches!(entry.phase, Phase::Preparing) {
            return Err(Error::Conflict("approval was already prepared".into()));
        }
        entry.phase = Phase::Prepared(decision);
        let ready = entry.before == 0;
        let bit = 1 << receipt.slot;
        if barrier {
            self.barriers |= bit;
        }
        if ready {
            self.ready |= bit;
        }
        Ok(())
    }

    fn next_slot_in(&self, mask: u64) -> Option<u32> {
        if mask == 0 {
            return None;
        }
        // Rotate the starting bit so recycled low slots cannot starve high slots.
        Some((mask.rotate_right(self.next_ready).trailing_zeros() + self.next_ready) % 64)
    }

    fn pop_slot(&mut self, slot: u32) -> Option<(Receipt, D)> {
        let entry = self.entries[slot as usize].as_mut()?;
        let Phase::Prepared(decision) = std::mem::replace(&mut entry.phase, Phase::Running) else {
            return None;
        };
        self.ready &= !(1 << slot);
        self.next_ready = (slot + 1) % 64;
        Some((entry.receipt, decision))
    }

    fn next_is_barrier(&self) -> Option<bool> {
        let slot = self.next_slot_in(self.ready)?;
        Some(self.barriers & (1 << slot) != 0)
    }

    fn take_barrier(&mut self) -> Option<(Receipt, D)> {
        let slot = self.next_slot_in(self.ready & self.barriers)?;
        self.pop_slot(slot)
    }

    /// Pop up to `limit.min(MAX_BATCH)` ready non-barrier mutations.
    /// Every pair simultaneously in `self.ready` has `before == 0`, so their
    /// footprints are guaranteed mutually non-conflicting.
    fn take_mutation_batch(&mut self, limit: usize) -> BatchItems<(Receipt, D)> {
        let cap = limit.min(MAX_BATCH);
        let mut batch = BatchItems::new();
        while batch.len() < cap {
            let Some(slot) = self.next_slot_in(self.ready & !self.barriers) else {
                break;
            };
            let Some(item) = self.pop_slot(slot) else {
                break;
            };
            batch.push(item);
        }
        batch
    }

    /// The executor releases the footprint after settling the outcome and read view.
    fn finish(&mut self, receipt: Receipt) -> Result<Option<F>> {
        let entry = self.entry(receipt)?;
        if !matches!(entry.phase, Phase::Running) {
            return Err(Error::Conflict("approval has not been dispatched".into()));
        }
        if entry.held {
            entry.phase = Phase::Settling;
            return Ok(None);
        }
        Ok(Some(self.release(receipt)?.footprint))
    }

    /// The caller of a barrier is done with it.
    fn let_go(&mut self, receipt: Receipt) -> Result<Option<F>> {
        let entry = self.entry(receipt)?;
        if entry.held && !matches!(entry.phase, Phase::Settling) {
            entry.held = false;
            return Ok(None);
        }
        Ok(Some(self.release(receipt)?.footprint))
    }

    /// Only work that has never reached a publisher can be abandoned.
    fn cancel(&mut self, receipt: Receipt) -> Result<(F, Option<D>)> {
        if matches!(self.entry(receipt)?.phase, Phase::Running | Phase::Settling) {
            return Err(Error::Conflict(
                "approval outcome must be settled by its executor".into(),
            ));
        }
        let entry = self.release(receipt)?;
        let decision = match entry.phase {
            Phase::Prepared(decision) => Some(decision),
            _ => None,
        };
        Ok((entry.footprint, decision))
    }

    fn entry(&mut self, receipt: Receipt) -> Result<&mut Entry<F, D>> {
        self.entries
            .get_mut(receipt.slot as usize)
            .and_then(Option::as_mut)
            .filter(|entry| entry.receipt == receipt)
            .ok_or_else(|| Error::Conflict("approval receipt is no longer active".into()))
    }

    fn release(&mut self, receipt: Receipt) -> Result<Entry<F, D>> {
        let bit = 1 << receipt.slot;
        let entry = self.entries[receipt.slot as usize]
            .take()
            .ok_or_else(|| Error::Conflict("approval receipt is no longer active".into()))?;
        self.active &= !bit;
        self.ready &= !bit;
        self.barriers &= !bit;
        visit_bits(entry.before, |index, _| {
            if let Some(predecessor) = self.entries[index].as_mut() {
                predecessor.after &= !bit;
            }
        });
        visit_bits(entry.after, |index, successor| {
            if let Some(entry) = self.entries[index].as_mut() {
                entry.before &= !bit;
                if entry.before == 0 && matches!(entry.phase, Phase::Prepared(_)) {
                    self.ready |= successor;
                }
            }
        });
        Ok(entry)
    }
}

fn visit_bits(mut bits: u64, mut visit: impl FnMut(usize, u64)) {
    while bits != 0 {
        let slot = bits.trailing_zeros();
        bits &= bits - 1;
        visit(slot as usize, 1 << slot);
    }
}

fn check_footprint<R: Ord>(accesses: &[Access<R>]) -> Result<()> {
    let canonical = !accesses.is_empty()
        && accesses.iter().all(|access| access.start < access.end)
        && accesses
            .windows(2)
            .all(|pair| match pair[0].resource.cmp(&pair[1].resource) {
                Ordering::Less => true,
                Ordering::Equal => pair[0].end <= pair[1].start,
                Ordering::Greater => false,
            });
    if !canonical {
        return Err(Error::InvalidArgument(
            "approval footprint is not canonical".into(),
        ));
    }
    Ok(())
}

fn conflicts<R: Ord>(mut left: &[Access<R>], mut right: &[Access<R>]) -> bool {
    while let ([a, left_tail @ ..], [b, right_tail @ ..]) = (left, right) {
        match a.resource.cmp(&b.resource) {
            Ordering::Less => left = left_tail,
            Ordering::Greater => right = right_tail,
            Ordering::Equal => {
                if (a.write || b.write) && a.start < b.end && b.start < a.end {
                    return true;
                }
                if a.end <= b.end {
                    left = left_tail;
                } else {
                    right = right_tail;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests;
