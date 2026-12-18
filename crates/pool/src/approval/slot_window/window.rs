//! Fixed-table allocation-free bounded approval projection window with
//! upfront `MemoryLease` accounting, 128-bit occupancy bitmap, and seqlock readers.

use model::{Error, Result};
use parking_lot::RwLock;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for SlotWindow write serialization.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering, fence},
};
use volume::{
    Snapshot, Store,
    budget::MemoryLease,
    journal::{
        Record, SLOTS,
        approval::{Checkpoint, LaneCheckpoint, Payload},
    },
};

pub(crate) const LANES: usize = 2;
pub(crate) const WINDOW: usize = LANES * SLOTS as usize;
const BACKOFF_SPIN_LIMIT: u32 = 32;

const _: () = assert!(SLOTS as usize <= u64::BITS as usize);

/// Entry stored inside a [`SlotWindow`], keyed by journal incarnation and sequence.
pub(crate) trait SlotEntry {
    fn incarnation(&self) -> [u8; 16];
    fn sequence(&self) -> u64;
}

/// Bounded spin followed by OS thread yield for seqlock and slot contention backoff.
#[inline]
fn backoff_step(spins: &mut u32) {
    if *spins < BACKOFF_SPIN_LIMIT {
        *spins += 1;
        std::hint::spin_loop();
    } else {
        std::thread::yield_now();
    }
}

/// Per-slot interior-mutable cell backed by `parking_lot::RwLock`.
///
/// Accessed strictly via non-blocking `try_read` / `try_write` so neither readers
/// nor writers ever enter `parking_lot_core::park` or allocate process-heap state
/// (unlike `arc_swap`'s per-thread debt nodes on fresh threads).
pub(super) struct SlotCell<T>(RwLock<Option<Arc<T>>>);

impl<T> SlotCell<T> {
    fn empty() -> Self {
        Self(RwLock::new(None))
    }

    /// Non-blocking snapshot clone of the slot entry; returns `None` if a writer
    /// currently holds this slot (which implies the seqlock generation changed).
    fn try_load_full(&self) -> Option<Option<Arc<T>>> {
        self.0.try_read().map(|guard| guard.clone())
    }

    /// Inspect the slot under a non-blocking read lock (used by `retire` while
    /// holding `write_lock`, where no other writer can contend on the slot).
    fn inspect<R>(&self, f: impl FnOnce(Option<&T>) -> R) -> R {
        let mut spins = 0u32;
        loop {
            if let Some(guard) = self.0.try_read() {
                return f(guard.as_deref());
            }
            backoff_step(&mut spins);
        }
    }

    /// Replace the slot entry under a non-blocking write lock, returning the
    /// displaced `Option<Arc<T>>` so the caller drops it outside all locks.
    fn swap(&self, next: Option<Arc<T>>) -> Option<Arc<T>> {
        let mut spins = 0u32;
        loop {
            if let Some(mut guard) = self.0.try_write() {
                return std::mem::replace(&mut *guard, next);
            }
            backoff_step(&mut spins);
        }
    }
}

/// Panic-safe RAII guard for the odd/even seqlock write window.
///
/// Advances `generation` to an odd value on entry with `AcqRel` ordering so no
/// subsequent slot or bitmap mutation can be reordered before readers observe
/// the odd generation. On normal drop, publishes the next even generation with
/// `Release` ordering. If unwinding from a panic, leaves `generation` odd so no
/// reader can observe a torn state before `write_lock` transitions to poisoned.
pub(super) struct WriteSeqGuard<'a> {
    generation: &'a AtomicU64,
    next_even: u64,
}

impl<'a> WriteSeqGuard<'a> {
    pub(super) fn enter(generation: &'a AtomicU64) -> Self {
        let prev = generation.fetch_add(1, Ordering::AcqRel);
        debug_assert_eq!(
            prev & 1,
            0,
            "SlotWindow generation must be even on write entry"
        );
        Self {
            generation,
            next_even: prev.wrapping_add(2),
        }
    }
}

impl Drop for WriteSeqGuard<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.generation.store(self.next_even, Ordering::Release);
        }
    }
}

/// Bounded read projection window indexed by `(lane, sequence)` physical proof slot.
///
/// Allocates a single fixed `Box<[SlotCell<T>]>` of length [`WINDOW`] once in
/// [`SlotWindow::new`] backed by a single [`MemoryLease`]. Mutations (`insert`, `retire`)
/// perform zero heap allocations (even on fresh writer threads) and zero
/// `store.reserve_memory` calls, updating slots in place under `write_lock` + odd/even
/// `generation` seqlock and dropping replaced or retired `Arc<T>` entries strictly
/// outside both the seqlock window and `write_lock`.
pub(crate) struct SlotWindow<T> {
    store: Arc<Store>,
    slots: Box<[SlotCell<T>]>,
    _memory: MemoryLease,
    lane_mask: [AtomicU64; LANES],
    pub(super) generation: AtomicU64,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for SlotWindow write serialization.
    pub(super) write_lock: Mutex<()>,
    label: &'static str,
}

impl<T> SlotWindow<T> {
    /// Eagerly reserve and initialize the fixed projection slot window.
    pub(crate) fn new(store: Arc<Store>, label: &'static str) -> Result<Self> {
        let memory = store.reserve_memory(WINDOW * size_of::<SlotCell<T>>())?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(WINDOW)
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed").into()))?;
        slots.resize_with(WINDOW, SlotCell::empty);
        #[allow(clippy::disallowed_types)]
        // Deliberate fail-closed panic fence for SlotWindow write serialization.
        let write_lock = Mutex::new(());
        // Eagerly initialize platform-lazy Mutex internals (e.g. macOS os_unfair_lock
        // box) before returning so post-commit insert/retire perform zero allocations.
        drop(write_lock.lock());
        Ok(Self {
            store,
            slots: slots.into_boxed_slice(),
            _memory: memory,
            lane_mask: std::array::from_fn(|_| AtomicU64::new(0)),
            generation: AtomicU64::new(0),
            write_lock,
            label,
        })
    }

    /// Validate that an incoming proof payload belongs to this window's `Store`.
    pub(crate) fn check_payload(&self, payload: &Payload<'_>) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(Error::Corruption(
                format!("{} received proof from another Store", self.label).into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub(crate) fn belongs_to(&self, store: &Arc<Store>) -> bool {
        Arc::ptr_eq(&self.store, store)
    }

    /// Install or replace the entry at the physical slot for `(payload.lane(), record.sequence())`.
    pub(crate) fn insert(
        &self,
        payload: &Payload<'_>,
        record: &Record,
        value: Arc<T>,
    ) -> Result<()> {
        self.check_payload(payload)?;
        let slot = slot_index(payload.lane(), record.sequence()).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
        })?;
        let target = self.slots.get(slot).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
        })?;
        let lane = lane_of(slot);
        let bit = 1u64 << (slot % SLOTS as usize);
        let replaced = {
            let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
            let _seq = WriteSeqGuard::enter(&self.generation);
            let prev = target.swap(Some(value));
            self.lane_mask[lane].fetch_or(bit, Ordering::Release);
            prev
        };
        drop(replaced);
        Ok(())
    }

    /// Retire all slots whose `(lane, incarnation, sequence)` are covered by `checkpoint`.
    pub(crate) fn retire(&self, checkpoint: &Checkpoint) -> Result<()>
    where
        T: SlotEntry,
    {
        if !checkpoint.belongs_to(&self.store) {
            return Err(Error::Conflict(
                format!("{} checkpoint belongs to another Store", self.label).into(),
            ));
        }
        if self.write_lock.is_poisoned() {
            return Err(self.poisoned());
        }
        if self.is_empty_acquire() {
            return Ok(());
        }
        let mut retired: [Option<Arc<T>>; WINDOW] = [const { None }; WINDOW];
        let mut retired_len = 0usize;
        {
            let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
            let mut to_clear = [0u64; LANES];
            for (lane, clear_mask) in to_clear.iter_mut().enumerate() {
                let mut mask = self.lane_mask[lane].load(Ordering::Relaxed);
                while mask != 0 {
                    let bit_idx = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let slot = lane * SLOTS as usize + bit_idx;
                    if self.slots[slot].inspect(|item| {
                        item.is_some_and(|item| {
                            checkpoint.includes(lane, item.incarnation(), item.sequence())
                        })
                    }) {
                        *clear_mask |= 1u64 << bit_idx;
                    }
                }
            }
            if to_clear.iter().all(|&m| m == 0) {
                return Ok(());
            }
            let _seq = WriteSeqGuard::enter(&self.generation);
            for (lane, mut clear_mask) in to_clear.into_iter().enumerate() {
                if clear_mask == 0 {
                    continue;
                }
                self.lane_mask[lane].fetch_and(!clear_mask, Ordering::Release);
                while clear_mask != 0 {
                    let bit_idx = clear_mask.trailing_zeros() as usize;
                    clear_mask &= clear_mask - 1;
                    let slot = lane * SLOTS as usize + bit_idx;
                    if let Some(prev) = self.slots[slot].swap(None) {
                        retired[retired_len] = Some(prev);
                        retired_len += 1;
                    }
                }
            }
        }
        drop(retired);
        Ok(())
    }

    /// Return `true` if any occupied slot satisfies `predicate`, skipping slot loads when idle.
    pub(crate) fn any(&self, mut predicate: impl FnMut(&T) -> bool) -> Result<bool> {
        let ((), found) = self.capture_and_apply(
            || Ok(()),
            || false,
            |slots| Ok(slots.iter().flatten().any(|item| predicate(item))),
        )?;
        Ok(found)
    }

    /// Capture a consistent view of occupied slots via seqlock, returning `empty()` when idle.
    pub(crate) fn read_slots<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<Arc<T>>]) -> Result<R>,
    ) -> Result<R> {
        let ((), result) = self.capture_and_apply(|| Ok(()), empty, read)?;
        Ok(result)
    }

    /// Capture a `Store` snapshot linearized with a seqlock read over occupied slots.
    ///
    /// When `lane_mask` is all-zero, skips slot loads and returns `(store.snapshot()?, empty())`.
    pub(crate) fn snapshot_and_read<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<Arc<T>>]) -> Result<R>,
    ) -> Result<(Snapshot, R)> {
        self.capture_and_apply(|| self.store.snapshot(), empty, read)
    }

    /// Capture a `Store` snapshot and all matching slots whose sequence is strictly
    /// above that snapshot's persisted lane checkpoint cut.
    pub(crate) fn snapshot_pending(
        &self,
        predicate: impl Fn(&T) -> bool,
        reader_of: impl Fn(&T) -> LaneCheckpoint,
        label: &str,
    ) -> Result<(Snapshot, Vec<Arc<T>>, Option<MemoryLease>)>
    where
        T: SlotEntry,
    {
        let (snapshot, (mut candidates, memory)) = self.snapshot_and_read(
            || (Vec::new(), None),
            |slots| {
                let matching = || {
                    slots.iter().enumerate().filter_map(|(slot, row)| {
                        row.as_ref()
                            .filter(|row| predicate(row))
                            .map(|row| (lane_of(slot), row))
                    })
                };
                let count = matching().count();
                if count == 0 {
                    return Ok((Vec::new(), None));
                }
                let memory = self
                    .store
                    .reserve_memory(count * size_of::<(usize, Arc<T>)>() + 128)?;
                let mut candidates = Vec::new();
                candidates.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted(format!("{label} projection allocation failed").into())
                })?;
                for (lane, row) in matching() {
                    candidates.push((lane, row.clone()));
                }
                Ok((candidates, Some(memory)))
            },
        )?;
        if candidates.is_empty() {
            return Ok((snapshot, Vec::new(), None));
        }
        let mut readers = [None; LANES];
        for &(lane, ref row) in &candidates {
            record_lane_reader(&mut readers, lane, reader_of(row), label)?;
        }
        let cuts = resolve_lane_cuts(&self.store, &snapshot, readers)?;
        candidates.retain(|(lane, row)| row.sequence() > cuts[*lane]);
        let rows = candidates.into_iter().map(|(_, row)| row).collect();
        Ok((snapshot, rows, memory))
    }

    pub(super) fn capture_and_apply<S, R>(
        &self,
        mut take_state: impl FnMut() -> Result<S>,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<Arc<T>>]) -> Result<R>,
    ) -> Result<(S, R)> {
        let mut spins = 0u32;
        loop {
            if self.write_lock.is_poisoned() {
                return Err(self.poisoned());
            }
            let g1 = self.generation.load(Ordering::Acquire);
            if g1 & 1 != 0 {
                backoff_step(&mut spins);
                continue;
            }
            let masks: [u64; LANES] =
                std::array::from_fn(|lane| self.lane_mask[lane].load(Ordering::Acquire));
            let state = take_state()?;
            if masks.iter().all(|&mask| mask == 0) {
                fence(Ordering::Acquire);
                if self.generation.load(Ordering::Acquire) == g1 {
                    if self.write_lock.is_poisoned() {
                        return Err(self.poisoned());
                    }
                    return Ok((state, empty()));
                }
                drop(state);
                backoff_step(&mut spins);
                continue;
            }
            let mut buf: [Option<Arc<T>>; WINDOW] = [const { None }; WINDOW];
            let mut contended = false;
            'scan: for (lane, mut mask) in masks.into_iter().enumerate() {
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let slot = lane * SLOTS as usize + bit;
                    let Some(entry) = self.slots[slot].try_load_full() else {
                        contended = true;
                        break 'scan;
                    };
                    buf[slot] = entry;
                }
            }
            if !contended {
                fence(Ordering::Acquire);
                if self.generation.load(Ordering::Acquire) == g1 {
                    if self.write_lock.is_poisoned() {
                        return Err(self.poisoned());
                    }
                    return Ok((state, read(&buf)?));
                }
            }
            drop(buf);
            drop(state);
            backoff_step(&mut spins);
        }
    }

    fn is_empty_acquire(&self) -> bool {
        self.lane_mask
            .iter()
            .all(|mask| mask.load(Ordering::Acquire) == 0)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn occupied_count(&self) -> usize {
        self.lane_mask
            .iter()
            .map(|mask| mask.load(Ordering::Acquire).count_ones() as usize)
            .sum()
    }

    fn poisoned(&self) -> Error {
        Error::OutcomeUnknown(format!("{} is fenced", self.label).into())
    }
}

pub(crate) const fn lane_of(slot: usize) -> usize {
    slot / SLOTS as usize
}

fn slot_index(lane: usize, sequence: u64) -> Option<usize> {
    if lane >= LANES {
        return None;
    }
    let seq_offset = sequence.checked_sub(1)? % SLOTS;
    Some(lane * SLOTS as usize + seq_offset as usize)
}

pub(crate) fn record_lane_reader(
    readers: &mut [Option<LaneCheckpoint>; LANES],
    lane: usize,
    reader: LaneCheckpoint,
    label: &str,
) -> Result<()> {
    let slot = readers.get_mut(lane).ok_or_else(|| {
        Error::Corruption(format!("{label} lane is outside projection window").into())
    })?;
    if slot.is_some_and(|existing| existing != reader) {
        return Err(Error::Corruption(
            format!("{label} lane checkpoint reader mismatch").into(),
        ));
    }
    *slot = Some(reader);
    Ok(())
}

pub(crate) fn resolve_lane_cuts(
    store: &Store,
    snapshot: &Snapshot,
    readers: [Option<LaneCheckpoint>; LANES],
) -> Result<[u64; LANES]> {
    let mut cuts = [0u64; LANES];
    for (cut, reader) in cuts.iter_mut().zip(readers) {
        if let Some(reader) = reader {
            *cut = reader.sequence(store, snapshot)?;
        }
    }
    Ok(cuts)
}
