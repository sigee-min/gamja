#![forbid(unsafe_code)]
//! Lock-free per-thread escrow sharding for `Class::General` budget reservations.
//!
//! Small reservations acquire/return bytes from cache-line padded per-slot atomics
//! to avoid contending on the global `used_bytes` atomic counter. Exited threads
//! leave idle chunks inside `State::escrow_slots`, which are drained on memory pressure
//! without leaking budget in dead thread-local storage.

use std::sync::atomic::{AtomicUsize, Ordering};

use model::CachePadded;

use super::{Class, State};

pub(super) const ESCROW_SHARDS: usize = 32;
const ESCROW_SHARD_MASK: usize = ESCROW_SHARDS - 1;
pub(super) const MIN_ESCROW_MEMORY_BYTES: usize = 4 * 1024 * 1024;
pub(super) const ESCROW_MAX_LEASE: usize = 64 * 1024;
pub(super) const ESCROW_SLOT_CAP: usize = 256 * 1024;

static NEXT_THREAD_SLOT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_ESCROW_SLOT: usize =
        NEXT_THREAD_SLOT.fetch_add(1, Ordering::Relaxed) & ESCROW_SHARD_MASK;
}

#[inline]
fn current_escrow_slot() -> usize {
    THREAD_ESCROW_SLOT.try_with(|&slot| slot).unwrap_or(0)
}

pub(super) fn escrow_chunk_bytes(memory_bytes: usize) -> usize {
    (memory_bytes / 64).clamp(ESCROW_MAX_LEASE, ESCROW_SLOT_CAP)
}

pub(super) fn new_escrow_slots() -> [CachePadded<AtomicUsize>; ESCROW_SHARDS] {
    std::array::from_fn(|_| CachePadded::new(AtomicUsize::new(0)))
}

impl State {
    #[inline]
    pub(super) fn escrow_eligible(&self, bytes: usize, class: Class) -> bool {
        self.escrow_enabled && class == Class::General && bytes <= ESCROW_MAX_LEASE
    }

    pub(super) fn try_reserve_escrow(&self, bytes: usize) -> bool {
        let slot_idx = current_escrow_slot();
        if self.try_take_from_escrow(slot_idx, bytes) {
            return true;
        }
        let chunk = self.escrow_chunk_bytes.max(bytes);
        if self.try_reserve_global_bytes(chunk, Class::General).is_ok() {
            self.deposit_escrow_remainder(slot_idx, chunk - bytes);
            return true;
        }
        false
    }

    fn try_take_from_escrow(&self, slot_idx: usize, bytes: usize) -> bool {
        let slot = &self.escrow_slots[slot_idx];
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            if cur < bytes {
                return false;
            }
            match slot.compare_exchange_weak(cur, cur - bytes, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    fn deposit_escrow_remainder(&self, slot_idx: usize, remainder: usize) {
        if remainder == 0 {
            return;
        }
        let slot = &self.escrow_slots[slot_idx];
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            let room = ESCROW_SLOT_CAP.saturating_sub(cur);
            let accept = remainder.min(room);
            if accept == 0 {
                self.release_global_bytes(remainder, Class::General);
                return;
            }
            match slot.compare_exchange_weak(cur, cur + accept, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    let spill = remainder - accept;
                    if spill > 0 {
                        self.release_global_bytes(spill, Class::General);
                    }
                    return;
                }
                Err(observed) => cur = observed,
            }
        }
    }

    pub(super) fn try_return_to_escrow(&self, bytes: usize) -> bool {
        let slot = &self.escrow_slots[current_escrow_slot()];
        let mut cur = slot.load(Ordering::Relaxed);
        loop {
            if cur > ESCROW_SLOT_CAP || bytes > ESCROW_SLOT_CAP - cur {
                return false;
            }
            match slot.compare_exchange_weak(cur, cur + bytes, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    pub(super) fn idle_escrow_bytes(&self) -> usize {
        if !self.escrow_enabled {
            return 0;
        }
        let mut idle = 0usize;
        for slot in &self.escrow_slots {
            idle = idle.saturating_add(slot.load(Ordering::Acquire));
        }
        idle
    }

    pub(super) fn drain_escrow_all(&self) -> usize {
        if !self.escrow_enabled {
            return 0;
        }
        let mut drained = 0usize;
        for slot in &self.escrow_slots {
            let idle = slot.swap(0, Ordering::AcqRel);
            if idle > 0 {
                drained = drained.saturating_add(idle);
            }
        }
        if drained > 0 {
            self.release_global_bytes(drained, Class::General);
        }
        drained
    }

    pub(super) fn snapshot_used_and_escrow(&self) -> (usize, usize) {
        if !self.escrow_enabled {
            return (self.used_bytes.load(Ordering::Acquire), 0);
        }
        for _ in 0..3 {
            let before = self.used_bytes.load(Ordering::Acquire);
            let idle = self.idle_escrow_bytes();
            let after = self.used_bytes.load(Ordering::Acquire);
            if before == after {
                return (after, idle);
            }
        }
        let global_used = self.used_bytes.load(Ordering::Acquire);
        let idle = self.idle_escrow_bytes();
        (global_used, idle)
    }
}

