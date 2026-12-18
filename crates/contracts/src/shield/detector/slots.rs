#![forbid(unsafe_code)]
//! Bucket-synchronized cache-line-aligned sliding-window table for `ShieldDetector`.

use model::{Error, Result};
use parking_lot::Mutex;

pub(super) const SLOT_TABLE_LEN: usize = 1024;
pub(super) const PROBE_LEN: usize = 4;
pub(super) const BUCKET_COUNT: usize = SLOT_TABLE_LEN / PROBE_LEN;

const _: () = {
    assert!(SLOT_TABLE_LEN.is_multiple_of(PROBE_LEN));
    assert!(BUCKET_COUNT.is_power_of_two());
};

#[derive(Clone, Copy, Debug)]
pub(super) struct SlotState {
    pub(super) tag: u64,
    pub(super) window_start_ms: u64,
    pub(super) last_alert_ms: Option<u64>,
    pub(super) last_alert_definite: bool,
    pub(super) burst_ops: u64,
    pub(super) raw_bytes: u64,
    pub(super) compressed_bytes: u64,
    pub(super) overwrite_ops: u64,
    pub(super) delete_ops: u64,
    pub(super) extension_mutated_ops: u64,
    pub(super) ransom_note_detected: bool,
}

impl SlotState {
    pub(super) const fn empty() -> Self {
        Self {
            tag: 0,
            window_start_ms: 0,
            last_alert_ms: None,
            last_alert_definite: false,
            burst_ops: 0,
            raw_bytes: 0,
            compressed_bytes: 0,
            overwrite_ops: 0,
            delete_ops: 0,
            extension_mutated_ops: 0,
            ransom_note_detected: false,
        }
    }

    pub(super) fn is_occupied(&self) -> bool {
        self.tag != 0
    }

    /// Returns `true` when `now_ms` precedes the active window start `[window_start_ms, window_start_ms + window_ms)`.
    pub(super) fn is_before_active_window(&self, now_ms: u64) -> bool {
        self.tag != 0 && now_ms < self.window_start_ms
    }

    pub(super) fn is_expired(&self, now_ms: u64, window_ms: u64) -> bool {
        self.tag != 0 && now_ms.saturating_sub(self.window_start_ms) >= window_ms
    }

    /// Returns `true` when `now_ms` belongs to the active window `[window_start_ms, window_start_ms + window_ms)`.
    pub(super) fn contains_timestamp(&self, now_ms: u64, window_ms: u64) -> bool {
        self.tag != 0
            && !self.is_before_active_window(now_ms)
            && !self.is_expired(now_ms, window_ms)
    }

    pub(super) fn claim(&mut self, tag: u64, now_ms: u64) {
        self.tag = tag;
        self.window_start_ms = now_ms;
        self.last_alert_ms = None;
        self.reset_counters();
    }

    pub(super) fn roll_window_if_expired(&mut self, now_ms: u64, window_ms: u64) {
        if self.is_expired(now_ms, window_ms) {
            self.window_start_ms = now_ms;
            self.reset_counters();
        }
    }

    fn reset_counters(&mut self) {
        self.last_alert_definite = false;
        self.burst_ops = 0;
        self.raw_bytes = 0;
        self.compressed_bytes = 0;
        self.overwrite_ops = 0;
        self.delete_ops = 0;
        self.extension_mutated_ops = 0;
        self.ransom_note_detected = false;
    }
}

/// Fixed `PROBE_LEN`-way bucket synchronized by a single mutex so lookup, ownership selection,
/// reclamation, rollover, and counter updates agree atomically on one authoritative slot per tag.
#[repr(align(64))]
pub(super) struct SlotBucket {
    slots: Mutex<[SlotState; PROBE_LEN]>,
}

impl SlotBucket {
    pub(super) const fn new() -> Self {
        Self {
            slots: Mutex::new([SlotState::empty(); PROBE_LEN]),
        }
    }

    pub(super) fn occupied_count(&self) -> usize {
        self.slots
            .lock()
            .iter()
            .filter(|slot| slot.is_occupied())
            .count()
    }
}

/// Result of attempting to apply an observation to a claimed slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimOutcome<T> {
    Applied(T),
    StaleObservation,
    TableSaturated,
}

pub(super) fn bucket_index(tag: u64) -> usize {
    (tag as usize) & (BUCKET_COUNT - 1)
}

fn alloc_bucket_vec() -> Vec<SlotBucket> {
    let mut vec = Vec::with_capacity(BUCKET_COUNT);
    for _ in 0..BUCKET_COUNT {
        vec.push(SlotBucket::new());
    }
    vec
}

pub(super) fn try_alloc_slot_table() -> Result<Box<[SlotBucket; BUCKET_COUNT]>> {
    alloc_bucket_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| Error::ResourceExhausted("failed to initialize shield slot table".into()))
}

pub(super) fn alloc_slot_table_infallible() -> Box<[SlotBucket; BUCKET_COUNT]> {
    // Size is fixed to BUCKET_COUNT == 256; fallback unreachable.
    match alloc_bucket_vec().into_boxed_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => loop {
            std::hint::spin_loop();
        },
    }
}

/// Run `f` while holding the bucket lock for the authoritative active slot owned by `tag`.
/// Returns `None` if no slot exists for `tag` or if `now_ms` falls outside `[window_start_ms, window_start_ms + window_ms)`.
pub(super) fn with_active_slot<T>(
    buckets: &[SlotBucket; BUCKET_COUNT],
    tag: u64,
    now_ms: u64,
    window_ms: u64,
    f: impl FnOnce(&mut SlotState) -> Option<T>,
) -> Option<T> {
    let mut bucket = buckets[bucket_index(tag)].slots.lock();
    let slot = bucket.iter_mut().find(|slot| slot.tag == tag)?;
    if !slot.contains_timestamp(now_ms, window_ms) {
        return None;
    }
    f(slot)
}

/// Atomically locate the unique existing slot for `tag` or claim one empty/expired slot in its
/// authoritative bucket, then run `f` under that bucket's lock.
///
/// Never creates duplicate slots for the same `tag` and never aliases another active identity's
/// slot: returns [`ClaimOutcome::TableSaturated`] when every slot in the bucket is actively owned
/// by other identities, and [`ClaimOutcome::StaleObservation`] when `now_ms` precedes the active
/// window start of `tag`'s existing slot.
pub(super) fn with_claimed_slot<T>(
    buckets: &[SlotBucket; BUCKET_COUNT],
    tag: u64,
    now_ms: u64,
    window_ms: u64,
    f: impl FnOnce(&mut SlotState) -> T,
) -> ClaimOutcome<T> {
    let mut bucket = buckets[bucket_index(tag)].slots.lock();

    // Pass 1: reuse the unique authoritative slot already owned by `tag`, if present.
    if let Some(slot) = bucket.iter_mut().find(|slot| slot.tag == tag) {
        if slot.is_before_active_window(now_ms) {
            return ClaimOutcome::StaleObservation;
        }
        slot.roll_window_if_expired(now_ms, window_ms);
        return ClaimOutcome::Applied(f(slot));
    }

    // Pass 2: prefer an empty slot; otherwise reclaim the oldest expired slot in the bucket.
    let target_idx = bucket
        .iter()
        .position(|slot| !slot.is_occupied())
        .or_else(|| {
            bucket
                .iter()
                .enumerate()
                .filter(|(_, slot)| slot.is_expired(now_ms, window_ms))
                .min_by_key(|(_, slot)| slot.window_start_ms)
                .map(|(idx, _)| idx)
        });
    let Some(idx) = target_idx else {
        return ClaimOutcome::TableSaturated;
    };
    let slot = &mut bucket[idx];
    slot.claim(tag, now_ms);
    ClaimOutcome::Applied(f(slot))
}

pub(super) fn hash_principal_bucket(principal: &str, bucket: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in principal.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x100000001b3);
    for b in bucket.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    // SplitMix64 finalizer for uniform low bits in 1024-slot index.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^= h >> 31;
    if h == 0 { 1 } else { h }
}
