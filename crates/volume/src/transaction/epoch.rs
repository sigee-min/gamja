//! Sharded EBR epoch locks and wait-free read-view registry for active snapshots.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{Error, Result};

use super::{
    Inner,
    pins::{
        EPOCH_SLOT_COUNT, EpochSlot, EpochSlotAdmission, PinHandle, RetireOutcome, SLOT_PENDING,
        SnapshotPin,
    },
    read,
};

pub(super) const EPOCH_SHARDS: usize = 64;
pub(super) const READ_VIEW_SHARDS: usize = 16;

const DRAINING_BIT: usize = 1usize << (usize::BITS - 1);
const COLLECTING_BIT: usize = 1usize << (usize::BITS - 2);
const CLOSED_BITS: usize = DRAINING_BIT | COLLECTING_BIT;
const VIEW_COUNT_MASK: usize = !CLOSED_BITS;

/// Cache-line-padded per-shard EBR epoch RwLock so hot physical reads never share cache lines.
pub(crate) struct PaddedEpochShard(pub(crate) model::CachePadded<parking_lot::RwLock<()>>);

impl Default for PaddedEpochShard {
    fn default() -> Self {
        Self(model::CachePadded::new(parking_lot::RwLock::new(())))
    }
}

pub(super) fn current_epoch_shard() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (EPOCH_SHARDS - 1);
    }
    SHARD.try_with(|&idx| idx).unwrap_or(0)
}

pub(super) fn current_epoch_slot() -> usize {
    static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SLOT: usize = NEXT_SLOT.fetch_add(1, Ordering::Relaxed) & (EPOCH_SLOT_COUNT - 1);
    }
    SLOT.try_with(|&idx| idx).unwrap_or(0)
}

pub(super) fn current_view_shard() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (READ_VIEW_SHARDS - 1);
    }
    SHARD.try_with(|&idx| idx).unwrap_or(0)
}

/// Pins logically revoked by one expiry pass whose generations still protect reclaim until the
/// expiring caller crosses every read-epoch barrier. Leaking it fails closed (protection kept).
#[derive(Default)]
#[must_use = "retired pins keep reclaim protection until released after the read-epoch barrier"]
pub(crate) struct RetiredPins {
    slots: Vec<u16>,
    overflow: Vec<Arc<SnapshotPin>>,
    revoked_admitting: u64,
}

impl RetiredPins {
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty() && self.overflow.is_empty() && self.revoked_admitting == 0
    }

    pub(crate) fn needs_read_barrier(&self) -> bool {
        !self.slots.is_empty() || !self.overflow.is_empty()
    }

    pub(crate) fn len(&self) -> u64 {
        (self.slots.len() + self.overflow.len()) as u64 + self.revoked_admitting
    }
}

#[derive(Default)]
pub(crate) struct ReadViewShard {
    next_seq: u64,
    pub(crate) views: BTreeMap<u64, Arc<SnapshotPin>>,
}

impl ReadViewShard {
    pub(crate) fn insert(
        &mut self,
        shard_idx: usize,
        generation: u64,
        created: Instant,
    ) -> Arc<SnapshotPin> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let view_id = (seq << 4) | (shard_idx as u64);
        let pin = Arc::new(SnapshotPin::new(view_id, generation, created));
        self.views.insert(view_id, pin.clone());
        pin
    }
}

/// Wait-free 256-slot EBR table + 16-shard overflow fallback registry of active read snapshots.
///
/// Fast-path snapshot open and drop only touch the packed atomic state and one cache-line-padded
/// `EpochSlot` (zero shard mutexes, zero heap allocations). Overflow shards handle `>256`
/// concurrent views, same-thread nested views, and `try_clone()` forks.
pub(crate) struct ReadViewRegistry {
    state: model::CachePadded<AtomicUsize>,
    epoch_origin: Instant,
    slots: [model::CachePadded<EpochSlot>; EPOCH_SLOT_COUNT],
    shards: [model::CachePadded<parking_lot::Mutex<ReadViewShard>>; READ_VIEW_SHARDS],
}

impl Default for ReadViewRegistry {
    fn default() -> Self {
        Self {
            state: model::CachePadded::new(AtomicUsize::new(0)),
            epoch_origin: Instant::now(),
            slots: std::array::from_fn(|_| model::CachePadded::new(EpochSlot::new())),
            shards: std::array::from_fn(|_| {
                model::CachePadded::new(parking_lot::Mutex::new(ReadViewShard::default()))
            }),
        }
    }
}

pub(crate) struct ViewSlotGuard<'a> {
    registry: &'a ReadViewRegistry,
    inner: &'a Inner,
    armed: bool,
    epoch_slot: Option<(u16, EpochSlotAdmission)>,
}

impl ViewSlotGuard<'_> {
    pub(crate) fn has_epoch_slot(&self) -> bool {
        self.epoch_slot.is_some()
    }

    #[cfg(test)]
    pub(crate) fn epoch_slot_index(&self) -> Option<u16> {
        self.epoch_slot.as_ref().map(|(idx, _)| *idx)
    }

    pub(crate) fn is_epoch_slot_expired(&self) -> bool {
        match self.epoch_slot.as_ref() {
            Some((idx, admission)) => {
                self.registry.slots[*idx as usize].is_admission_expired(admission)
            }
            None => false,
        }
    }

    pub(crate) fn stage_epoch_generation(&self, generation: u64) -> Result<()> {
        let Some((idx, admission)) = self.epoch_slot.as_ref() else {
            return Err(Error::Corruption(
                "missing epoch slot admission guard".into(),
            ));
        };
        self.registry.slots[*idx as usize].stage_generation(admission, generation)
    }

    /// Finalize the owned epoch slot admission (`STATE_ADMITTING -> STATE_LIVE`), disarm this
    /// RAII guard, and transfer ownership into the returned `PinHandle`.
    pub(crate) fn finalize_epoch_slot(&mut self) -> Result<PinHandle> {
        let Some((idx, admission)) = self.epoch_slot.take() else {
            return Err(Error::Corruption(
                "missing epoch slot admission guard".into(),
            ));
        };
        match self.registry.slots[idx as usize].finalize_admission(admission) {
            Ok(live_seq) => {
                self.armed = false;
                Ok(PinHandle::EpochSlot { idx, seq: live_seq })
            }
            Err(admission) => {
                self.epoch_slot = Some((idx, admission));
                Err(read::pin_expired())
            }
        }
    }

    pub(crate) fn release_epoch_slot_for_overflow(&mut self) {
        if let Some((idx, admission)) = self.epoch_slot.take() {
            self.registry.slots[idx as usize].abort_admission(admission);
        }
    }

    pub(crate) fn disarm(&mut self) {
        debug_assert!(self.epoch_slot.is_none());
        self.armed = false;
    }
}

impl Drop for ViewSlotGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            debug_assert!(self.epoch_slot.is_none());
            return;
        }
        if let Some((idx, admission)) = self.epoch_slot.take() {
            self.registry.slots[idx as usize].abort_admission(admission);
        }
        if self.registry.release_slot() {
            let _admission = self.inner.lock_admission();
            self.inner.changed.notify_all();
        }
    }
}

impl ReadViewRegistry {
    pub(crate) fn active_views(&self) -> usize {
        self.state.load(Ordering::SeqCst) & VIEW_COUNT_MASK
    }

    pub(crate) fn is_draining(&self) -> bool {
        (self.state.load(Ordering::Acquire) & DRAINING_BIT) != 0
    }

    pub(crate) fn set_draining(&self) {
        self.state.fetch_or(DRAINING_BIT, Ordering::SeqCst);
    }

    pub(crate) fn try_start_collecting(&self) -> bool {
        self.state
            .compare_exchange(0, COLLECTING_BIT, Ordering::SeqCst, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn finish_collecting(&self) {
        self.state.fetch_and(!COLLECTING_BIT, Ordering::SeqCst);
    }

    fn encode_created(&self, created: Instant) -> Option<u64> {
        let offset = created.checked_duration_since(self.epoch_origin)?;
        u64::try_from(offset.as_nanos()).ok()
    }

    fn decode_created(&self, created_ns: u64) -> Instant {
        self.epoch_origin + Duration::from_nanos(created_ns)
    }

    pub(crate) fn try_acquire_raw(&self, max_read_views: usize, allow_closed: bool) -> Result<()> {
        let effective_limit = if crate::budget::io_budget_class() == crate::budget::Class::Control {
            max_read_views.saturating_add(64)
        } else {
            max_read_views
        };
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if !allow_closed && (cur & CLOSED_BITS) != 0 {
                return Err(Error::ResourceExhausted("raw store is draining".into()));
            }
            let count = cur & VIEW_COUNT_MASK;
            if count >= effective_limit {
                return Err(Error::ResourceExhausted(
                    "raw read-view limit reached".into(),
                ));
            }
            let next = (cur & CLOSED_BITS) | (count + 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    pub(crate) fn acquire_view_guard<'a>(
        &'a self,
        inner: &'a Inner,
        max_read_views: usize,
        allow_closed: bool,
    ) -> Result<ViewSlotGuard<'a>> {
        self.try_acquire_raw(max_read_views, allow_closed)?;
        let created_ns = self.encode_created(Instant::now());
        let idx = current_epoch_slot();
        // Out-of-range creation timestamps use the existing overflow path.
        let epoch_slot = created_ns
            .and_then(|created_ns| self.slots[idx].try_acquire(created_ns))
            .map(|seq| (idx as u16, seq));
        Ok(ViewSlotGuard {
            registry: self,
            inner,
            armed: true,
            epoch_slot,
        })
    }

    pub(crate) fn acquire_view_pin(
        &self,
        inner: &Inner,
        max_read_views: usize,
        allow_closed: bool,
        generation: u64,
    ) -> Result<PinHandle> {
        let mut guard = self.acquire_view_guard(inner, max_read_views, allow_closed)?;
        if guard.has_epoch_slot() {
            if generation < SLOT_PENDING {
                guard.stage_epoch_generation(generation)?;
                return guard.finalize_epoch_slot();
            }
            guard.release_epoch_slot_for_overflow();
        }
        let shard_idx = current_view_shard();
        let pin = self
            .lock_shard(shard_idx)
            .insert(shard_idx, generation, Instant::now());
        guard.disarm();
        Ok(PinHandle::Overflow(pin))
    }

    pub(crate) fn lock_shard(
        &self,
        shard_idx: usize,
    ) -> parking_lot::MutexGuard<'_, ReadViewShard> {
        self.shards[shard_idx & (READ_VIEW_SHARDS - 1)].lock()
    }

    #[inline]
    pub(crate) fn is_pin_revoked(&self, pin: &PinHandle) -> bool {
        match pin {
            PinHandle::EpochSlot { idx, seq } => self.slots[*idx as usize].is_revoked_for(*seq),
            PinHandle::Overflow(pin) => pin.is_revoked(),
        }
    }

    pub(crate) fn pin_created(&self, pin: &PinHandle) -> Option<Instant> {
        match pin {
            PinHandle::EpochSlot { idx, seq } => self.slots[*idx as usize]
                .snapshot_created_ns(*seq)
                .map(|ns| self.decode_created(ns)),
            PinHandle::Overflow(pin) => (!pin.is_revoked()).then_some(pin.created),
        }
    }

    pub(crate) fn admit_clone_in_shard(
        &self,
        shard_idx: usize,
        max_read_views: usize,
        generation: u64,
        parent_pin: &PinHandle,
    ) -> Result<PinHandle> {
        let mut shard = self.lock_shard(shard_idx);
        let Some(created) = self.pin_created(parent_pin) else {
            return Err(read::pin_expired());
        };
        self.try_acquire_raw(max_read_views, true)?;
        Ok(PinHandle::Overflow(
            shard.insert(shard_idx, generation, created),
        ))
    }

    fn release_slot(&self) -> bool {
        let prev = self.state.fetch_sub(1, Ordering::SeqCst);
        (prev & DRAINING_BIT) != 0
    }

    pub(crate) fn release_view(&self, pin: &PinHandle) -> bool {
        match pin {
            PinHandle::EpochSlot { idx, seq } => self.slots[*idx as usize].release(*seq),
            PinHandle::Overflow(pin) => {
                let shard_idx = (pin.view_id as usize) & (READ_VIEW_SHARDS - 1);
                let mut shard = self.shards[shard_idx].lock();
                shard.views.remove(&pin.view_id);
            }
        }
        self.release_slot()
    }

    pub(crate) fn min_active_reader_gen(&self) -> Option<u64> {
        // Pair with the SeqCst store+fence in `admit_published_view` so `reclaim_eligible_segments`
        // can never miss an admitted reader on weakly-ordered architectures.
        std::sync::atomic::fence(Ordering::SeqCst);
        let mut min_gen: Option<u64> = None;
        // Retired (revoked) views stay registered until their read-epoch barrier is crossed, so
        // every registered generation protects reclaim regardless of its revocation state.
        for slot in &self.slots {
            if let Some(generation) = slot.protected_generation() {
                min_gen = Some(min_gen.map_or(generation, |cur| cur.min(generation)));
            }
        }
        for shard in &self.shards {
            let guard = shard.lock();
            for pin in guard.views.values() {
                min_gen = Some(min_gen.map_or(pin.generation, |cur| cur.min(pin.generation)));
            }
        }
        min_gen
    }

    pub(crate) fn oldest_pinned_age_secs(&self, now: Instant) -> u64 {
        let mut max_age = 0u64;
        for slot in &self.slots {
            if let Some(created_ns) = slot.active_created_ns() {
                let age = now.saturating_duration_since(self.decode_created(created_ns));
                max_age = max_age.max(age.as_secs());
            }
        }
        for shard in &self.shards {
            let guard = shard.lock();
            for pin in guard.views.values() {
                if !pin.is_revoked() {
                    max_age = max_age.max(now.saturating_duration_since(pin.created).as_secs());
                }
            }
        }
        max_age
    }

    pub(crate) fn count_expired_pins(&self, now: Instant, ttl: Duration) -> usize {
        let is_expired = |created| now.saturating_duration_since(created) >= ttl;
        let mut count = 0usize;
        for slot in &self.slots {
            if let Some(created_ns) = slot.active_created_ns()
                && is_expired(self.decode_created(created_ns))
            {
                count += 1;
            }
        }
        for shard in &self.shards {
            let guard = shard.lock();
            count += guard
                .views
                .values()
                .filter(|pin| !pin.is_revoked() && is_expired(pin.created))
                .count();
        }
        count
    }

    /// Logically revoke every pin that reached `ttl` at `now` while keeping its generation
    /// protected from reclaim. The returned [`RetiredPins`] must be passed to
    /// [`Self::release_retired`] only after every read-epoch barrier has been crossed.
    pub(crate) fn retire_stale_pins(&self, now: Instant, ttl: Duration) -> RetiredPins {
        let is_expired = |created| now.saturating_duration_since(created) >= ttl;
        let mut retired = RetiredPins::default();
        for (idx, slot) in self.slots.iter().enumerate() {
            match slot.try_retire_if_stale(|created_ns| is_expired(self.decode_created(created_ns)))
            {
                RetireOutcome::NotExpired => {}
                RetireOutcome::RetiredLive => retired.slots.push(idx as u16),
                RetireOutcome::RevokedAdmitting => retired.revoked_admitting += 1,
            }
        }
        for shard in &self.shards {
            let guard = shard.lock();
            for pin in guard.views.values() {
                if !pin.is_revoked() && is_expired(pin.created) {
                    pin.revoked.store(true, Ordering::Release);
                    retired.overflow.push(Arc::clone(pin));
                }
            }
        }
        retired
    }

    /// Release reclaim protection of pins retired by [`Self::retire_stale_pins`] once their
    /// in-flight reads have drained.
    pub(crate) fn release_retired(&self, retired: RetiredPins) {
        for idx in retired.slots {
            self.slots[idx as usize].release_retired();
        }
        for pin in retired.overflow {
            let shard_idx = (pin.view_id as usize) & (READ_VIEW_SHARDS - 1);
            // The owner may already have released its view; `view_id`s are never reused.
            self.shards[shard_idx].lock().views.remove(&pin.view_id);
        }
    }

}

