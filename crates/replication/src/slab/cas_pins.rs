//! WAL-safe in-memory delta-base pin and release-blocker coordination for [`CasIndex`].
//!
//! Protects staged delta bases from concurrent `release` / `release_batch` /
//! `release_idempotent_batch` and slab compaction (`begin_drain_slab`) across the
//! check-to-publication window (`batch.rs` validation -> physical shard append ->
//! `MetaWal::apply_committed_stripes`) **without** mutating durable CAS/WAL refcounts.
//!
//! The same `pinned_slabs` table also pins the **target** slab of every in-flight stripe
//! ([`SlabWritePinGuard`]) from the moment the stripe is packed through
//! `MetaWal::apply_committed_stripes`. Packed stripes are pinned while `SlabFabric::packer` is
//! still held (the slab is the packer's active slab), and remapped/degraded stripes pin their
//! freshly minted slab before any shard append. Compaction never drains the packer's active slab
//! and drains only through [`CasIndex::begin_drain_slab`], which waits for these pins, so a slab
//! with an in-flight stripe can neither become `Draining` (failing publication after the durable
//! frame and fencing `MetaWal`) nor be retired and physically unlinked under committed extents.
//! GC/healer retirement ([`CasIndex::try_close_unpinned_slab`]) uses the same table and closes a
//! slab only when no pin is held, without waiting, so drain and retire share one gate.
//!
//! Lock-ordering invariants:
//! - `base_pins.state` may be held while taking `cas.entries[shard]` and `cas.slabs[slab_shard]`
//!   reads (`base_pins -> entries -> slabs`).
//! - Target-slab write pins: `SlabFabric::packer -> base_pins.state -> cas.slabs`.
//!   `begin_drain_slab` waits on `base_pins.cv` holding neither `packer` nor `wal.state`, and
//!   pinned writers never wait for a drainer, so the order is acyclic. Retirement checks pins
//!   under `packer` and never waits, returning instead.
//! - `wal.state` is **NEVER** acquired while holding `base_pins.state`, and no thread ever waits
//!   on `base_pins.cv` while holding `wal.state`, `cas.release_tokens`, `cas.entries`, or
//!   `cas.slabs`.
#![forbid(unsafe_code)]

use crate::slab::cas::{CasIndex, CasState, SlabUsage, entry_shard, slab_shard};
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId};
use model::{Error, Result};
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct BasePinState {
    pinned_bases: HashMap<ContentId, usize>,
    pinned_slabs: HashMap<SlabId, usize>,
    sealed_for_delete: HashSet<SlabId>,
    active_deletes: HashSet<SlabId>,
    active_releases: HashMap<ContentId, usize>,
}

/// Lightweight in-memory pin table holding only `(ContentId, SlabId)` dependency pins.
#[derive(Default)]
pub(super) struct BasePinTable {
    state: Mutex<BasePinState>,
    cv: Condvar,
}

impl BasePinTable {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Wait until no in-flight delta publication pins a base in `slab_id`, then execute `f`
    /// while holding `base_pins.state` so marking the slab `draining` is atomic with respect to
    /// [`CasIndex::try_pin_live_bases`].
    pub(super) fn wait_slab_unpinned_and<R>(&self, slab_id: SlabId, f: impl FnOnce() -> R) -> R {
        let mut state = self.state.lock();
        while state.pinned_slabs.contains_key(&slab_id) {
            self.cv.wait(&mut state);
        }
        f()
    }

    /// Non-waiting form of [`Self::wait_slab_unpinned_and`]: execute `f` under
    /// `base_pins.state` only if no in-flight stripe or delta publication pins `slab_id`.
    pub(super) fn if_slab_unpinned<R>(&self, slab_id: SlabId, f: impl FnOnce() -> R) -> Option<R> {
        let state = self.state.lock();
        (!state.pinned_slabs.contains_key(&slab_id)).then(f)
    }

    /// Execute `f` under `base_pins.state` with access to active slab pins and retirement sets.
    /// Callers may hold `packer -> compaction_packer -> retired_slabs`, and `f` must acquire only
    /// leaf locks (`abandoned_slabs`, `directory`, `cas.slabs`) and never `wal.state`.
    pub(super) fn with_pin_state_mut<R>(
        &self,
        f: impl FnOnce(&HashMap<SlabId, usize>, &mut HashSet<SlabId>, &mut HashSet<SlabId>) -> R,
    ) -> R {
        let mut state = self.state.lock();
        let BasePinState {
            pinned_slabs,
            sealed_for_delete,
            active_deletes,
            ..
        } = &mut *state;
        f(pinned_slabs, sealed_for_delete, active_deletes)
    }

    pub(super) fn seal_slab_for_delete(&self, slab_id: SlabId) {
        if !slab_id.is_zero() {
            self.state.lock().sealed_for_delete.insert(slab_id);
        }
    }

    pub(super) fn is_slab_sealed_for_delete(&self, slab_id: SlabId) -> bool {
        !slab_id.is_zero() && self.state.lock().sealed_for_delete.contains(&slab_id)
    }

    /// Whether an in-flight stripe or delta publication currently pins `slab_id`.
    pub(super) fn slab_pinned(&self, slab_id: SlabId) -> bool {
        self.state.lock().pinned_slabs.contains_key(&slab_id)
    }

}

/// RAII guard holding in-memory base pins across physical shard append and `MetaWal` publication.
pub(super) struct DeltaBasePinGuard<'a> {
    cas: &'a CasIndex,
    pinned: Vec<(ContentId, SlabId)>,
}

impl Drop for DeltaBasePinGuard<'_> {
    fn drop(&mut self) {
        if self.pinned.is_empty() {
            return;
        }
        let mut state = self.cas.base_pins.state.lock();
        for &(cid, slab_id) in &self.pinned {
            decrement_count(&mut state.pinned_bases, cid);
            if !slab_id.is_zero() {
                decrement_count(&mut state.pinned_slabs, slab_id);
            }
        }
        self.cas.base_pins.cv.notify_all();
    }
}

/// RAII guard pinning the target slabs of in-flight stripes from packing (under
/// `SlabFabric::packer`) or fresh-slab minting through `MetaWal` publication;
/// [`CasIndex::begin_drain_slab`] waits for it.
pub(super) struct SlabWritePinGuard<'a> {
    cas: &'a CasIndex,
    slabs: Vec<SlabId>,
}

impl SlabWritePinGuard<'_> {
    /// Pin `slab_id` until this guard drops, failing closed if `slab_id` is already sealed for
    /// exclusive deletion/retirement. Callers pin either a packer's active slab while still holding
    /// the packer lock or a freshly minted slab before its first shard append.
    pub(super) fn pin(&mut self, slab_id: SlabId) -> Result<()> {
        if slab_id.is_zero() || self.slabs.contains(&slab_id) {
            return Ok(());
        }
        let mut state = self.cas.base_pins.state.lock();
        if state.sealed_for_delete.contains(&slab_id) {
            return Err(Error::Conflict(
                format!(
                    "cannot acquire write pin on slab {} sealed for deletion",
                    slab_id.0
                )
                .into(),
            ));
        }
        *state.pinned_slabs.entry(slab_id).or_default() += 1;
        self.slabs.push(slab_id);
        Ok(())
    }

    /// Whether this guard holds a write pin on `slab_id`.
    pub(super) fn holds(&self, slab_id: SlabId) -> bool {
        slab_id.is_zero() || self.slabs.contains(&slab_id)
    }
}

impl Drop for SlabWritePinGuard<'_> {
    fn drop(&mut self) {
        if self.slabs.is_empty() {
            return;
        }
        let mut state = self.cas.base_pins.state.lock();
        for &slab_id in &self.slabs {
            decrement_count(&mut state.pinned_slabs, slab_id);
        }
        self.cas.base_pins.cv.notify_all();
    }
}

/// Exclusive retirement guard for one slab undergoing durable pending-delete persistence and
/// physical shard deletion. Dropping without [`Self::finish_completed`] releases `active_deletes`
/// so retry can run, while keeping `sealed_for_delete` set so no writer can pin or reuse the slab.
pub(super) struct ActiveDeleteGuard<'a> {
    cas: &'a CasIndex,
    slab_id: SlabId,
    completed: bool,
}

impl<'a> ActiveDeleteGuard<'a> {
    pub(super) fn from_claimed(cas: &'a CasIndex, slab_id: SlabId) -> Self {
        Self {
            cas,
            slab_id,
            completed: false,
        }
    }

    pub(super) fn finish_completed(mut self) {
        self.completed = true;
    }
}

impl Drop for ActiveDeleteGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.cas.base_pins.state.lock();
        state.active_deletes.remove(&self.slab_id);
        if self.completed {
            state.sealed_for_delete.remove(&self.slab_id);
        }
    }
}

/// RAII guard acquired **before** `wal.state` on release paths so no concurrent delta writer can
/// pin a base that is about to be released.
pub(super) struct ReleaseGuard<'a> {
    cas: &'a CasIndex,
    cids: Vec<ContentId>,
}

impl Drop for ReleaseGuard<'_> {
    fn drop(&mut self) {
        if self.cids.is_empty() {
            return;
        }
        let mut state = self.cas.base_pins.state.lock();
        for &cid in &self.cids {
            decrement_count(&mut state.active_releases, cid);
        }
    }
}

fn decrement_count<K: Eq + std::hash::Hash>(map: &mut HashMap<K, usize>, key: K) {
    if let Some(count) = map.get_mut(&key) {
        if *count <= 1 {
            map.remove(&key);
        } else {
            *count -= 1;
        }
    }
}

impl CasIndex {
    /// Start an empty target-slab write pin set for one stripe batch.
    pub(super) fn slab_write_pins(&self) -> SlabWritePinGuard<'_> {
        SlabWritePinGuard {
            cas: self,
            slabs: Vec::new(),
        }
    }

    /// Retirement gate shared with [`CasIndex::begin_drain_slab`]: if no in-flight stripe or delta
    /// publication pins `slab_id`, mark its usage `draining` under `base_pins.state` and return
    /// `true`; otherwise return `false` without waiting. A closed slab can take no new pin (only
    /// the packer's active slab or a freshly minted slab is write-pinned, and delta bases pin only
    /// open slabs), so the caller may then retire it. Callers hold `SlabFabric::packer` and have
    /// verified `slab_id` is not the active slab (`packer -> base_pins.state -> cas.slabs`).
    pub(super) fn try_close_unpinned_slab(&self, slab_id: SlabId) -> bool {
        self.base_pins
            .if_slab_unpinned(slab_id, || {
                if let Some(usage) = self.slabs[slab_shard(slab_id)].read().get(&slab_id) {
                    usage
                        .draining
                        .store(true, std::sync::atomic::Ordering::Release);
                }
            })
            .is_some()
    }

    /// Execute `f` under `base_pins.state` with access to active slab pins and retirement sets.
    pub(super) fn with_pin_state_mut<R>(
        &self,
        f: impl FnOnce(&HashMap<SlabId, usize>, &mut HashSet<SlabId>, &mut HashSet<SlabId>) -> R,
    ) -> R {
        self.base_pins.with_pin_state_mut(f)
    }

    pub(super) fn seal_slab_for_delete(&self, slab_id: SlabId) {
        self.base_pins.seal_slab_for_delete(slab_id);
    }

    pub(super) fn is_slab_sealed_for_delete(&self, slab_id: SlabId) -> bool {
        self.base_pins.is_slab_sealed_for_delete(slab_id)
    }

    pub(super) fn slab_pinned(&self, slab_id: SlabId) -> bool {
        self.base_pins.slab_pinned(slab_id)
    }

    /// Exclusively claim a queued pending-delete slab if it has zero active write/base pins and
    /// is not already being deleted concurrently, sealing it against new write pins.
    pub(super) fn try_claim_pending_delete(
        &self,
        slab_id: SlabId,
    ) -> Option<ActiveDeleteGuard<'_>> {
        let mut state = self.base_pins.state.lock();
        if state.pinned_slabs.contains_key(&slab_id) || state.active_deletes.contains(&slab_id) {
            return None;
        }
        state.sealed_for_delete.insert(slab_id);
        state.active_deletes.insert(slab_id);
        Some(ActiveDeleteGuard::from_claimed(self, slab_id))
    }

    /// Whether `slab_id` is `Draining` or retired (absent slabs are fresh, hence open).
    pub(super) fn slab_is_closed(&self, slab_id: SlabId) -> bool {
        !slab_id.is_zero()
            && self.slabs[slab_shard(slab_id)]
                .read()
                .get(&slab_id)
                .is_some_and(SlabUsage::is_closed)
    }

    /// Atomically verify that every base in `bases` is `Live` in an open slab and not undergoing
    /// a concurrent release, then pin them in memory until the returned guard is dropped.
    pub(super) fn try_pin_live_bases(
        &self,
        bases: &HashSet<ContentId>,
    ) -> Option<DeltaBasePinGuard<'_>> {
        if bases.is_empty() {
            return Some(DeltaBasePinGuard {
                cas: self,
                pinned: Vec::new(),
            });
        }
        let mut state = self.base_pins.state.lock();
        let mut pinned = Vec::with_capacity(bases.len());
        for &cid in bases {
            if state.active_releases.contains_key(&cid) {
                return None;
            }
            let shard = self.entries[entry_shard(cid)].read();
            let entry = shard.get(&cid)?;
            if entry.state != CasState::Live || entry.ptr.codec == Codec::Delta {
                return None;
            }
            let slab_id = entry.ptr.slab_id;
            if !slab_id.is_zero()
                && self.slabs[slab_shard(slab_id)]
                    .read()
                    .get(&slab_id)
                    .is_none_or(SlabUsage::is_closed)
            {
                return None;
            }
            pinned.push((cid, slab_id));
        }
        for &(cid, slab_id) in &pinned {
            *state.pinned_bases.entry(cid).or_default() += 1;
            if !slab_id.is_zero() {
                *state.pinned_slabs.entry(slab_id).or_default() += 1;
            }
        }
        Some(DeltaBasePinGuard { cas: self, pinned })
    }

    /// Block until no in-flight delta publication pins any extent (or cascaded delta base) in
    /// `ptrs`, then mark them as actively releasing until the returned guard is dropped.
    ///
    /// Must be called **before** acquiring `wal.state`.
    pub(super) fn begin_release(&self, ptrs: &[ExtentPtr]) -> ReleaseGuard<'_> {
        self.begin_release_iter(ptrs.iter())
    }

    /// Same as [`Self::begin_release`] for idempotent release batches.
    pub(super) fn begin_release_idempotent(
        &self,
        items: &[([u8; 32], ExtentPtr)],
    ) -> ReleaseGuard<'_> {
        self.begin_release_iter(items.iter().map(|(_, ptr)| ptr))
    }

    fn begin_release_iter<'a, 'b>(
        &'a self,
        ptrs: impl Iterator<Item = &'b ExtentPtr>,
    ) -> ReleaseGuard<'a> {
        let mut seen = HashSet::new();
        let mut cids = Vec::new();
        for ptr in ptrs {
            if ptr.codec == Codec::Zero || ptr.raw_len == 0 || ptr.content_id == ContentId::ZERO {
                continue;
            }
            if seen.insert(ptr.content_id) {
                cids.push(ptr.content_id);
            }
            let base_cid = ptr
                .delta_base
                .filter(|b| b.raw_len != 0 && b.content_id != ContentId::ZERO)
                .map(|b| b.content_id)
                .or_else(|| {
                    self.entries[entry_shard(ptr.content_id)]
                        .read()
                        .get(&ptr.content_id)
                        .and_then(|e| e.ptr.delta_base)
                        .filter(|b| b.raw_len != 0 && b.content_id != ContentId::ZERO)
                        .map(|b| b.content_id)
                });
            if let Some(cid) = base_cid
                && seen.insert(cid)
            {
                cids.push(cid);
            }
        }
        if cids.is_empty() {
            return ReleaseGuard { cas: self, cids };
        }
        let mut state = self.base_pins.state.lock();
        if cids.iter().any(|cid| state.pinned_bases.contains_key(cid)) {
            while cids.iter().any(|cid| state.pinned_bases.contains_key(cid)) {
                self.base_pins.cv.wait(&mut state);
            }
        }
        for &cid in &cids {
            *state.active_releases.entry(cid).or_default() += 1;
        }
        ReleaseGuard { cas: self, cids }
    }
}
