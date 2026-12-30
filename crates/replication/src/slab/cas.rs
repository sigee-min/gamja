//! Stage B: 64-shard epoch-pinned pre-compression `BLAKE3-256` CAS deduplication index
//! with 16-shard slab usage tracking, `O(1)` atomic accounting, and `O(K_slab)` retirement.
#![forbid(unsafe_code)]

use crate::slab::{cas_pins::BasePinTable, forward::Forwards};
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabRef};
use model::{CachePadded, Error, Result};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

const CAS_SHARDS: usize = 64;
const CAS_SHARD_MASK: usize = CAS_SHARDS - 1;
const SLAB_SHARDS: usize = 16;
const SLAB_SHARD_MASK: usize = SLAB_SHARDS - 1;

/// Lifecycle state of a CAS index entry or slab segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasState {
    Live,
    Draining,
}

#[derive(Clone, Debug)]
pub(super) struct CasEntry {
    pub(super) ptr: ExtentPtr,
    pub(super) state: CasState,
    pub(super) epoch: u64,
    pub(super) refcount: u64,
}

#[inline]
fn sub_sat(atom: &AtomicU64, delta: u64) {
    let _ = atom.try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
        Some(c.saturating_sub(delta))
    });
}

#[derive(Default)]
pub(super) struct SlabUsage {
    pub(super) total_stored_bytes: u64,
    pub(super) unpublished_tail: bool,
    pub(super) live_stored_bytes: AtomicU64,
    pub(super) live_extents: AtomicU64,
    pub(super) draining: AtomicBool,
    pub(super) retired: AtomicBool,
    pub(super) is_profile_bound: AtomicBool,
    pub(super) extents: HashMap<ContentId, ExtentPtr>,
    /// Profile-isolated extents keyed by `(byte_offset, content_id)` so cross-profile writes
    /// with identical content never share or collide on the global `entries` dedup table.
    pub(super) profile_entries: HashMap<(u32, ContentId), (ExtentPtr, u64)>,
}

impl SlabUsage {
    pub(super) fn is_closed(&self) -> bool {
        self.draining.load(Ordering::Acquire) || self.retired.load(Ordering::Acquire)
    }

    fn live_ratio_pct(&self) -> u64 {
        let live = self.live_stored_bytes.load(Ordering::Acquire);
        live.saturating_mul(100)
            .checked_div(self.total_stored_bytes)
            .unwrap_or(0)
    }
}

#[derive(Default)]
struct SlabReleaseDelta {
    extents_dec: u64,
    bytes_dec: u64,
    removed_cids: Vec<ContentId>,
}

#[inline]
pub(super) fn entry_shard(content_id: ContentId) -> usize {
    (content_id.0[0] as usize) & CAS_SHARD_MASK
}

#[inline]
pub(super) fn slab_shard(slab_id: SlabRef) -> usize {
    (slab_id.slot.0 as usize) & SLAB_SHARD_MASK
}

/// Thread-safe, 64-shard epoch-pinned pre-compression `BLAKE3-256` CAS deduplication index.
///
/// Lock-ordering invariant: `entries[shard]` may be held across `slabs[slab_shard]` reads;
/// `slabs[slab_shard]` is NEVER held while acquiring `entries[shard]`, and two `slabs` shards
/// are NEVER locked simultaneously.
pub struct CasIndex {
    pub(super) epoch: CachePadded<AtomicU64>,
    dedup_hits: CachePadded<AtomicU64>,
    total_stored_bytes: CachePadded<AtomicU64>,
    pub(super) live_stored_bytes: CachePadded<AtomicU64>,
    pub(super) entries: [CachePadded<RwLock<HashMap<ContentId, CasEntry>>>; CAS_SHARDS],
    pub(super) slabs: [CachePadded<RwLock<BTreeMap<SlabRef, SlabUsage>>>; SLAB_SHARDS],
    pub(super) acquisitions: Mutex<HashMap<[u8; 32], ExtentPtr>>,
    pub(super) unreceipted: Mutex<std::collections::BTreeSet<[u8; 32]>>,
    pub(super) terminal: Mutex<std::collections::BTreeSet<[u8; 32]>>,
    pub(super) settlements: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    pub(super) release_tokens: Mutex<HashSet<[u8; 32]>>,
    pub(super) base_pins: BasePinTable,
    /// Where moved chunks lie, fed by the ledger's move rows.
    pub(super) forwards: RwLock<Forwards>,
}

impl Default for CasIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl CasIndex {
    pub fn new() -> Self {
        Self {
            epoch: CachePadded::new(AtomicU64::new(1)),
            dedup_hits: CachePadded::new(AtomicU64::new(0)),
            total_stored_bytes: CachePadded::new(AtomicU64::new(0)),
            live_stored_bytes: CachePadded::new(AtomicU64::new(0)),
            entries: std::array::from_fn(|_| CachePadded::new(RwLock::new(HashMap::new()))),
            slabs: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
            acquisitions: Mutex::default(),
            unreceipted: Mutex::default(),
            terminal: Mutex::default(),
            settlements: Mutex::default(),
            release_tokens: Mutex::new(HashSet::new()),
            base_pins: BasePinTable::new(),
            forwards: RwLock::default(),
        }
    }

    /// Current monotonic CAS epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Total CAS dedup hits served without compression, EC, or disk I/O.
    pub fn dedup_hits(&self) -> u64 {
        self.dedup_hits.load(Ordering::Relaxed)
    }

    /// Probe CAS for `content_id` and pin by `1`.
    pub fn pin(&self, content_id: ContentId) -> Option<ExtentPtr> {
        self.pin_n(content_id, 1)
    }

    /// Probe CAS for `content_id` and atomically pin by `count` (`SF-3` intra-batch dedup).
    pub fn pin_n(&self, content_id: ContentId, count: u64) -> Option<ExtentPtr> {
        let count = count.max(1);
        let idx = entry_shard(content_id);
        let mut shard = self.entries[idx].write();
        let entry = shard.get_mut(&content_id)?;
        if entry.state != CasState::Live {
            return None;
        }
        let ptr = entry.ptr;
        let slabs = self.slabs[slab_shard(ptr.slab_id)].read();
        if !ptr.slab_id.is_zero() && slabs.get(&ptr.slab_id).is_none_or(SlabUsage::is_closed) {
            return None;
        }
        let prev_rc = entry.refcount;
        entry.refcount = prev_rc.saturating_add(count);
        if !ptr.slab_id.is_zero()
            && let Some(usage) = slabs.get(&ptr.slab_id)
        {
            usage.live_extents.fetch_add(count, Ordering::AcqRel);
            if prev_rc == 0 {
                let bytes = u64::from(ptr.stored_len);
                usage.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
                self.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
            }
        }
        drop(slabs);
        drop(shard);
        self.dedup_hits.fetch_add(count, Ordering::Relaxed);
        Some(ptr)
    }

    /// Read-only lookup of a `Live` extent pointer (without mutating refcounts).
    pub fn lookup_live_ptr(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let shard = self.entries[entry_shard(content_id)].read();
        let entry = shard.get(&content_id)?;
        if entry.state != CasState::Live {
            return None;
        }
        if !entry.ptr.slab_id.is_zero()
            && self.slabs[slab_shard(entry.ptr.slab_id)]
                .read()
                .get(&entry.ptr.slab_id)
                .is_none_or(SlabUsage::is_closed)
        {
            return None;
        }
        Some(entry.ptr)
    }

    /// Where the entry points, whatever its state: a move also carries the
    /// entries its own drain holds.
    pub(super) fn entry_ptr(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let shard = self.entries[entry_shard(content_id)].read();
        shard.get(&content_id).map(|entry| entry.ptr)
    }

    /// Check whether `content_id` is currently a `Live` non-delta base in an open slab.
    pub(super) fn is_live_base(&self, content_id: ContentId) -> bool {
        let shard = self.entries[entry_shard(content_id)].read();
        let Some(entry) = shard.get(&content_id) else {
            return false;
        };
        if entry.state != CasState::Live || entry.ptr.codec == Codec::Delta {
            return false;
        }
        entry.ptr.slab_id.is_zero()
            || !self.slabs[slab_shard(entry.ptr.slab_id)]
                .read()
                .get(&entry.ptr.slab_id)
                .is_none_or(SlabUsage::is_closed)
    }

    /// Record total stored bytes added to `slab_id` when a stripe flushes.
    pub fn register_slab_bytes(&self, slab_id: SlabRef, stored_bytes: u64) {
        if slab_id.is_zero() {
            return;
        }
        let mut slabs = self.slabs[slab_shard(slab_id)].write();
        let usage = slabs.entry(slab_id).or_default();
        usage.total_stored_bytes = usage.total_stored_bytes.saturating_add(stored_bytes);
        self.total_stored_bytes
            .fetch_add(stored_bytes, Ordering::AcqRel);
    }

    fn validate_insert_preconditions(
        &self,
        ptr: ExtentPtr,
        batch_seen: Option<&HashMap<ContentId, ExtentPtr>>,
    ) -> Result<()> {
        ptr.validate()?;
        if !ptr.slab_id.is_zero()
            && self.slabs[slab_shard(ptr.slab_id)]
                .read()
                .get(&ptr.slab_id)
                .is_some_and(SlabUsage::is_closed)
        {
            return Err(Error::Conflict(
                "target slab transitioned to Draining during concurrent write".into(),
            ));
        }
        if let Some(base) = ptr.delta_base {
            let base_ok = batch_seen.is_some_and(|m| m.contains_key(&base.content_id)) || {
                let base_shard = self.entries[entry_shard(base.content_id)].read();
                let slabs = self.slabs[slab_shard(base.slab_id)].read();
                base_shard.get(&base.content_id).is_some_and(|e| {
                    e.state == CasState::Live
                        && slabs.get(&e.ptr.slab_id).is_some_and(|s| !s.is_closed())
                })
            };
            if !base_ok {
                return Err(Error::Conflict(
                    "delta base chunk is not Live at commit time".into(),
                ));
            }
        }
        Ok(())
    }

    /// Validate and resolve what [`Self::insert_live`] will commit without mutating CAS state.
    pub(super) fn preview_insert_live(
        &self,
        ptr: ExtentPtr,
        batch_seen: &mut HashMap<ContentId, ExtentPtr>,
    ) -> Result<ExtentPtr> {
        self.validate_insert_preconditions(ptr, Some(batch_seen))?;
        let existing = self.lookup_live_ptr(ptr.content_id);
        if let Some(existing_ptr) = existing.or_else(|| self.moving_ptr(ptr.content_id)) {
            return Ok(existing_ptr);
        }
        if let Some(&staged_ptr) = batch_seen.get(&ptr.content_id) {
            return Ok(staged_ptr);
        }
        batch_seen.insert(ptr.content_id, ptr);
        Ok(ptr)
    }

    /// Commit a freshly written `Live` extent into the CAS index with `refcount = 1`.
    pub fn commit_live(&self, ptr: ExtentPtr, expected_epoch: Option<u64>) -> Result<ExtentPtr> {
        self.insert_live(ptr, expected_epoch, 1)
    }

    /// Commit a freshly written `Live` extent into the CAS index with `refs` logical references.
    ///
    /// Fails closed if `ptr.slab_id` became `Draining` before commit.
    pub fn insert_live(
        &self,
        ptr: ExtentPtr,
        expected_epoch: Option<u64>,
        refs: u64,
    ) -> Result<ExtentPtr> {
        let refs = refs.max(1);
        self.validate_insert_preconditions(ptr, None)?;

        let _ = expected_epoch;
        let epoch = self.epoch.load(Ordering::Acquire);
        let idx = entry_shard(ptr.content_id);
        let mut shard = self.entries[idx].write();

        // If another writer raced and already committed a Live entry for the same ContentId,
        // deduplicate to the existing Live entry if it is still healthy.
        if let Some(existing) = shard.get_mut(&ptr.content_id)
            && matches!(existing.state, CasState::Live | CasState::Draining)
        {
            let existing_ptr = existing.ptr;
            let slabs = self.slabs[slab_shard(existing_ptr.slab_id)].read();
            if existing.state == CasState::Draining
                || !slabs
                    .get(&existing_ptr.slab_id)
                    .is_some_and(SlabUsage::is_closed)
            {
                existing.refcount = existing.refcount.saturating_add(refs);
                if let Some(usage) = slabs.get(&existing_ptr.slab_id) {
                    usage.live_extents.fetch_add(refs, Ordering::AcqRel);
                }
                return Ok(existing_ptr);
            }
        }

        shard.insert(
            ptr.content_id,
            CasEntry {
                ptr,
                state: CasState::Live,
                epoch,
                refcount: refs,
            },
        );
        drop(shard);

        if !ptr.slab_id.is_zero() {
            let mut slabs = self.slabs[slab_shard(ptr.slab_id)].write();
            let usage = slabs.entry(ptr.slab_id).or_default();
            let bytes = u64::from(ptr.stored_len);
            usage.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
            usage.live_extents.fetch_add(refs, Ordering::AcqRel);
            usage.extents.insert(ptr.content_id, ptr);
            self.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
        }
        if let Some(base) = ptr.delta_base {
            let mut base_shard = self.entries[entry_shard(base.content_id)].write();
            if let Some(base_entry) = base_shard.get_mut(&base.content_id) {
                base_entry.refcount = base_entry.refcount.saturating_add(1);
            }
            drop(base_shard);
            if let Some(base_usage) = self.slabs[slab_shard(base.slab_id)]
                .read()
                .get(&base.slab_id)
            {
                base_usage.live_extents.fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(ptr)
    }

    /// Follow move rows, then release only the named allocation and byte offset.
    pub fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.release_batch(std::slice::from_ref(ptr))
    }

    /// Return `true` when `slab_id` is isolated under a bound `StorageProfile`.
    pub fn is_profile_slab(&self, slab_id: SlabRef) -> bool {
        !slab_id.is_zero()
            && self.slabs[slab_shard(slab_id)]
                .read()
                .get(&slab_id)
                .is_some_and(|u| u.is_profile_bound.load(Ordering::Acquire))
    }

    /// Mark `slab_id` as isolated under a bound `StorageProfile`.
    pub fn mark_slab_profile_bound(&self, slab_id: SlabRef) {
        if slab_id.is_zero() {
            return;
        }
        let mut slabs = self.slabs[slab_shard(slab_id)].write();
        let usage = slabs.entry(slab_id).or_default();
        usage.is_profile_bound.store(true, Ordering::Release);
    }

    /// Commit a freshly written extent into a profile-isolated slab without touching the global
    /// `ContentId` deduplication index.
    pub fn insert_profile_live(&self, ptr: ExtentPtr, refs: u64) -> Result<ExtentPtr> {
        let refs = refs.max(1);
        ptr.validate()?;
        if ptr.slab_id.is_zero() {
            return Err(Error::InvalidArgument(
                "profile-bound extent requires non-zero SlabRef".into(),
            ));
        }
        if ptr.delta_base.is_some() {
            return Err(Error::InvalidArgument(
                "profile-bound extent cannot depend on a delta base".into(),
            ));
        }
        let mut slabs = self.slabs[slab_shard(ptr.slab_id)].write();
        let usage = slabs.entry(ptr.slab_id).or_default();
        if usage.is_closed() {
            return Err(Error::Conflict(
                "target profile slab transitioned to Draining during concurrent write".into(),
            ));
        }
        usage.is_profile_bound.store(true, Ordering::Release);
        let key = (ptr.byte_offset, ptr.content_id);
        match usage.profile_entries.get_mut(&key) {
            Some((existing, rc)) => {
                *rc = rc.saturating_add(refs);
                usage.live_extents.fetch_add(refs, Ordering::AcqRel);
                Ok(*existing)
            }
            None => {
                usage.profile_entries.insert(key, (ptr, refs));
                let bytes = u64::from(ptr.stored_len);
                usage.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
                usage.live_extents.fetch_add(refs, Ordering::AcqRel);
                self.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
                Ok(ptr)
            }
        }
    }

    /// Pin an existing extent inside its exact profile-isolated slab by `count`.
    pub fn pin_profile_extent(&self, ptr: &ExtentPtr, count: u64) -> Option<ExtentPtr> {
        let count = count.max(1);
        if ptr.slab_id.is_zero() {
            return None;
        }
        let mut slabs = self.slabs[slab_shard(ptr.slab_id)].write();
        let usage = slabs.get_mut(&ptr.slab_id)?;
        if usage.is_closed() || !usage.is_profile_bound.load(Ordering::Acquire) {
            return None;
        }
        let (existing, rc) = usage
            .profile_entries
            .get_mut(&(ptr.byte_offset, ptr.content_id))?;
        if existing.raw_len != ptr.raw_len {
            return None;
        }
        *rc = rc.saturating_add(count);
        usage.live_extents.fetch_add(count, Ordering::AcqRel);
        Some(*existing)
    }

    /// Read-only lookup of a live extent inside its exact profile-isolated slab.
    pub fn lookup_profile_live_ptr(&self, ptr: &ExtentPtr) -> Option<ExtentPtr> {
        if ptr.slab_id.is_zero() {
            return None;
        }
        let slabs = self.slabs[slab_shard(ptr.slab_id)].read();
        let usage = slabs.get(&ptr.slab_id)?;
        if usage.is_closed() || !usage.is_profile_bound.load(Ordering::Acquire) {
            return None;
        }
        let (existing, rc) = usage
            .profile_entries
            .get(&(ptr.byte_offset, ptr.content_id))?;
        (*rc > 0 && existing.raw_len == ptr.raw_len).then_some(*existing)
    }

    /// Release one reference to a profile-isolated extent on its exact `slab_id`.
    /// Returns `true` if `ptr.slab_id` is profile-bound (even if already released).
    pub(super) fn release_profile_extent(&self, ptr: &ExtentPtr) -> bool {
        if ptr.slab_id.is_zero() {
            return false;
        }
        let mut freed_bytes = 0u64;
        let handled = {
            let mut slabs = self.slabs[slab_shard(ptr.slab_id)].write();
            let Some(usage) = slabs.get_mut(&ptr.slab_id) else {
                return false;
            };
            if !usage.is_profile_bound.load(Ordering::Acquire) {
                false
            } else {
                let key = (ptr.byte_offset, ptr.content_id);
                let mut remove = false;
                if let Some((existing, rc)) = usage.profile_entries.get_mut(&key)
                    && existing.raw_len == ptr.raw_len
                {
                    let prev = *rc;
                    *rc = prev.saturating_sub(1);
                    sub_sat(&usage.live_extents, 1);
                    if prev <= 1 {
                        freed_bytes = u64::from(existing.stored_len);
                        sub_sat(&usage.live_stored_bytes, freed_bytes);
                        remove = true;
                    }
                }
                if remove {
                    usage.profile_entries.remove(&key);
                }
                true
            }
        };
        if freed_bytes > 0 {
            sub_sat(&self.live_stored_bytes, freed_bytes);
        }
        handled
    }

    /// Release a batch of logical references, grouping per-slab usage updates to minimize lock acquisitions.
    pub fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        for ptr in ptrs {
            ptr.validate()?;
        }
        let forwards = self.forwards.read();
        let mut queue = VecDeque::with_capacity(ptrs.len());
        for ptr in ptrs {
            if ptr.codec != Codec::Zero && ptr.raw_len != 0 && ptr.content_id != ContentId::ZERO {
                let ptr = forwards.resolve(*ptr);
                if self.release_profile_extent(&ptr) {
                    continue;
                }
                queue.push_back(ptr);
            }
        }
        if queue.is_empty() {
            return Ok(());
        }

        let mut slab_deltas: HashMap<SlabRef, SlabReleaseDelta> = HashMap::new();
        while let Some(ptr) = queue.pop_front() {
            let cid = ptr.content_id;
            let (live_ptr, became_zero) = {
                let mut shard = self.entries[entry_shard(cid)].write();
                let Some(entry) = shard.get_mut(&cid) else {
                    continue;
                };
                if (entry.ptr.slab_id, entry.ptr.byte_offset, entry.ptr.raw_len)
                    != (ptr.slab_id, ptr.byte_offset, ptr.raw_len)
                {
                    continue;
                }
                let live_ptr = entry.ptr;
                if live_ptr.codec == Codec::Zero {
                    continue;
                }
                let prev = entry.refcount;
                entry.refcount = prev.saturating_sub(1);
                let became_zero = prev <= 1;
                if became_zero {
                    if let Some(base) = live_ptr.delta_base {
                        queue.push_back(forwards.resolve(base.into_ptr()));
                    }
                    shard.remove(&cid);
                }
                (live_ptr, became_zero)
            };
            let delta = slab_deltas.entry(live_ptr.slab_id).or_default();
            delta.extents_dec = delta.extents_dec.saturating_add(1);
            if became_zero {
                delta.bytes_dec = delta
                    .bytes_dec
                    .saturating_add(u64::from(live_ptr.stored_len));
                delta.removed_cids.push(live_ptr.content_id);
            }
        }

        let mut total_freed_bytes = 0u64;
        for (slab_id, delta) in slab_deltas {
            if delta.removed_cids.is_empty() {
                if let Some(usage) = self.slabs[slab_shard(slab_id)].read().get(&slab_id) {
                    sub_sat(&usage.live_extents, delta.extents_dec);
                }
            } else {
                let mut slabs = self.slabs[slab_shard(slab_id)].write();
                if let Some(usage) = slabs.get_mut(&slab_id) {
                    sub_sat(&usage.live_extents, delta.extents_dec);
                    sub_sat(&usage.live_stored_bytes, delta.bytes_dec);
                    for cid in delta.removed_cids {
                        usage.extents.remove(&cid);
                    }
                    total_freed_bytes = total_freed_bytes.saturating_add(delta.bytes_dec);
                }
            }
        }
        if total_freed_bytes > 0 {
            sub_sat(&self.live_stored_bytes, total_freed_bytes);
        }
        Ok(())
    }

    /// Transition `slab_id` and all CAS entries pointing into it from `Live` to `Draining`,
    /// advancing the global CAS epoch so concurrent dedup probes NEVER reuse a draining slab.
    pub fn begin_drain_slab(&self, slab_id: SlabRef) -> Vec<(ContentId, ExtentPtr, u64)> {
        let new_epoch = self.epoch.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        let slab_extents: Vec<(ContentId, ExtentPtr)> =
            self.base_pins.wait_slab_unpinned_and(slab_id, || {
                let slabs = self.slabs[slab_shard(slab_id)].read();
                let Some(usage) = slabs.get(&slab_id) else {
                    return Vec::new();
                };
                usage.draining.store(true, Ordering::Release);
                usage
                    .extents
                    .iter()
                    .map(|(&cid, &ptr)| (cid, ptr))
                    .collect()
            });
        if slab_extents.is_empty() {
            return Vec::new();
        }
        let mut to_relocate = Vec::with_capacity(slab_extents.len());
        for (cid, ptr) in slab_extents {
            let mut shard = self.entries[entry_shard(cid)].write();
            if let Some(entry) = shard.get_mut(&cid)
                && entry.ptr.slab_id == slab_id
            {
                entry.state = CasState::Draining;
                entry.epoch = new_epoch;
                if entry.refcount > 0 {
                    to_relocate.push((cid, ptr, entry.refcount));
                }
            }
        }
        to_relocate
    }

    /// Reopen a slab whose move did not happen: its entries take hits again.
    pub(super) fn abort_drain_slab(&self, slab_id: SlabRef) {
        let held: Vec<ContentId> = {
            let slabs = self.slabs[slab_shard(slab_id)].read();
            let Some(usage) = slabs.get(&slab_id) else {
                return;
            };
            usage.draining.store(false, Ordering::Release);
            usage.extents.keys().copied().collect()
        };
        // An entry lock is never taken under a slab lock: inserts nest the other way.
        for cid in held {
            let mut shard = self.entries[entry_shard(cid)].write();
            if let Some(entry) = shard.get_mut(&cid)
                && entry.ptr.slab_id == slab_id
                && entry.state == CasState::Draining
            {
                entry.state = CasState::Live;
            }
        }
    }

    /// Where a chunk being moved lies now. A second copy must not take its
    /// entry over: the move would then miss every pointer to the first.
    pub(super) fn moving_ptr(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let shard = self.entries[entry_shard(content_id)].read();
        let entry = shard.get(&content_id)?;
        (entry.state == CasState::Draining).then_some(entry.ptr)
    }

    /// Update CAS mapping during compaction relocation without losing existing refcounts.
    pub fn commit_relocated(&self, old_ptr: &ExtentPtr, new_ptr: ExtentPtr) -> Result<()> {
        new_ptr.validate()?;
        let epoch = self.epoch.load(Ordering::Acquire);
        let old_rc = {
            let mut shard = self.entries[entry_shard(old_ptr.content_id)].write();
            // A released entry must not come back at the new address.
            let Some(rc) = shard
                .get(&old_ptr.content_id)
                .filter(|e| {
                    (e.ptr.slab_id, e.ptr.byte_offset) == (old_ptr.slab_id, old_ptr.byte_offset)
                })
                .map(|e| e.refcount.max(1))
            else {
                return Ok(());
            };
            if new_ptr.codec == Codec::Zero {
                shard.remove(&old_ptr.content_id);
            } else {
                shard.insert(
                    new_ptr.content_id,
                    CasEntry {
                        ptr: new_ptr,
                        state: CasState::Live,
                        epoch,
                        refcount: rc,
                    },
                );
            }
            rc
        };

        if !new_ptr.slab_id.is_zero() {
            let mut slabs = self.slabs[slab_shard(new_ptr.slab_id)].write();
            let new_usage = slabs.entry(new_ptr.slab_id).or_default();
            let new_bytes = u64::from(new_ptr.stored_len);
            new_usage
                .live_stored_bytes
                .fetch_add(new_bytes, Ordering::AcqRel);
            new_usage.live_extents.fetch_add(old_rc, Ordering::AcqRel);
            new_usage.extents.insert(new_ptr.content_id, new_ptr);
            self.live_stored_bytes
                .fetch_add(new_bytes, Ordering::AcqRel);
        }
        if !old_ptr.slab_id.is_zero() {
            let mut slabs = self.slabs[slab_shard(old_ptr.slab_id)].write();
            if let Some(old_usage) = slabs.get_mut(&old_ptr.slab_id) {
                let old_bytes = u64::from(old_ptr.stored_len);
                sub_sat(&old_usage.live_stored_bytes, old_bytes);
                sub_sat(&old_usage.live_extents, old_rc);
                sub_sat(&self.live_stored_bytes, old_bytes);
                old_usage.extents.remove(&old_ptr.content_id);
            }
        }
        Ok(())
    }

    /// Mark a drained slab retired in `O(K_slab)` and remove its `SlabUsage` from `slabs`.
    ///
    /// Callers must first close `slab_id` through the shared slab write-pin gate
    /// ([`Self::begin_drain_slab`] for compaction, [`Self::claim_retirement`] for a decided
    /// retirement) or run during `MetaWal` replay before any writer exists.
    pub fn mark_slab_retired(&self, slab_id: SlabRef) {
        debug_assert!(
            !self.base_pins.slab_pinned(slab_id),
            "retired slab {slab_id:?} under an in-flight write pin"
        );
        let removed = self.slabs[slab_shard(slab_id)].write().remove(&slab_id);
        let Some(mut usage) = removed else {
            return;
        };
        usage.draining.store(true, Ordering::Release);
        usage.retired.store(true, Ordering::Release);
        let rem_total = usage.total_stored_bytes;
        let rem_live = usage.live_stored_bytes.load(Ordering::Acquire);
        if rem_total > 0 {
            sub_sat(&self.total_stored_bytes, rem_total);
        }
        if rem_live > 0 {
            sub_sat(&self.live_stored_bytes, rem_live);
        }
        usage.profile_entries.clear();
        for (cid, _) in usage.extents.drain() {
            let mut shard = self.entries[entry_shard(cid)].write();
            if shard.get(&cid).is_some_and(|e| e.ptr.slab_id == slab_id) {
                shard.remove(&cid);
            }
        }
    }

    /// Sum live stored bytes across all tracked slabs in `O(1)`.
    pub fn live_bytes(&self) -> u64 {
        self.live_stored_bytes.load(Ordering::Acquire)
    }

    /// Sum total committed stored bytes across all non-retired slabs in `O(1)`.
    pub fn total_bytes(&self) -> u64 {
        self.total_stored_bytes.load(Ordering::Acquire)
    }

    /// Bytes beyond the published stripes: move the slab whatever its ratio.
    pub(super) fn nominate_tail(&self, slab_id: SlabRef) {
        if let Some(usage) = self.slabs[slab_shard(slab_id)].write().get_mut(&slab_id) {
            usage.unpublished_tail = true;
        }
    }

    /// Resume after the last inspected identity, including rejected nominations.
    pub(super) fn compaction_page(
        &self,
        active: Option<SlabRef>,
        cursor: &mut (usize, Option<SlabRef>),
        limit: usize,
        held: &mut BTreeMap<&'static str, u64>,
    ) -> (usize, Vec<SlabRef>, u64) {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut scanned = 0;
        let mut eligible = Vec::new();
        let mut partial = 0u64;
        while cursor.0 < SLAB_SHARDS {
            let slabs = self.slabs[cursor.0].read();
            let range = (cursor.1.map_or(Unbounded, Excluded), Unbounded);
            for (&id, usage) in slabs.range(range) {
                if scanned == limit {
                    break;
                }
                cursor.1 = Some(id);
                scanned += 1;
                if usage.retired.load(Ordering::Acquire) {
                    continue;
                }
                let total = usage.total_stored_bytes;
                let live = usage.live_stored_bytes.load(Ordering::Acquire);
                let dead = total.saturating_sub(live);
                if Some(id) == active
                    || (usage.is_profile_bound.load(Ordering::Acquire) && live > 0)
                {
                    if dead > 0 {
                        let reason = if Some(id) == active {
                            "active"
                        } else {
                            "profile"
                        };
                        let bytes = held.entry(reason).or_default();
                        *bytes = bytes.saturating_add(dead);
                    }
                } else if usage.unpublished_tail || (total > 0 && usage.live_ratio_pct() < 50) {
                    eligible.push((live, id));
                } else {
                    partial = partial.saturating_add(dead);
                }
            }
            if scanned == limit {
                break;
            }
            *cursor = (cursor.0 + 1, None);
        }
        if cursor.0 == SLAB_SHARDS {
            *cursor = Default::default();
        }
        eligible.sort_unstable();
        (
            scanned,
            eligible.into_iter().map(|(_, id)| id).collect(),
            partial,
        )
    }

    /// Every pointer into `slab_id` that still holds a reference.
    pub(super) fn slab_pointers(&self, slab_id: SlabRef) -> Vec<ExtentPtr> {
        let slabs = self.slabs[slab_shard(slab_id)].read();
        slabs.get(&slab_id).map_or_else(Vec::new, |usage| {
            let bound = usage.profile_entries.values().map(|(ptr, _)| ptr);
            usage.extents.values().chain(bound).copied().collect()
        })
    }

    /// Return current `(total_stored_bytes, live_stored_bytes)` for `slab_id`.
    pub fn slab_usage(&self, slab_id: SlabRef) -> Option<(u64, u64)> {
        self.slabs[slab_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|u| {
                (
                    u.total_stored_bytes,
                    u.live_stored_bytes.load(Ordering::Acquire),
                )
            })
    }

    /// Return current tracked `live_extents` count for `slab_id`.
    pub fn slab_live_extents(&self, slab_id: SlabRef) -> Option<u64> {
        self.slabs[slab_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|u| u.live_extents.load(Ordering::Acquire))
    }

    /// Return current [`CasState`] and `epoch` for `content_id` (primarily for diagnostics/tests).
    pub fn inspect_entry(&self, content_id: ContentId) -> Option<(CasState, u64, SlabRef)> {
        self.entries[entry_shard(content_id)]
            .read()
            .get(&content_id)
            .map(|e| (e.state, e.epoch, e.ptr.slab_id))
    }
}
