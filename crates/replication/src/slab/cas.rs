//! Stage B: 64-shard epoch-pinned pre-compression `BLAKE3-256` CAS deduplication index
//! with 16-shard slab usage tracking, `O(1)` atomic accounting, and `O(K_slab)` retirement.
#![forbid(unsafe_code)]

use crate::slab::{cas_pins::BasePinTable, dir::StripeDir, format::SlabBinding, forward::Forwards};
use contracts::slab::{BasePtr, Codec, ContentId, ExtentPtr, SLAB_BYTES, SlabRef};
use model::{CachePadded, Error, Result};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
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

/// One stored copy: a reference counts for the copy it names, so two slabs that
/// hold the same content are never counted or moved for each other.
pub(super) type Place = (ContentId, SlabRef, u32);

pub(super) fn place(ptr: &ExtentPtr) -> Place {
    (ptr.content_id, ptr.slab_id, ptr.byte_offset)
}

/// Whether the chunk is stored at a place at all.
pub(super) fn is_counted(ptr: &ExtentPtr) -> bool {
    ptr.codec != Codec::Zero && ptr.raw_len != 0 && ptr.content_id != ContentId::ZERO
}

type EntryShard = BTreeMap<Place, CasEntry>;

/// Every copy of `content_id` in its shard.
fn copies(shard: &EntryShard, content_id: ContentId) -> impl Iterator<Item = &CasEntry> + use<'_> {
    shard
        .range((content_id, SlabRef::ZERO, 0)..)
        .take_while(move |(key, _)| key.0 == content_id)
        .map(|(_, entry)| entry)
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
    /// Known only from a peer's slab list: never recorded, rebuilt at any time.
    /// Its size is 0 until every holder answered.
    pub(super) listed: bool,
    pub(super) live_stored_bytes: AtomicU64,
    pub(super) live_extents: AtomicU64,
    pub(super) draining: AtomicBool,
    pub(super) retired: AtomicBool,
    pub(super) extents: HashMap<(u32, ContentId), ExtentPtr>,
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
    removed: Vec<(u32, ContentId)>,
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
    listed_bytes: AtomicU64,
    /// A peer's slab list is not read to its end.
    pub(super) unproven: AtomicBool,
    pub(super) live_stored_bytes: CachePadded<AtomicU64>,
    pub(super) entries: [CachePadded<RwLock<EntryShard>>; CAS_SHARDS],
    pub(super) slabs: [CachePadded<RwLock<BTreeMap<SlabRef, SlabUsage>>>; SLAB_SHARDS],
    pub(super) acquisitions: Mutex<HashMap<[u8; 32], ExtentPtr>>,
    pub(super) unreceipted: Mutex<std::collections::BTreeSet<[u8; 32]>>,
    pub(super) terminal: Mutex<std::collections::BTreeSet<[u8; 32]>>,
    pub(super) settlements: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    pub(super) release_tokens: Mutex<HashSet<[u8; 32]>>,
    pub(super) base_pins: BasePinTable,
    /// Where moved chunks lie, fed by the ledger's move rows.
    pub(super) forwards: RwLock<Forwards>,
    /// Tells what a slab was opened for; a leaf lock below every lock here.
    directory: Arc<StripeDir>,
}

impl CasIndex {
    pub fn new(directory: Arc<StripeDir>) -> Self {
        Self {
            directory,
            epoch: CachePadded::new(AtomicU64::new(1)),
            dedup_hits: CachePadded::new(AtomicU64::new(0)),
            total_stored_bytes: CachePadded::new(AtomicU64::new(0)),
            listed_bytes: AtomicU64::new(0),
            unproven: AtomicBool::new(false),
            live_stored_bytes: CachePadded::new(AtomicU64::new(0)),
            entries: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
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

    /// Whether `slab_id` is known to be a general slab. Only such a slab shares
    /// its copies; one bound to a profile, or not known here, never does.
    pub(super) fn is_shared(&self, slab_id: SlabRef) -> bool {
        slab_id.is_zero()
            || self
                .directory
                .binding(slab_id)
                .is_some_and(|binding| *binding == SlabBinding::General)
    }

    fn is_open(&self, slab_id: SlabRef) -> bool {
        slab_id.is_zero()
            || self.slabs[slab_shard(slab_id)]
                .read()
                .get(&slab_id)
                .is_some_and(|usage| !usage.is_closed())
    }

    /// Add `count` references to the live copy at exactly the place `ptr` names.
    pub(super) fn hold(&self, ptr: &ExtentPtr, count: u64) -> Option<ExtentPtr> {
        let count = count.max(1);
        let mut shard = self.entries[entry_shard(ptr.content_id)].write();
        let entry = shard.get_mut(&place(ptr))?;
        if entry.state != CasState::Live
            || entry.ptr.raw_len != ptr.raw_len
            || !self.is_open(ptr.slab_id)
        {
            return None;
        }
        self.add_refs(entry, count);
        self.dedup_hits.fetch_add(count, Ordering::Relaxed);
        Some(entry.ptr)
    }

    fn add_refs(&self, entry: &mut CasEntry, count: u64) {
        entry.refcount = entry.refcount.saturating_add(count);
        let slab_id = entry.ptr.slab_id;
        if let Some(usage) = self.slabs[slab_shard(slab_id)].read().get(&slab_id) {
            usage.live_extents.fetch_add(count, Ordering::AcqRel);
        }
    }

    /// A `Live` copy of `content_id` any general write may refer to.
    pub fn lookup_live_ptr(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let shard = self.entries[entry_shard(content_id)].read();
        copies(&shard, content_id)
            .filter(|entry| entry.state == CasState::Live)
            .map(|entry| entry.ptr)
            .find(|ptr| self.is_open(ptr.slab_id) && self.is_shared(ptr.slab_id))
    }

    /// Slabs that hold a copy of `content_id` and whose binding is not known here.
    pub(super) fn unknown_slabs(&self, content_id: ContentId) -> Vec<SlabRef> {
        let shard = self.entries[entry_shard(content_id)].read();
        copies(&shard, content_id)
            .map(|entry| entry.ptr.slab_id)
            .filter(|&slab| !slab.is_zero() && self.directory.binding(slab).is_none())
            .collect()
    }

    /// The copy at exactly the place `ptr` names, whatever its state: a move
    /// also carries the entries its own drain holds.
    pub(super) fn entry_at(&self, at: Place) -> Option<ExtentPtr> {
        let shard = self.entries[entry_shard(at.0)].read();
        shard.get(&at).map(|entry| entry.ptr)
    }

    /// References to the copy at exactly this place.
    pub(super) fn refs_at(&self, at: Place) -> u64 {
        let shard = self.entries[entry_shard(at.0)].read();
        shard.get(&at).map_or(0, |entry| entry.refcount)
    }

    /// Whether `base` is still a live copy in an open slab that new deltas may use.
    pub(super) fn is_live_base(&self, base: &BasePtr) -> bool {
        self.is_live_at(place(&base.into_ptr())) && self.is_shared(base.slab_id)
    }

    pub(super) fn is_live_at(&self, at: Place) -> bool {
        let shard = self.entries[entry_shard(at.0)].read();
        shard
            .get(&at)
            .is_some_and(|entry| entry.state == CasState::Live)
            && self.is_open(at.1)
    }

    /// Record total stored bytes added to `slab_id` when a stripe flushes.
    pub fn register_slab_bytes(&self, slab_id: SlabRef, stored_bytes: u64) {
        if slab_id.is_zero() {
            return;
        }
        let mut slabs = self.slabs[slab_shard(slab_id)].write();
        let usage = slabs.entry(slab_id).or_default();
        if std::mem::take(&mut usage.listed) {
            sub_sat(
                &self.listed_bytes,
                std::mem::take(&mut usage.total_stored_bytes),
            );
        }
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
        if self.slab_is_closed(ptr.slab_id) {
            return Err(Error::Conflict(
                "target slab transitioned to Draining during concurrent write".into(),
            ));
        }
        if let Some(base) = ptr.delta_base {
            let staged = batch_seen.and_then(|seen| seen.get(&base.content_id));
            if staged.is_none_or(|held| place(held) != place(&base.into_ptr()))
                && !self.is_live_at(place(&base.into_ptr()))
            {
                return Err(Error::Conflict(
                    "delta base chunk is not Live at commit time".into(),
                ));
            }
        }
        Ok(())
    }

    /// Where a chunk written to a general slab is published: at a copy that
    /// already serves every general write, or where it was written.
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

    /// Count `refs` logical references to the copy at exactly the place `ptr` names,
    /// entering it if it is not counted here yet.
    ///
    /// Fails closed if `ptr.slab_id` became `Draining` before a new entry; an entry a
    /// move already holds goes with that move, references and all.
    pub fn insert_live(
        &self,
        ptr: ExtentPtr,
        expected_epoch: Option<u64>,
        refs: u64,
    ) -> Result<ExtentPtr> {
        let refs = refs.max(1);
        ptr.validate()?;
        let at = place(&ptr);
        if self.entry_at(at).is_none() {
            self.validate_insert_preconditions(ptr, None)?;
        }

        let _ = expected_epoch;
        let epoch = self.epoch.load(Ordering::Acquire);
        let mut shard = self.entries[entry_shard(ptr.content_id)].write();
        if let Some(existing) = shard.get_mut(&at) {
            if existing.ptr.raw_len != ptr.raw_len {
                return Err(Error::corruption("one place holds two chunk lengths"));
            }
            self.add_refs(existing, refs);
            return Ok(existing.ptr);
        }
        shard.insert(
            at,
            CasEntry {
                ptr,
                state: CasState::Live,
                epoch,
                refcount: refs,
            },
        );
        drop(shard);
        self.count_extent(ptr, refs);
        if let Some(base) = ptr.delta_base {
            let base = place(&base.into_ptr());
            let mut shard = self.entries[entry_shard(base.0)].write();
            if let Some(entry) = shard.get_mut(&base) {
                self.add_refs(entry, 1);
            }
        }
        Ok(ptr)
    }

    /// Account a new entry to its slab.
    pub(super) fn count_extent(&self, ptr: ExtentPtr, refs: u64) {
        if ptr.slab_id.is_zero() {
            return;
        }
        let mut slabs = self.slabs[slab_shard(ptr.slab_id)].write();
        let usage = slabs.entry(ptr.slab_id).or_default();
        let bytes = u64::from(ptr.stored_len);
        usage.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
        usage.live_extents.fetch_add(refs, Ordering::AcqRel);
        usage.extents.insert((ptr.byte_offset, ptr.content_id), ptr);
        self.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
    }

    /// The counted copy `ptr` stands for after every move. Retiring the last place
    /// of a copy drops its move rows everywhere, also for a member that has not
    /// let go yet; its count is then in a retired slab, where every count only
    /// has to reach zero. `free` says whether a place has a count left to take.
    pub(super) fn counted(&self, ptr: ExtentPtr, free: impl Fn(Place) -> bool) -> ExtentPtr {
        let forwards = self.forwards.read();
        let find = |mut ptr: ExtentPtr| {
            if !free(place(&ptr)) && forwards.retired(ptr.slab_id) {
                let shard = self.entries[entry_shard(ptr.content_id)].read();
                let held = copies(&shard, ptr.content_id)
                    .map(|entry| entry.ptr)
                    .find(|held| {
                        held.raw_len == ptr.raw_len
                            && forwards.retired(held.slab_id)
                            && free(place(held))
                    });
                if let Some(held) = held {
                    (ptr.slab_id, ptr.byte_offset) = (held.slab_id, held.byte_offset);
                }
            }
            ptr
        };
        let mut ptr = find(forwards.resolve(ptr));
        if let Some(base) = &mut ptr.delta_base {
            let held = find(base.into_ptr());
            (base.slab_id, base.byte_offset) = (held.slab_id, held.byte_offset);
        }
        ptr
    }

    /// The place each release of a batch takes its count from. The log names
    /// these places, because replay runs before the move ledger loads.
    pub(super) fn named(&self, ptrs: &[ExtentPtr]) -> Vec<ExtentPtr> {
        let mut taken = HashMap::<Place, u64>::new();
        ptrs.iter()
            .map(|ptr| {
                if !is_counted(ptr) {
                    return *ptr;
                }
                let ptr = self.counted(*ptr, |at| {
                    self.refs_at(at) > taken.get(&at).copied().unwrap_or(0)
                });
                *taken.entry(place(&ptr)).or_default() += 1;
                if let Some(base) = ptr.delta_base
                    && self.refs_at(place(&ptr)) == taken[&place(&ptr)]
                {
                    *taken.entry(place(&base.into_ptr())).or_default() += 1;
                }
                ptr
            })
            .collect()
    }

    /// Follow move rows, then release only the named allocation and byte offset.
    pub fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.release_batch(std::slice::from_ref(ptr))
    }

    /// Release a batch of logical references, grouping per-slab usage updates to minimize lock acquisitions.
    pub fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        for ptr in ptrs {
            ptr.validate()?;
        }
        let mut queue = VecDeque::from(self.named(ptrs));
        queue.retain(is_counted);
        if queue.is_empty() {
            return Ok(());
        }

        let mut slab_deltas: HashMap<SlabRef, SlabReleaseDelta> = HashMap::new();
        while let Some(ptr) = queue.pop_front() {
            let cid = ptr.content_id;
            let (live_ptr, became_zero) = {
                let mut shard = self.entries[entry_shard(cid)].write();
                let Some(entry) = shard.get_mut(&place(&ptr)) else {
                    continue;
                };
                if entry.ptr.raw_len != ptr.raw_len {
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
                    // The entry names where its base was written, the released
                    // pointer where it is now.
                    if let Some(base) = ptr.delta_base {
                        queue.push_back(base.into_ptr());
                    }
                    shard.remove(&place(&ptr));
                }
                (live_ptr, became_zero)
            };
            let delta = slab_deltas.entry(live_ptr.slab_id).or_default();
            delta.extents_dec = delta.extents_dec.saturating_add(1);
            if became_zero {
                delta.bytes_dec = delta
                    .bytes_dec
                    .saturating_add(u64::from(live_ptr.stored_len));
                delta
                    .removed
                    .push((live_ptr.byte_offset, live_ptr.content_id));
            }
        }

        let mut total_freed_bytes = 0u64;
        for (slab_id, delta) in slab_deltas {
            if delta.removed.is_empty() {
                if let Some(usage) = self.slabs[slab_shard(slab_id)].read().get(&slab_id) {
                    sub_sat(&usage.live_extents, delta.extents_dec);
                }
            } else {
                let mut slabs = self.slabs[slab_shard(slab_id)].write();
                if let Some(usage) = slabs.get_mut(&slab_id) {
                    sub_sat(&usage.live_extents, delta.extents_dec);
                    sub_sat(&usage.live_stored_bytes, delta.bytes_dec);
                    for key in delta.removed {
                        usage.extents.remove(&key);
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
        let slab_extents: Vec<ExtentPtr> = self.base_pins.wait_slab_unpinned_and(slab_id, || {
            let slabs = self.slabs[slab_shard(slab_id)].read();
            let Some(usage) = slabs.get(&slab_id) else {
                return Vec::new();
            };
            usage.draining.store(true, Ordering::Release);
            usage.extents.values().copied().collect()
        });
        if slab_extents.is_empty() {
            return Vec::new();
        }
        let mut to_relocate = Vec::with_capacity(slab_extents.len());
        for ptr in slab_extents {
            let mut shard = self.entries[entry_shard(ptr.content_id)].write();
            if let Some(entry) = shard.get_mut(&place(&ptr)) {
                entry.state = CasState::Draining;
                entry.epoch = new_epoch;
                if entry.refcount > 0 {
                    to_relocate.push((ptr.content_id, ptr, entry.refcount));
                }
            }
        }
        to_relocate
    }

    /// Reopen a slab whose move did not happen: its entries take hits again.
    pub(super) fn abort_drain_slab(&self, slab_id: SlabRef) {
        let held: Vec<ExtentPtr> = {
            let slabs = self.slabs[slab_shard(slab_id)].read();
            let Some(usage) = slabs.get(&slab_id) else {
                return;
            };
            usage.draining.store(false, Ordering::Release);
            usage.extents.values().copied().collect()
        };
        // An entry lock is never taken under a slab lock: inserts nest the other way.
        for ptr in held {
            let mut shard = self.entries[entry_shard(ptr.content_id)].write();
            if let Some(entry) = shard.get_mut(&place(&ptr)) {
                entry.state = CasState::Live;
            }
        }
    }

    /// Where a shared chunk being moved lies now: a general write refers to it
    /// there instead of storing it again.
    pub(super) fn moving_ptr(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let shard = self.entries[entry_shard(content_id)].read();
        copies(&shard, content_id)
            .filter(|entry| entry.state == CasState::Draining)
            .map(|entry| entry.ptr)
            .find(|ptr| self.is_shared(ptr.slab_id))
    }

    /// Update CAS mapping during compaction relocation without losing existing refcounts.
    pub fn commit_relocated(&self, old_ptr: &ExtentPtr, new_ptr: ExtentPtr) -> Result<()> {
        new_ptr.validate()?;
        let epoch = self.epoch.load(Ordering::Acquire);
        let (old_rc, fresh) = {
            let mut shard = self.entries[entry_shard(old_ptr.content_id)].write();
            // A released entry must not come back at the new address.
            let Some(old) = shard.remove(&place(old_ptr)) else {
                return Ok(());
            };
            let refs = old.refcount.max(1);
            // A reference that already followed the move is counted there.
            let fresh = match shard.get_mut(&place(&new_ptr)) {
                Some(held) => {
                    self.add_refs(held, refs);
                    false
                }
                None => {
                    let entry = CasEntry {
                        ptr: new_ptr,
                        state: CasState::Live,
                        epoch,
                        refcount: refs,
                    };
                    shard.insert(place(&new_ptr), entry);
                    true
                }
            };
            (refs, fresh)
        };
        if fresh {
            self.count_extent(new_ptr, old_rc);
        }
        if !old_ptr.slab_id.is_zero() {
            let mut slabs = self.slabs[slab_shard(old_ptr.slab_id)].write();
            if let Some(old_usage) = slabs.get_mut(&old_ptr.slab_id) {
                let old_bytes = u64::from(old_ptr.stored_len);
                sub_sat(&old_usage.live_stored_bytes, old_bytes);
                sub_sat(&old_usage.live_extents, old_rc);
                sub_sat(&self.live_stored_bytes, old_bytes);
                old_usage
                    .extents
                    .remove(&(old_ptr.byte_offset, old_ptr.content_id));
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
        match usage.listed {
            true => sub_sat(&self.listed_bytes, rem_total),
            false => sub_sat(&self.total_stored_bytes, rem_total),
        }
        if rem_live > 0 {
            sub_sat(&self.live_stored_bytes, rem_live);
        }
        for (_, ptr) in usage.extents.drain() {
            self.entries[entry_shard(ptr.content_id)]
                .write()
                .remove(&place(&ptr));
        }
    }

    /// Sum live stored bytes across all tracked slabs in `O(1)`.
    pub fn live_bytes(&self) -> u64 {
        self.live_stored_bytes.load(Ordering::Acquire)
    }

    /// Stored bytes of the recorded slabs and of the sized listed ones, in `O(1)`.
    pub(super) fn occupied_bytes(&self) -> u64 {
        let recorded = self.total_stored_bytes.load(Ordering::Acquire);
        recorded.saturating_add(self.listed_bytes.load(Ordering::Acquire))
    }

    /// Stored bytes of all slabs counted here; `None` while a peer's list is
    /// not read to its end or the size of one slab is not known.
    pub fn total_bytes(&self) -> Option<u64> {
        let known = |usage: &SlabUsage| usage.total_stored_bytes > 0;
        let mut shards = self.slabs.iter();
        let all = !self.unproven.load(Ordering::Acquire)
            && shards.all(|shard| shard.read().values().all(known));
        all.then(|| self.occupied_bytes())
    }

    /// The most the counted slabs can occupy: one of unknown size holds up to
    /// a whole slab. `None` while a list may still name slabs not counted.
    pub(super) fn occupied_bound(&self) -> Option<u64> {
        if self.unproven.load(Ordering::Acquire) {
            return None;
        }
        let shards = self.slabs.iter();
        let unsized_slabs: usize = shards
            .map(|shard| {
                let held = shard.read();
                held.values().filter(|u| u.total_stored_bytes == 0).count()
            })
            .sum();
        let rest = (unsized_slabs as u64).saturating_mul(u64::from(SLAB_BYTES));
        Some(self.occupied_bytes().saturating_add(rest))
    }

    /// Counted slabs that `keep` picks.
    pub(super) fn counted_where(&self, keep: impl Fn(SlabRef) -> bool) -> Vec<SlabRef> {
        let shards = self.slabs.iter();
        shards
            .flat_map(|shard| {
                let held = shard.read();
                held.keys()
                    .copied()
                    .filter(|&id| keep(id))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Enter a slab a peer lists, unless it is counted already.
    pub(super) fn list_slab(&self, slab_id: SlabRef) {
        let mut slabs = self.slabs[slab_shard(slab_id)].write();
        slabs.entry(slab_id).or_insert_with(|| SlabUsage {
            listed: true,
            ..Default::default()
        });
    }

    /// The size the holders of a listed slab show.
    pub(super) fn size_listed(&self, slab_id: SlabRef, bytes: u64) {
        let mut slabs = self.slabs[slab_shard(slab_id)].write();
        if let Some(usage) = slabs.get_mut(&slab_id)
            && (usage.listed || usage.total_stored_bytes == 0)
        {
            usage.listed = true;
            let old = std::mem::replace(&mut usage.total_stored_bytes, bytes);
            sub_sat(&self.listed_bytes, old);
            self.listed_bytes.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    /// Every holder says it does not have this unrecorded slab.
    pub(super) fn drop_listed(&self, slab_id: SlabRef) {
        let mut slabs = self.slabs[slab_shard(slab_id)].write();
        let unrecorded = |usage: &SlabUsage| {
            (usage.listed || usage.total_stored_bytes == 0) && usage.extents.is_empty()
        };
        if slabs.get(&slab_id).is_some_and(unrecorded)
            && let Some(usage) = slabs.remove(&slab_id)
        {
            sub_sat(&self.listed_bytes, usage.total_stored_bytes);
        }
    }

    /// Slabs counted here, in order.
    pub(super) fn counted_slabs(&self) -> std::collections::BTreeSet<SlabRef> {
        let shards = self.slabs.iter();
        shards
            .flat_map(|shard| shard.read().keys().copied().collect::<Vec<_>>())
            .collect()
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
        (active, idle): (Option<SlabRef>, &BTreeSet<SlabRef>),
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
                if Some(id) == active {
                    if dead > 0 {
                        let bytes = held.entry("active").or_default();
                        *bytes = bytes.saturating_add(dead);
                    }
                } else if usage.unpublished_tail
                    || (total > 0 && usage.live_ratio_pct() < 50)
                    || (total == 0 && usage.extents.is_empty() && idle.contains(&id))
                {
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
        slabs
            .get(&slab_id)
            .map_or_else(Vec::new, |usage| usage.extents.values().copied().collect())
    }

    /// Return current `(total_stored_bytes, live_stored_bytes)` for `slab_id`, `None`
    /// while its size is not known here.
    pub fn slab_usage(&self, slab_id: SlabRef) -> Option<(u64, u64)> {
        self.slabs[slab_shard(slab_id)]
            .read()
            .get(&slab_id)
            .filter(|u| u.total_stored_bytes > 0)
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

    /// Return the live refcount of `content_id` over all its copies (for diagnostics and tests).
    pub fn refcount_of(&self, content_id: ContentId) -> Option<u64> {
        let shard = self.entries[entry_shard(content_id)].read();
        copies(&shard, content_id)
            .map(|e| e.refcount)
            .reduce(|a, b| a.saturating_add(b))
    }

    /// Whether the copies of `base`'s content cover `required` delta edges. A
    /// checkpoint names the base where a delta was written, not where it is now.
    pub(super) fn covers_edges(&self, base: &BasePtr, required: u64) -> bool {
        let shard = self.entries[entry_shard(base.content_id)].read();
        let same = copies(&shard, base.content_id).filter(|e| e.ptr.raw_len == base.raw_len);
        same.map(|e| e.refcount).sum::<u64>() >= required
    }

    /// Return current [`CasState`] and `epoch` for `content_id` (primarily for diagnostics/tests).
    pub fn inspect_entry(&self, content_id: ContentId) -> Option<(CasState, u64, SlabRef)> {
        let shard = self.entries[entry_shard(content_id)].read();
        let copy = copies(&shard, content_id).next();
        copy.map(|e| (e.state, e.epoch, e.ptr.slab_id))
    }
}
