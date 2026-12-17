#![forbid(unsafe_code)]

mod evict;
mod ghost;

use std::{
    mem::size_of,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};

use ghost::GhostRing;
use model::CachePadded;
use parking_lot::RwLock;

use crate::{Address, budget::Lease, page::MemoizedPage};

pub(super) const MAX_REGULAR_FREQ: u8 = 3;
pub(super) const BRANCH_INITIAL_FREQ: u8 = 2;
pub(super) const MAX_BRANCH_FREQ: u8 = 7;

pub(super) const NONE: u32 = u32::MAX;

pub(super) struct CachedPage {
    pub(super) address: Address,
    pub(super) hash: u64,
    pub(super) page: Arc<MemoizedPage>,
    pub(super) freq: AtomicU8,
    _lease: Lease,
}

pub(super) const ENTRY_BYTES: usize =
    size_of::<CachedPage>() + size_of::<MemoizedPage>() + 2 * size_of::<usize>() + 64;

impl CachedPage {
    pub(super) fn new(address: Address, hash: u64, page: Arc<MemoizedPage>, lease: Lease) -> Self {
        let init_freq = if is_branch_page(&page) {
            BRANCH_INITIAL_FREQ
        } else {
            0
        };
        Self {
            address,
            hash,
            page,
            freq: AtomicU8::new(init_freq),
            _lease: lease,
        }
    }

    #[inline]
    pub(super) fn is_branch(&self) -> bool {
        is_branch_page(&self.page)
    }

    #[inline]
    pub(super) fn record_hit(&self) {
        let cap = if self.is_branch() {
            MAX_BRANCH_FREQ
        } else {
            MAX_REGULAR_FREQ
        };
        let cur = self.freq.load(Ordering::Relaxed);
        if cur < cap {
            let _ = self
                .freq
                .compare_exchange(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn decrement_freq(&self) -> bool {
        self.freq
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1))
            .is_ok()
    }
}

#[inline]
pub(super) fn is_branch_page(page: &MemoizedPage) -> bool {
    page.cached_header()
        .is_some_and(|h| h.kind == crate::tree::codec::BRANCH && h.level > 0)
}

use model::splitmix64;

#[inline]
pub(super) fn address_hash(address: Address) -> u64 {
    let mut h = splitmix64(address.segment);
    h = splitmix64(h ^ address.generation);
    let dev_off = (u64::from(address.device) << 32) | u64::from(address.offset);
    splitmix64(h ^ dev_off)
}

/// Non-zero 64-bit fingerprint stored in the fixed-capacity `GhostRing`.
#[inline]
pub(super) fn fingerprint(hash: u64) -> u64 {
    if hash == 0 { 1 } else { hash }
}

/// 32-bit intra-shard bucket hash tag orthogonal to the low 6 shard-selection bits.
#[inline]
pub(super) fn bucket_tag(hash: u64) -> u32 {
    (hash >> 16) as u32
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReclaimTier {
    Small,
    MainColdRegular,
    MainWarmRegular,
    Branch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum QueueKind {
    Free,
    Small,
    Main,
}

pub(super) struct Slot {
    pub(super) page: Option<Arc<CachedPage>>,
    pub(super) queue: QueueKind,
    pub(super) prev: u32,
    pub(super) next: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Bucket {
    pub(super) tag: u32,
    pub(super) slot: u32,
}

impl Bucket {
    pub(super) const EMPTY: Self = Self { tag: 0, slot: NONE };
}

#[derive(Clone, Copy)]
pub(super) struct SlotList {
    pub(super) head: u32,
    pub(super) tail: u32,
    pub(super) len: usize,
}

impl SlotList {
    pub(super) const EMPTY: Self = Self {
        head: NONE,
        tail: NONE,
        len: 0,
    };
}

#[derive(Default)]
pub(super) struct ShardCounters {
    pub(super) hits: AtomicU64,
    pub(super) misses: AtomicU64,
    pub(super) promotions: AtomicU64,
}

/// One cache-line-isolated S3-FIFO shard lock and its separately padded telemetry counters.
pub(super) struct CacheShard {
    pub(super) lock: CachePadded<RwLock<Shard>>,
    pub(super) counters: CachePadded<ShardCounters>,
}

impl CacheShard {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            lock: CachePadded::new(RwLock::new(Shard::new(cap))),
            counters: CachePadded::new(ShardCounters::default()),
        }
    }
}

/// One fixed-capacity S3-FIFO + B+Tree Branch-priority shard.
///
/// All heap allocations are performed once at construction and bounded by `metadata_bytes(cap)`.
/// Callers MUST drop returned `Arc<CachedPage>`s strictly outside the shard mutex.
pub(super) struct Shard {
    cap: usize,
    small_cap: usize,
    main_cap: usize,
    slots: Box<[Slot]>,
    table: Box<[Bucket]>,
    small: SlotList,
    main: SlotList,
    free_head: u32,
    ghost: GhostRing,
}

impl Shard {
    fn queue_capacities(cap: usize) -> (usize, usize, usize) {
        if cap == 0 {
            (0, 0, 0)
        } else if cap == 1 {
            (0, 1, 0)
        } else {
            let small_cap = (cap / 10).max(1);
            let main_cap = cap - small_cap;
            let ghost_cap = main_cap;
            (small_cap, main_cap, ghost_cap)
        }
    }

    pub(super) fn metadata_bytes(cap: usize) -> usize {
        if cap == 0 {
            return 0;
        }
        let (_, _, ghost_cap) = Self::queue_capacities(cap);
        let table_len = (cap * 2).next_power_of_two();
        cap * size_of::<Slot>()
            + table_len * size_of::<Bucket>()
            + GhostRing::metadata_bytes(ghost_cap)
    }

    pub(super) fn new(cap: usize) -> Self {
        let (small_cap, main_cap, ghost_cap) = Self::queue_capacities(cap);
        if cap == 0 {
            return Self {
                cap: 0,
                small_cap: 0,
                main_cap: 0,
                slots: Box::new([]),
                table: Box::new([]),
                small: SlotList::EMPTY,
                main: SlotList::EMPTY,
                free_head: NONE,
                ghost: GhostRing::new(0),
            };
        }
        let mut slots = Vec::with_capacity(cap);
        for index in 0..cap {
            let next = if index + 1 < cap {
                (index + 1) as u32
            } else {
                NONE
            };
            slots.push(Slot {
                page: None,
                queue: QueueKind::Free,
                prev: NONE,
                next,
            });
        }
        let table_len = (cap * 2).next_power_of_two();
        Self {
            cap,
            small_cap,
            main_cap,
            slots: slots.into_boxed_slice(),
            table: vec![Bucket::EMPTY; table_len].into_boxed_slice(),
            small: SlotList::EMPTY,
            main: SlotList::EMPTY,
            free_head: 0,
            ghost: GhostRing::new(ghost_cap),
        }
    }

    pub(super) fn get(&self, address: Address, hash: u64) -> Option<Arc<CachedPage>> {
        let slot = self.table_find_slot(address, hash)?;
        self.slots[slot as usize].page.clone()
    }

    pub(super) fn contains(&self, address: Address, hash: u64) -> bool {
        self.table_find_slot(address, hash).is_some()
    }

    pub(super) fn remove_if_ptr_eq(
        &mut self,
        address: Address,
        hash: u64,
        expected: &Arc<CachedPage>,
    ) -> Option<Arc<CachedPage>> {
        let slot = self.table_find_slot(address, hash)?;
        let matches = self.slots[slot as usize]
            .page
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, expected));
        if !matches {
            return None;
        }
        self.unlink(slot);
        self.evict_unlinked_slot(slot)
    }

    /// Evict a single S3-FIFO victim to free one `MemoryLease` when global cache budget is full.
    pub(super) fn evict_one_for_space(
        &mut self,
        is_branch: bool,
        hash: u64,
        promotions: &AtomicU64,
    ) -> Option<Arc<CachedPage>> {
        if self.small.len == 0 && self.main.len == 0 {
            return None;
        }
        let fp = fingerprint(hash);
        let target_main = is_branch || self.ghost.contains(fp) || self.small_cap == 0;
        if target_main {
            if self.main.len >= self.main_cap || self.small.len == 0 {
                self.evict_from_main()
            } else {
                self.evict_from_small(true, promotions)
            }
        } else if self.small.len > 0 {
            self.evict_from_small(true, promotions)
        } else {
            self.evict_from_main()
        }
    }

    /// Insert a new entry according to S3-FIFO + B+Tree Branch priority, returning at most one
    /// evicted `Arc<CachedPage>` to be dropped strictly outside the shard lock.
    pub(super) fn insert(
        &mut self,
        entry: Arc<CachedPage>,
        is_branch: bool,
        promotions: &AtomicU64,
    ) -> Option<Arc<CachedPage>> {
        if self.cap == 0 {
            return Some(entry);
        }
        let fp = fingerprint(entry.hash);
        let ghost_hit = self.ghost.take(fp);
        if ghost_hit {
            promotions.fetch_add(1, Ordering::Relaxed);
        }
        let target_main = is_branch || ghost_hit || self.small_cap == 0;

        let evicted = if target_main {
            if self.main.len >= self.main_cap {
                self.evict_from_main()
            } else if self.free_head == NONE {
                self.evict_from_small(true, promotions)
            } else {
                None
            }
        } else if self.small.len >= self.small_cap {
            self.evict_from_small(false, promotions)
        } else if self.free_head == NONE {
            self.evict_from_main()
        } else {
            None
        };

        let Some(slot) = self.alloc_slot() else {
            return Some(entry);
        };
        let hash = entry.hash;
        self.slots[slot as usize].page = Some(entry);
        self.table_insert(slot, hash);
        self.push_front(
            if target_main {
                QueueKind::Main
            } else {
                QueueKind::Small
            },
            slot,
        );
        evicted
    }

    /// Reclaim up to `max_pages` strictly unpinned (`Arc::strong_count == 1`) entries in `tier`.
    /// Evicted `Arc`s are appended to `out` so the caller drops them outside the shard lock.
    pub(super) fn reclaim_tier(
        &mut self,
        tier: ReclaimTier,
        max_pages: usize,
        out: &mut Vec<Arc<CachedPage>>,
    ) -> usize {
        if max_pages == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        let mut cursor = match tier {
            ReclaimTier::Small => self.small.tail,
            ReclaimTier::MainColdRegular | ReclaimTier::MainWarmRegular | ReclaimTier::Branch => {
                self.main.tail
            }
        };
        while cursor != NONE && reclaimed < max_pages {
            let slot = cursor;
            cursor = self.slots[slot as usize].prev;
            let matches = {
                let Some(page) = self.slots[slot as usize].page.as_ref() else {
                    continue;
                };
                if Arc::strong_count(page) != 1 {
                    false
                } else {
                    match tier {
                        ReclaimTier::Small => true,
                        ReclaimTier::MainColdRegular => {
                            !page.is_branch() && page.freq.load(Ordering::Relaxed) == 0
                        }
                        ReclaimTier::MainWarmRegular => !page.is_branch(),
                        ReclaimTier::Branch => page.is_branch(),
                    }
                }
            };
            if matches {
                self.unlink(slot);
                if let Some(page) = self.evict_unlinked_slot(slot) {
                    if matches!(tier, ReclaimTier::Small) {
                        self.ghost.insert(fingerprint(page.hash));
                    }
                    out.push(page);
                    reclaimed += 1;
                }
            }
        }
        reclaimed
    }

    /// Drain all entries and reset queues/ghost ring, returning entries to drop outside lock.
    pub(super) fn clear(&mut self) -> Vec<Arc<CachedPage>> {
        let mut drained = Vec::with_capacity(self.small.len + self.main.len);
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let Some(page) = slot.page.take() {
                drained.push(page);
            }
            slot.queue = QueueKind::Free;
            slot.prev = NONE;
            slot.next = if index + 1 < self.cap {
                (index + 1) as u32
            } else {
                NONE
            };
        }
        self.table.fill(Bucket::EMPTY);
        self.small = SlotList::EMPTY;
        self.main = SlotList::EMPTY;
        self.free_head = if self.cap > 0 { 0 } else { NONE };
        self.ghost.clear();
        drained
    }

    pub(super) fn queue_counts(&self) -> (usize, usize, usize) {
        (self.small.len, self.main.len, self.ghost.len())
    }
}
