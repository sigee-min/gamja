#![forbid(unsafe_code)]

mod geometry;
mod l1;
mod reclaim;
mod shard;

use std::sync::{
    Arc, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use model::CachePadded;

use geometry::{CacheGeometry, plan_geometry};
use l1::{l1_evict, l1_lookup, l1_update};
use shard::{CacheShard, CachedPage, ENTRY_BYTES, address_hash, is_branch_page};

use crate::{
    Address, PAGE_BYTES, Result,
    budget::{Budget, Class, Lease, Reclaimer},
    device::SnapshotReader,
    page::{MemoizedPage, PageRead, VerifiedPage},
};

static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

/// Snapshot of S3-FIFO page cache occupancy and hit/miss/promotion counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheTelemetry {
    pub small_entries: u64,
    pub main_entries: u64,
    pub ghost_entries: u64,
    pub hits_total: u64,
    pub misses_total: u64,
    pub promotions_total: u64,
}

/// Power-of-two sharded S3-FIFO + B+Tree Branch-priority page cache.
///
/// All metadata and resident pages are strictly accounted to `Budget` (`Class::Cache`),
/// and `Cache` registers as an elastic `Reclaimer` to yield memory under `Class::General`
/// pressure in strict ROI order: `Small` -> `Main` (cold/warm Regular) -> `Branch`.
pub(crate) struct Cache {
    cache_id: u64,
    shards: Box<[CacheShard]>,
    shard_mask: usize,
    reclaim_cursor: CachePadded<AtomicUsize>,
    clear_epoch: CachePadded<AtomicU64>,
    _metadata_lease: Lease,
}

fn allocate_shards(shard_count: usize, slots_per_shard: usize) -> Box<[CacheShard]> {
    (0..shard_count)
        .map(|_| CacheShard::new(slots_per_shard))
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

impl Cache {
    pub fn new(budget: &Budget) -> Result<Arc<Self>> {
        let geometry = plan_geometry(budget.limits().cache_bytes);
        let metadata_lease = budget.reserve(geometry.metadata_bytes, Class::Cache)?;
        let shards = allocate_shards(geometry.shards, geometry.slots_per_shard);
        let cache = Self::from_parts(geometry, shards, metadata_lease);
        if !cache.shards.is_empty() {
            budget.register_reclaimer(Arc::downgrade(&cache) as Weak<dyn Reclaimer>);
        }
        Ok(cache)
    }

    fn from_parts(
        geometry: CacheGeometry,
        shards: Box<[CacheShard]>,
        metadata_lease: Lease,
    ) -> Arc<Self> {
        Arc::new(Self {
            cache_id: NEXT_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            shards,
            shard_mask: geometry.shards.saturating_sub(1),
            reclaim_cursor: CachePadded::new(AtomicUsize::new(0)),
            clear_epoch: CachePadded::new(AtomicU64::new(0)),
            _metadata_lease: metadata_lease,
        })
    }

    pub fn telemetry(&self) -> CacheTelemetry {
        let mut small = 0u64;
        let mut main = 0u64;
        let mut ghost = 0u64;
        let mut hits = 0u64;
        let mut misses = 0u64;
        let mut promotions = 0u64;
        for shard in &self.shards {
            let guard = shard.lock.read();
            let (s, m, g) = guard.queue_counts();
            small = small.saturating_add(s as u64);
            main = main.saturating_add(m as u64);
            ghost = ghost.saturating_add(g as u64);
            drop(guard);
            hits = hits.saturating_add(shard.counters.hits.load(Ordering::Relaxed));
            misses = misses.saturating_add(shard.counters.misses.load(Ordering::Relaxed));
            promotions =
                promotions.saturating_add(shard.counters.promotions.load(Ordering::Relaxed));
        }
        CacheTelemetry {
            small_entries: small,
            main_entries: main,
            ghost_entries: ghost,
            hits_total: hits,
            misses_total: misses,
            promotions_total: promotions,
        }
    }

    /// Drop every cached copy of pages about to be written again. The caller holds
    /// the Group lock and has seen the last reader of the old content leave; every
    /// fill happens under that lock or inside a registered reader's lifetime, so no
    /// fill of the old content can follow. The epoch drops thread-local copies.
    pub(super) fn evict(&self, addresses: &[Address]) {
        if addresses.is_empty() || self.shards.is_empty() {
            return;
        }
        for &address in addresses {
            let hash = address_hash(address);
            let shard = &self.shards[(hash as usize) & self.shard_mask];
            let removed = {
                let mut guard = shard.lock.write();
                guard
                    .get(address, hash)
                    .and_then(|entry| guard.remove_if_ptr_eq(address, hash, &entry))
            };
            drop(removed);
        }
        self.clear_epoch.fetch_add(1, Ordering::SeqCst);
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let drained = {
                let mut guard = shard.lock.write();
                guard.clear()
            };
            // Always drop leases outside the shard lock.
            drop(drained);
        }
        self.clear_epoch.fetch_add(1, Ordering::SeqCst);
    }

    pub fn read(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
    ) -> Result<[u8; PAGE_BYTES]> {
        self.read_with(reader, budget, address, |page| Ok(*page.bytes()))
    }

    pub fn read_verified(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
    ) -> Result<VerifiedPage> {
        self.read_with(reader, budget, address, MemoizedPage::verified_arc)
    }

    pub(super) fn peek_verified(&self, address: Address) -> Option<VerifiedPage> {
        if self.shards.is_empty() {
            return None;
        }
        let hash = address_hash(address);
        let shard = &self.shards[(hash as usize) & self.shard_mask];
        let entry = {
            let guard = shard.lock.try_read()?;
            guard.get(address, hash)?
        };
        let verified = MemoizedPage::verified_arc(&entry.page).ok()?;
        entry.record_hit();
        shard.counters.hits.fetch_add(1, Ordering::Relaxed);
        Some(verified)
    }

    fn read_with<T>(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
        mut consume: impl FnMut(&Arc<MemoizedPage>) -> Result<T>,
    ) -> Result<T> {
        let hash = address_hash(address);
        if !self.shards.is_empty()
            && let Some(result) = self.try_read_cached(reader, address, hash, &mut consume)
        {
            return result;
        }

        let page = Arc::new(MemoizedPage::new(reader.read_page(address)?));
        // Verify before inserting: failed checksums never become cached proofs or entries.
        let result = consume(&page)?;
        if self.shards.is_empty() {
            return Ok(result);
        }
        if let Some(insert_epoch) = self.insert(budget, address, hash, Arc::clone(&page))
            && is_branch_page(&page)
        {
            l1_update(self.cache_id, insert_epoch, address, hash, page);
        }
        Ok(result)
    }

    fn try_read_cached<T>(
        &self,
        reader: &SnapshotReader,
        address: Address,
        hash: u64,
        consume: &mut impl FnMut(&Arc<MemoizedPage>) -> Result<T>,
    ) -> Option<Result<T>> {
        let shard = &self.shards[(hash as usize) & self.shard_mask];
        let l1_epoch = self.clear_epoch.load(Ordering::Acquire);
        if let Some(page) = l1_lookup(self.cache_id, l1_epoch, address, hash) {
            if let Err(error) = reader.validate_read(address, PAGE_BYTES) {
                return Some(Err(error));
            }
            let result = consume(&page);
            if result.is_ok() {
                shard.counters.hits.fetch_add(1, Ordering::Relaxed);
            } else {
                l1_evict(self.cache_id, address, hash);
            }
            return Some(result);
        }

        let l2_epoch = self.clear_epoch.load(Ordering::Acquire);
        let cached = {
            let guard = shard.lock.read();
            guard.get(address, hash)
        };
        if let Some(entry) = cached {
            return Some(self.consume_shard_hit(
                reader,
                shard,
                l2_epoch,
                (address, hash),
                entry,
                consume,
            ));
        }
        shard.counters.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn consume_shard_hit<T>(
        &self,
        reader: &SnapshotReader,
        shard: &CacheShard,
        l2_epoch: u64,
        (address, hash): (Address, u64),
        entry: Arc<CachedPage>,
        consume: &mut impl FnMut(&Arc<MemoizedPage>) -> Result<T>,
    ) -> Result<T> {
        reader.validate_read(address, PAGE_BYTES)?;
        let result = consume(&entry.page);
        if result.is_err() {
            let removed = {
                let mut guard = shard.lock.write();
                guard.remove_if_ptr_eq(address, hash, &entry)
            };
            drop(removed);
        } else {
            entry.record_hit();
            shard.counters.hits.fetch_add(1, Ordering::Relaxed);
            if is_branch_page(&entry.page) {
                l1_update(
                    self.cache_id,
                    l2_epoch,
                    address,
                    hash,
                    Arc::clone(&entry.page),
                );
            }
        }
        result
    }

    fn insert(
        &self,
        budget: &Budget,
        address: Address,
        hash: u64,
        page: Arc<MemoizedPage>,
    ) -> Option<u64> {
        let shard = &self.shards[(hash as usize) & self.shard_mask];
        let is_branch = is_branch_page(&page);
        let lease = self.reserve_or_evict_slot(budget, shard, address, hash, is_branch)?;
        let lease = match lease {
            SlotLease::AlreadyPresent(epoch) => return Some(epoch),
            SlotLease::Reserved(lease) => lease,
        };

        let entry = Arc::new(CachedPage::new(address, hash, page, lease));
        let insert_epoch = self.clear_epoch.load(Ordering::Acquire);
        let evicted = {
            let mut guard = shard.lock.write();
            if guard.contains(address, hash) {
                Some(entry)
            } else {
                guard.insert(entry, is_branch, &shard.counters.promotions)
            }
        };
        drop(evicted);
        Some(insert_epoch)
    }

    fn reserve_or_evict_slot(
        &self,
        budget: &Budget,
        shard: &CacheShard,
        address: Address,
        hash: u64,
        is_branch: bool,
    ) -> Option<SlotLease> {
        if let Ok(lease) = budget.reserve(ENTRY_BYTES, Class::Cache) {
            return Some(SlotLease::Reserved(lease));
        }
        // Global cache or total budget is full: evict one victim from this shard,
        // drop its Arc outside the lock to free its MemoryLease, then retry once.
        let epoch_before = self.clear_epoch.load(Ordering::Acquire);
        let mut already_present = false;
        let evicted = {
            let mut guard = shard.lock.write();
            if guard.contains(address, hash) {
                already_present = true;
                None
            } else {
                guard.evict_one_for_space(is_branch, hash, &shard.counters.promotions)
            }
        };
        if already_present {
            return Some(SlotLease::AlreadyPresent(epoch_before));
        }
        drop(evicted);
        budget
            .reserve(ENTRY_BYTES, Class::Cache)
            .ok()
            .map(SlotLease::Reserved)
    }
}

enum SlotLease {
    AlreadyPresent(u64),
    Reserved(Lease),
}
