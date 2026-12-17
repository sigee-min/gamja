//! 16-shard, cache-line-padded segment header proof cache for concurrent readers.

use model::CachePadded;
use parking_lot::RwLock;

/// Number of cache-line-padded shards in [`SegmentHeaderCache`].
pub(super) const HEADER_CACHE_SHARDS: usize = 16;

/// Verified `(segment, generation)` proofs retained per shard (`16 * 16 = 256` total).
pub(super) const HEADER_CACHE_SLOTS_PER_SHARD: usize = 16;

#[derive(Clone, Copy)]
struct HeaderShard {
    entries: [(u64, u64); HEADER_CACHE_SLOTS_PER_SHARD],
    next: usize,
}

impl Default for HeaderShard {
    fn default() -> Self {
        Self {
            entries: [(0, 0); HEADER_CACHE_SLOTS_PER_SHARD],
            next: 0,
        }
    }
}

impl HeaderShard {
    #[inline]
    fn contains(&self, segment: u64, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        self.entries
            .iter()
            .any(|&(entry_seg, entry_gen)| entry_gen == generation && entry_seg == segment)
    }

    fn insert(&mut self, segment: u64, generation: u64) {
        if generation == 0 {
            return;
        }
        // Reuse overwrites a segment header: never retain its previous generation proof.
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|&&mut (entry_seg, entry_gen)| entry_gen != 0 && entry_seg == segment)
        {
            slot.1 = generation;
            return;
        }
        self.entries[self.next] = (segment, generation);
        self.next = (self.next + 1) % HEADER_CACHE_SLOTS_PER_SHARD;
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Bounded 256-entry, 16-shard cache of verified `(segment, generation)` header proofs.
///
/// Stores zero page bytes and keeps its inline footprint pointer-sized so `ReadDevice` stays
/// within [`crate::budget::VIEW_BYTES`]. Lookups acquire only a shared shard `read()` lock.
pub(in crate::device) struct SegmentHeaderCache {
    shards: Box<[CachePadded<RwLock<HeaderShard>>; HEADER_CACHE_SHARDS]>,
}

impl Default for SegmentHeaderCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SegmentHeaderCache {
    /// Creates an empty 16-shard segment header proof cache.
    pub(in crate::device) fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                CachePadded::new(RwLock::new(HeaderShard::default()))
            })),
        }
    }

    #[inline]
    fn shard_index(segment: u64) -> usize {
        // Bijective over any aligned 16-segment run while dispersing strided multiples of 16.
        let mixed = segment ^ (segment >> 4) ^ (segment >> 8);
        (mixed as usize) & (HEADER_CACHE_SHARDS - 1)
    }

    /// Returns `true` when `(segment, generation)` has a verified header proof cached.
    ///
    /// Acquires only a shared `read()` lock on the target shard.
    #[inline]
    pub(in crate::device) fn contains(&self, segment: u64, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        self.shards[Self::shard_index(segment)]
            .read()
            .contains(segment, generation)
    }

    /// Records a verified `(segment, generation)` proof, overwriting any stale proof for
    /// `segment` and evicting in ring order if the shard is full.
    pub(in crate::device) fn insert(&self, segment: u64, generation: u64) {
        if generation == 0 {
            return;
        }
        self.shards[Self::shard_index(segment)]
            .write()
            .insert(segment, generation);
    }

    /// Resets all 16 shards (called on device restore or replacement transition).
    pub(in crate::device) fn clear(&self) {
        for shard in self.shards.iter() {
            shard.write().clear();
        }
    }
}

