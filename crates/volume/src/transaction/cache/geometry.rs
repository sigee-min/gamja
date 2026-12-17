//! Power-of-two shard count and metadata budget geometry planning for `Cache`.

use std::mem::size_of;

use super::shard::{self, CacheShard, ENTRY_BYTES};

const MAX_SHARDS: usize = 64;
const MIN_SLOTS_PER_MULTI_SHARD: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CacheGeometry {
    pub(super) shards: usize,
    pub(super) slots_per_shard: usize,
    pub(super) metadata_bytes: usize,
}

pub(super) fn choose_shard_count(total_slots: usize) -> usize {
    if total_slots == 0 {
        return 0;
    }
    if total_slots < MIN_SLOTS_PER_MULTI_SHARD {
        return 1;
    }
    let max_shards = (total_slots / MIN_SLOTS_PER_MULTI_SHARD).clamp(1, MAX_SHARDS);
    1usize << (usize::BITS - 1 - max_shards.leading_zeros())
}

pub(super) fn plan_geometry(cache_bytes: usize) -> CacheGeometry {
    let max_slots = cache_bytes / ENTRY_BYTES;
    if max_slots == 0 {
        return CacheGeometry {
            shards: 0,
            slots_per_shard: 0,
            metadata_bytes: 0,
        };
    }

    let mut total_slots = max_slots;
    while total_slots > 0 {
        let shards = choose_shard_count(total_slots);
        let slots_per_shard = total_slots / shards;
        if slots_per_shard == 0 {
            break;
        }
        let actual_slots = shards * slots_per_shard;
        let metadata_bytes =
            shards * (size_of::<CacheShard>() + shard::Shard::metadata_bytes(slots_per_shard));
        if metadata_bytes
            .checked_add(actual_slots.saturating_mul(ENTRY_BYTES))
            .is_some_and(|total| total <= cache_bytes)
        {
            return CacheGeometry {
                shards,
                slots_per_shard,
                metadata_bytes,
            };
        }
        total_slots = total_slots.saturating_sub(if total_slots > shards { shards } else { 1 });
    }

    CacheGeometry {
        shards: 0,
        slots_per_shard: 0,
        metadata_bytes: 0,
    }
}
