use contracts::table::TableId;
use model::ShardedWeightedClockCache;
use std::{collections::BTreeMap, sync::Arc};
use vector::{
    sparse::PostingList as SparsePostingList,
    spfresh::{PostingList, PostingListId},
};

pub(crate) const DEFAULT_COLD_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) type ColdCacheKey = (TableId, u32, PostingListId, u64);
pub(crate) type CachedSparseBucket = Arc<BTreeMap<u32, Arc<SparsePostingList>>>;

const COLD_CACHE_SHARDS: usize = 16;
const MIN_BYTES_PER_COLD_SHARD: usize = 4096;

/// Bounded 16-shard byte-budgeted CLOCK cache for Cold Tier 2 posting lists and sparse buckets.
pub struct ColdTierCache<V> {
    inner: ShardedWeightedClockCache<ColdCacheKey, V>,
}

impl<V: Clone> ColdTierCache<V> {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: ShardedWeightedClockCache::with_shards_and_min(
                max_bytes,
                COLD_CACHE_SHARDS,
                MIN_BYTES_PER_COLD_SHARD,
            ),
        }
    }

    pub fn get(&self, key: &ColdCacheKey) -> Option<V> {
        self.inner.get(key)
    }

    pub fn insert(&self, key: ColdCacheKey, value: V, approx_bytes: usize) {
        self.inner.insert(key, value, approx_bytes);
    }

    pub fn invalidate_index(&self, table_id: TableId, idx_id: u32) {
        self.inner
            .retain(|&(tid, id, _, _), _| !(tid == table_id && id == idx_id));
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        self.inner.retain(|&(tid, _, _, _), _| tid != table_id);
    }

    pub fn cached_bytes(&self) -> usize {
        self.inner.used_bytes()
    }

    pub fn cached_count(&self) -> usize {
        self.inner.len()
    }
}

/// Bounded 16-shard byte-budgeted CLOCK cache for Cold Tier 2 posting lists.
pub type ColdPostingCache = ColdTierCache<Arc<PostingList>>;

/// Bounded 16-shard byte-budgeted CLOCK cache for Cold Tier 2 sharded sparse posting buckets.
pub(crate) type ColdSparseCache = ColdTierCache<CachedSparseBucket>;

pub(crate) fn approx_sparse_bucket_mem_bytes(bucket: &BTreeMap<u32, SparsePostingList>) -> usize {
    bucket
        .values()
        .map(|l| {
            std::mem::size_of::<SparsePostingList>()
                + l.blocks
                    .iter()
                    .map(|b| std::mem::size_of_val(b) + b.doc_ids.len() * 12)
                    .sum::<usize>()
        })
        .sum::<usize>()
        .max(64)
}
