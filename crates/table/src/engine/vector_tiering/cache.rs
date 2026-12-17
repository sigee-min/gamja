use contracts::table::TableId;
use model::ShardedWeightedClockCache;
use std::{collections::BTreeMap, sync::Arc};
use vector::{
    sparse::PostingList as SparsePostingList,
    spfresh::{PostingList, PostingListId},
};

pub(crate) const DEFAULT_COLD_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) type ColdCacheKey = (TableId, u32, PostingListId, u64);

const COLD_CACHE_SHARDS: usize = 16;
const MIN_BYTES_PER_COLD_SHARD: usize = 4096;

fn new_cold_cache<V>(max_bytes: usize) -> ShardedWeightedClockCache<ColdCacheKey, V> {
    ShardedWeightedClockCache::with_shards_and_min(
        max_bytes,
        COLD_CACHE_SHARDS,
        MIN_BYTES_PER_COLD_SHARD,
    )
}

fn invalidate_cold_index<V>(
    cache: &ShardedWeightedClockCache<ColdCacheKey, V>,
    table_id: TableId,
    idx_id: u32,
) {
    cache.retain(|&(tid, vid, _, _), _| !(tid == table_id && vid == idx_id));
}

fn invalidate_cold_table<V>(cache: &ShardedWeightedClockCache<ColdCacheKey, V>, table_id: TableId) {
    cache.retain(|&(tid, _, _, _), _| tid != table_id);
}

/// Bounded 16-shard byte-budgeted CLOCK cache for Cold Tier 2 posting lists.
pub struct ColdPostingCache {
    inner: ShardedWeightedClockCache<ColdCacheKey, Arc<PostingList>>,
}

impl ColdPostingCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: new_cold_cache(max_bytes),
        }
    }

    pub fn get(&self, key: &ColdCacheKey) -> Option<Arc<PostingList>> {
        self.inner.get(key)
    }

    pub fn insert(&self, key: ColdCacheKey, list: Arc<PostingList>, approx_bytes: usize) {
        self.inner.insert(key, list, approx_bytes);
    }

    pub fn invalidate_index(&self, table_id: TableId, vidx_id: u32) {
        invalidate_cold_index(&self.inner, table_id, vidx_id);
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        invalidate_cold_table(&self.inner, table_id);
    }

    pub fn cached_bytes(&self) -> usize {
        self.inner.used_bytes()
    }

    pub fn cached_count(&self) -> usize {
        self.inner.len()
    }
}

pub(crate) type CachedSparseBucket = Arc<BTreeMap<u32, Arc<SparsePostingList>>>;

/// Bounded 16-shard byte-budgeted CLOCK cache for Cold Tier 2 sharded sparse posting buckets.
pub(crate) struct ColdSparseCache {
    inner: ShardedWeightedClockCache<ColdCacheKey, CachedSparseBucket>,
}

impl ColdSparseCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: new_cold_cache(max_bytes),
        }
    }

    pub fn get(&self, key: &ColdCacheKey) -> Option<CachedSparseBucket> {
        self.inner.get(key)
    }

    pub fn insert(&self, key: ColdCacheKey, bucket: CachedSparseBucket, approx_bytes: usize) {
        self.inner.insert(key, bucket, approx_bytes);
    }

    pub fn invalidate_index(&self, table_id: TableId, sidx_id: u32) {
        invalidate_cold_index(&self.inner, table_id, sidx_id);
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        invalidate_cold_table(&self.inner, table_id);
    }
}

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

