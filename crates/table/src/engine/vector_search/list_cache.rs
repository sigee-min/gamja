//! Bounded 16-shard CLOCK (second-chance) hot SPFresh posting-list cache
//! backed by [`model::cache::ClockCache`].

use model::{CachePadded, ClockCache};
use parking_lot::RwLock;
use std::sync::Arc;
use vector::spfresh::{PostingList, PostingListId};

/// Maximum number of hot SPFresh posting lists retained per [`super::CachedSpfreshIndex`].
/// Bounds resident quantized posting-list memory across large vector indexes via CLOCK (second-chance) eviction.
pub(crate) const MAX_CACHED_LISTS: usize = 1024;
pub(super) const LIST_CACHE_SHARDS: usize = 16;

#[derive(Clone)]
pub(super) struct CachedPostingEntry {
    pub(super) list: Arc<PostingList>,
}

/// Bounded hot posting-list cache with lock-free read-hit CLOCK (second-chance) eviction.
pub(super) struct BoundedListMap {
    max_lists: usize,
    inner: ClockCache<PostingListId, CachedPostingEntry>,
}

impl BoundedListMap {
    fn with_capacity(max_lists: usize, initial_cap: usize) -> Self {
        Self {
            max_lists,
            inner: ClockCache::with_capacity_hint(max_lists, initial_cap),
        }
    }

    #[inline]
    pub(super) fn get(&self, list_id: &PostingListId) -> Option<&CachedPostingEntry> {
        if self.max_lists == 0 {
            return None;
        }
        self.inner.get(list_id)
    }

    pub(super) fn insert_missing(&mut self, list_id: PostingListId, entry: CachedPostingEntry) {
        if self.max_lists == 0 || self.inner.contains_key(&list_id) {
            return;
        }
        self.inner.insert(list_id, entry);
    }

    fn get_or_insert(
        &mut self,
        list_id: PostingListId,
        entry: CachedPostingEntry,
    ) -> CachedPostingEntry {
        if let Some(existing) = self.get(&list_id) {
            return existing.clone();
        }
        self.insert_missing(list_id, entry.clone());
        entry
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        if self.max_lists == 0 {
            0
        } else {
            self.inner.len()
        }
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, list_id: &PostingListId) -> bool {
        self.max_lists > 0 && self.inner.contains_key(list_id)
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &CachedPostingEntry> {
        self.inner.values()
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.inner.clear();
    }
}

#[inline]
fn list_shard_index(list_id: PostingListId, mask: usize) -> usize {
    let mixed = list_id ^ (list_id >> 8) ^ (list_id >> 16);
    (mixed as usize) & mask
}

pub(super) struct ShardedBoundedListMap {
    pub(super) shards: [CachePadded<RwLock<BoundedListMap>>; LIST_CACHE_SHARDS],
    shard_mask: usize,
}

impl ShardedBoundedListMap {
    pub(super) fn with_capacity(max_lists: usize, initial_cap: usize) -> Self {
        let use_multi = max_lists >= LIST_CACHE_SHARDS;
        let shard_mask = if use_multi { LIST_CACHE_SHARDS - 1 } else { 0 };
        let shards = if max_lists == 0 {
            std::array::from_fn(|_| {
                CachePadded::new(RwLock::new(BoundedListMap::with_capacity(0, 0)))
            })
        } else if use_multi {
            let base = max_lists / LIST_CACHE_SHARDS;
            let rem = max_lists % LIST_CACHE_SHARDS;
            let per_shard_init = initial_cap.div_ceil(LIST_CACHE_SHARDS);
            std::array::from_fn(|idx| {
                let cap = base + usize::from(idx < rem);
                CachePadded::new(RwLock::new(BoundedListMap::with_capacity(
                    cap,
                    per_shard_init.min(cap),
                )))
            })
        } else {
            std::array::from_fn(|idx| {
                let cap = if idx == 0 { max_lists } else { 0 };
                let init = if idx == 0 { initial_cap } else { 0 };
                CachePadded::new(RwLock::new(BoundedListMap::with_capacity(cap, init)))
            })
        };
        Self { shards, shard_mask }
    }

    #[inline]
    pub(super) fn shard(&self, list_id: PostingListId) -> &RwLock<BoundedListMap> {
        &self.shards[list_shard_index(list_id, self.shard_mask)]
    }

    #[inline]
    pub(super) fn get(&self, list_id: PostingListId) -> Option<CachedPostingEntry> {
        self.shard(list_id).read().get(&list_id).cloned()
    }

    pub(super) fn get_or_insert(
        &self,
        list_id: PostingListId,
        entry: CachedPostingEntry,
    ) -> CachedPostingEntry {
        self.shard(list_id).write().get_or_insert(list_id, entry)
    }

    pub(super) fn insert_missing_batch(
        &self,
        mut entries: Vec<(PostingListId, CachedPostingEntry)>,
    ) {
        let mask = self.shard_mask;
        entries.sort_unstable_by_key(|(list_id, _)| list_shard_index(*list_id, mask));
        let mut iter = entries.into_iter().peekable();
        while let Some((first_id, first_entry)) = iter.next() {
            let shard_idx = list_shard_index(first_id, mask);
            let mut map = self.shards[shard_idx].write();
            map.insert_missing(first_id, first_entry);
            while iter
                .peek()
                .is_some_and(|(next_id, _)| list_shard_index(*next_id, mask) == shard_idx)
            {
                if let Some((next_id, next_entry)) = iter.next() {
                    map.insert_missing(next_id, next_entry);
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn clear(&self) {
        for idx in 0..=self.shard_mask {
            self.shards[idx].write().clear();
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| self.shards[idx].read().len())
            .sum()
    }

    #[cfg(test)]
    pub(super) fn raw_vecs_bytes(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| {
                self.shards[idx]
                    .read()
                    .values()
                    .map(|e| e.list.raw_vecs.capacity())
                    .sum::<usize>()
            })
            .sum()
    }
}
