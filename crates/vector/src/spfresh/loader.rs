//! Flyweight posting-list loader and verified raw-vector rerank fetcher for SPFresh search.

#![forbid(unsafe_code)]

use std::{cell::RefCell, collections::VecDeque, sync::Arc};

use model::{IntHashMap, int_hash_map_with_capacity};

use super::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList};
use crate::{Error, Result};

/// Default upper bound on posting lists retained simultaneously by one [`PostingListLoader`].
pub const DEFAULT_MAX_CACHED_LISTS: usize = 256;
/// Default heap byte budget retained simultaneously by one [`PostingListLoader`] (64 MiB).
pub const DEFAULT_MAX_CACHED_BYTES: usize = 64 * 1024 * 1024;

struct BoundedPostingCache {
    entries: IntHashMap<PostingListId, (Arc<PostingList>, usize)>,
    order: VecDeque<PostingListId>,
    used_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl BoundedPostingCache {
    fn new(max_entries: usize, max_bytes: usize, prealloc: usize) -> Self {
        let hint = prealloc.min(max_entries).min(DEFAULT_MAX_CACHED_LISTS);
        Self {
            entries: int_hash_map_with_capacity(hint),
            order: VecDeque::with_capacity(hint),
            used_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn get(&self, list_id: PostingListId) -> Option<Arc<PostingList>> {
        self.entries.get(&list_id).map(|(list, _)| Arc::clone(list))
    }

    fn insert(&mut self, list_id: PostingListId, list: Arc<PostingList>) {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return;
        }
        let weight = list.estimated_heap_bytes();
        if let Some((_, prev_bytes)) = self.entries.remove(&list_id) {
            self.used_bytes = self.used_bytes.saturating_sub(prev_bytes);
            if let Some(pos) = self.order.iter().position(|&id| id == list_id) {
                self.order.remove(pos);
            }
        }
        if weight > self.max_bytes {
            return;
        }
        while self.entries.len() >= self.max_entries
            || self.used_bytes.saturating_add(weight) > self.max_bytes
        {
            let Some(evict_id) = self.order.pop_front() else {
                break;
            };
            if let Some((_, evict_bytes)) = self.entries.remove(&evict_id) {
                self.used_bytes = self.used_bytes.saturating_sub(evict_bytes);
            }
        }
        self.entries.insert(list_id, (list, weight));
        self.order.push_back(list_id);
        self.used_bytes = self.used_bytes.saturating_add(weight);
    }
}

/// Bounded flyweight cache for SPFresh [`PostingList`]s loaded during a single search or batch run.
///
/// Wraps an underlying `load_list` callback, memoizes loaded [`Arc<PostingList>`] entries within
/// strict entry-count and heap-byte budgets (`O(budget)` memory), and serves verified raw-vector
/// rerank extraction directly from cached (or reloaded-on-eviction) posting lists.
pub struct PostingListLoader<L> {
    dim: usize,
    load_list: RefCell<L>,
    cache: RefCell<BoundedPostingCache>,
}

impl<L> PostingListLoader<L>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    /// Creates a [`PostingListLoader`] with default entry and byte budgets for vectors of length `dim`.
    pub fn new(dim: usize, load_list: L) -> Self {
        Self::with_budget(
            dim,
            DEFAULT_MAX_CACHED_LISTS,
            DEFAULT_MAX_CACHED_BYTES,
            load_list,
        )
    }

    /// Creates a [`PostingListLoader`] bounded to at most `capacity.clamp(1, DEFAULT_MAX_CACHED_LISTS)`
    /// cached posting lists and [`DEFAULT_MAX_CACHED_BYTES`].
    pub fn with_capacity(dim: usize, capacity: usize, load_list: L) -> Self {
        let max_entries = capacity.clamp(1, DEFAULT_MAX_CACHED_LISTS);
        Self {
            dim,
            load_list: RefCell::new(load_list),
            cache: RefCell::new(BoundedPostingCache::new(
                max_entries,
                DEFAULT_MAX_CACHED_BYTES,
                max_entries,
            )),
        }
    }

    /// Creates a [`PostingListLoader`] with explicit entry-count and heap-byte budgets.
    pub fn with_budget(dim: usize, max_entries: usize, max_bytes: usize, load_list: L) -> Self {
        Self {
            dim,
            load_list: RefCell::new(load_list),
            cache: RefCell::new(BoundedPostingCache::new(max_entries, max_bytes, 0)),
        }
    }

    /// Number of posting lists currently retained in the bounded cache.
    pub fn cached_len(&self) -> usize {
        self.cache.borrow().entries.len()
    }

    /// Approximate heap bytes currently retained in the bounded cache.
    pub fn cached_bytes(&self) -> usize {
        self.cache.borrow().used_bytes
    }

    /// Loads `list_id` on cache miss and returns a shared [`Arc<PostingList>`] handle.
    pub fn load(&self, list_id: PostingListId) -> Result<Arc<PostingList>> {
        if let Some(cached) = self.cache.borrow().get(list_id) {
            return Ok(cached);
        }
        let list = (self.load_list.borrow_mut())(list_id)?;
        self.cache.borrow_mut().insert(list_id, Arc::clone(&list));
        Ok(list)
    }

    /// Extracts raw `f32` vectors for `targets` (`(list_id, slot, record_id)`) from cached
    /// posting lists (reloading on cache eviction), verifying that each `(list_id, slot)` still
    /// holds `record_id`.
    pub fn fetch_rerank(
        &self,
        targets: &[(PostingListId, usize, VectorRecordId)],
        out_f32: &mut [f32],
    ) -> Result<()> {
        let required = targets
            .len()
            .checked_mul(self.dim)
            .ok_or(Error::InvalidArgument(
                "rerank output buffer size overflow".into(),
            ))?;
        if out_f32.len() < required {
            return Err(Error::InvalidArgument(
                "rerank output buffer too small".into(),
            ));
        }
        for (idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
            let list = self.load(list_id)?;
            if list.record_ids.get(slot) != Some(&record_id) {
                return Err(Error::Corruption(
                    format!("rerank slot mismatch for list {list_id} slot {slot}").into(),
                ));
            }
            list.extract_raw_f32(slot, &mut out_f32[idx * self.dim..(idx + 1) * self.dim])?;
        }
        Ok(())
    }
}

/// Validates that a loaded [`PostingList`] matches the coarse [`CentroidDirectory`] configuration.
pub(crate) fn validate_posting_list(
    dir: &CentroidDirectory,
    list_id: PostingListId,
    list: &PostingList,
) -> Result<()> {
    if list.spec.dim != dir.config.dim
        || list.spec.metric != dir.config.metric
        || list.spec.quantizer_kind != dir.config.quantizer_kind
    {
        return Err(Error::Corruption(
            format!("posting list {list_id} configuration mismatch with directory").into(),
        ));
    }
    Ok(())
}

