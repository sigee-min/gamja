//! Bounded sharded Super-Feature [`DeltaIndex`] for `Depth-1` delta dictionary lookup.
#![forbid(unsafe_code)]

use bytes::Bytes;
use contracts::slab::{BasePtr, ContentId, SlabRef};
use model::{cache::ShardedCache, cdc::Sketch};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, OnceLock},
};

const DEFAULT_SF_CACHE_CAPACITY: usize = 512;

/// Immutable base candidate stored in the bounded sharded Super-Feature [`DeltaIndex`]
/// with lazily prepared `EncoderDictionary` / `DecoderDictionary`.
pub struct DeltaBase {
    pub ptr: BasePtr,
    pub raw_bytes: Bytes,
    enc_dict: OnceLock<zstd::dict::EncoderDictionary<'static>>,
    dec_dict: OnceLock<zstd::dict::DecoderDictionary<'static>>,
}

impl fmt::Debug for DeltaBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeltaBase")
            .field("ptr", &self.ptr)
            .field("raw_len", &self.raw_bytes.len())
            .finish()
    }
}

impl DeltaBase {
    fn new(ptr: BasePtr, raw_bytes: Bytes) -> Self {
        Self {
            ptr,
            raw_bytes,
            enc_dict: OnceLock::new(),
            dec_dict: OnceLock::new(),
        }
    }

    pub fn encoder_dict(&self) -> &zstd::dict::EncoderDictionary<'static> {
        self.enc_dict
            .get_or_init(|| zstd::dict::EncoderDictionary::copy(&self.raw_bytes, 1))
    }

    pub fn decoder_dict(&self) -> &zstd::dict::DecoderDictionary<'static> {
        self.dec_dict
            .get_or_init(|| zstd::dict::DecoderDictionary::copy(&self.raw_bytes))
    }
}

#[derive(Default)]
struct SlabBaseKeys {
    features: Vec<(u8, u64)>,
    ids: Vec<ContentId>,
}

/// Bounded 16-shard [`ShardedCache`] indexing `(feature_group, super_feature)` -> immutable base,
/// plus `ContentId` lookup for zero-rebuild [`DeltaBase::decoder_dict`] reads.
pub struct DeltaIndex {
    cache: ShardedCache<(u8, u64), Arc<DeltaBase>>,
    by_id: ShardedCache<ContentId, Arc<DeltaBase>>,
    slab_keys: Mutex<HashMap<SlabRef, SlabBaseKeys>>,
}

impl Default for DeltaIndex {
    fn default() -> Self {
        Self::new(DEFAULT_SF_CACHE_CAPACITY)
    }
}

impl DeltaIndex {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(3);
        Self {
            cache: ShardedCache::new(cap),
            by_id: ShardedCache::new(cap),
            slab_keys: Mutex::new(HashMap::new()),
        }
    }

    /// Probe all 3 super-features for a matching immutable base candidate.
    pub fn probe(&self, sketch: Sketch) -> Option<Arc<DeltaBase>> {
        if sketch == Sketch::ZERO {
            return None;
        }
        for (idx, &sf) in sketch.as_array().iter().enumerate() {
            if let Some(hit) = self.cache.get(&(idx as u8, sf)) {
                return Some(hit);
            }
        }
        None
    }

    /// Look up a cached [`DeltaBase`] by [`ContentId`] to reuse its prepared `decoder_dict()`.
    pub fn get_base(&self, content_id: ContentId) -> Option<Arc<DeltaBase>> {
        self.by_id.get(&content_id)
    }

    /// Register a non-delta (`Raw | Zstd`) chunk into the Super-Feature index in `O(1)` (`C-8`).
    pub fn insert_base(&self, sketch: Sketch, ptr: BasePtr, raw_bytes: Bytes) {
        if sketch == Sketch::ZERO {
            return;
        }
        let entry = Arc::new(DeltaBase::new(ptr, raw_bytes));
        self.by_id.insert(ptr.content_id, Arc::clone(&entry));
        let arr = sketch.as_array();
        for (idx, &sf) in arr.iter().enumerate() {
            self.cache.insert((idx as u8, sf), Arc::clone(&entry));
        }
        let mut keys_guard = self.slab_keys.lock();
        let slab_entry = keys_guard.entry(ptr.slab_id).or_default();
        slab_entry.ids.push(ptr.content_id);
        for (idx, &sf) in arr.iter().enumerate() {
            slab_entry.features.push((idx as u8, sf));
        }
    }

    /// Evict stale base entries when a slab begins draining.
    pub fn invalidate_slab(&self, slab_id: SlabRef) {
        let removed = self.slab_keys.lock().remove(&slab_id);
        if let Some(keys) = removed {
            for id in keys.ids {
                if self
                    .by_id
                    .get(&id)
                    .is_some_and(|base| base.ptr.slab_id == slab_id)
                {
                    self.by_id.remove(&id);
                }
            }
            for key in keys.features {
                if self
                    .cache
                    .get(&key)
                    .is_some_and(|base| base.ptr.slab_id == slab_id)
                {
                    self.cache.remove(&key);
                }
            }
        }
    }
}
