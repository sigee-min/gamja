//! Per-index CLOCK for hot posting lists and sparse buckets. Load outside the locks.

use model::{CachePadded, ClockCache};
use parking_lot::RwLock;

const SHARDS: usize = 16;

type Shard<V> = CachePadded<RwLock<ClockCache<u32, V>>>;

pub(super) struct HotCache<V> {
    shards: Box<[Shard<V>]>,
}

impl<V: Clone> HotCache<V> {
    pub(super) fn new(capacity: usize, initial: usize) -> Self {
        // ClockCache clamps to one. No shards means no retention.
        let count = if capacity >= SHARDS { SHARDS } else { 1 };
        let hint = initial.div_ceil(count);
        let shards = (0..count.min(capacity))
            .map(|i| {
                let budget = capacity / count + usize::from(i < capacity % count);
                CachePadded::new(RwLock::new(ClockCache::with_capacity_hint(budget, hint)))
            })
            .collect();
        Self {
            shards,
        }
    }

    fn index(&self, id: u32) -> usize {
        let mixed = id ^ (id >> 8) ^ (id >> 16);
        mixed as usize & self.shards.len().saturating_sub(1)
    }

    pub(super) fn get(&self, id: u32) -> Option<V> {
        self.shards.get(self.index(id))?.read().get(&id).cloned()
    }

    pub(super) fn insert_if_absent(&self, id: u32, value: V) -> V {
        let Some(shard) = self.shards.get(self.index(id)) else {
            return value;
        };
        Self::fill(&mut shard.write(), id, value.clone(), true).unwrap_or(value)
    }

    fn fill(cache: &mut ClockCache<u32, V>, id: u32, value: V, demand: bool) -> Option<V> {
        // A competing demand load counts as a hit. Prefetch must not heat a resident.
        let resident = if demand {
            cache.get(&id)
        } else {
            cache.peek(&id)
        };
        if let Some(existing) = resident {
            return demand.then(|| existing.clone());
        }
        cache.insert(id, value);
        None
    }

    pub(super) fn insert_missing_batch(&self, mut entries: Vec<(u32, V)>) {
        if self.shards.is_empty() {
            return;
        }
        entries.sort_unstable_by_key(|(id, _)| self.index(*id));
        let mut entries = entries.into_iter().peekable();
        while let Some(&(id, _)) = entries.peek() {
            let index = self.index(id);
            let mut cache = self.shards[index].write();
            while let Some((id, value)) = entries.next_if(|(id, _)| self.index(*id) == index) {
                Self::fill(&mut cache, id, value, false);
            }
        }
    }
}

