//! Per-index CLOCK for hot posting lists and sparse buckets. Load outside the locks.

use model::{CachePadded, ClockCache};
use parking_lot::RwLock;

const SHARDS: usize = 16;

type Shard<V> = CachePadded<RwLock<ClockCache<u32, V>>>;

pub(super) struct HotCache<V> {
    shards: Box<[Shard<V>]>,
    #[cfg(test)]
    batch_locks: std::sync::atomic::AtomicUsize,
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
            #[cfg(test)]
            batch_locks: Default::default(),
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
            #[cfg(test)]
            self.batch_locks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            while let Some((id, value)) = entries.next_if(|(id, _)| self.index(*id) == index) {
                Self::fill(&mut cache, id, value, false);
            }
        }
    }
}

#[cfg(test)]
impl<V> HotCache<V> {
    pub(super) fn len(&self) -> usize {
        self.shards.iter().map(|s| s.read().len()).sum()
    }

    pub(super) fn clear(&self) {
        for shard in &self.shards {
            shard.write().clear();
        }
    }

    pub(super) fn bytes(&self, size: impl Fn(&V) -> usize) -> usize {
        self.shards
            .iter()
            .map(|s| s.read().values().map(&size).sum::<usize>())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn exact_shard_budgets_and_mixed_ids() {
        for budget in [0, 1, 15, 16, 17, 1024] {
            let cache = HotCache::new(budget, usize::MAX);
            let count = match budget {
                0 => 0,
                1..=15 => 1,
                _ => 16,
            };
            assert_eq!(cache.shards.len(), count);
            cache.insert_missing_batch((0..2048).map(|id| (id, id)).collect());
            assert_eq!(cache.len(), budget);
            assert_eq!(
                cache.batch_locks.load(std::sync::atomic::Ordering::Relaxed),
                count
            );
            for (i, shard) in cache.shards.iter().enumerate() {
                assert_eq!(std::mem::align_of_val(shard), model::CACHE_LINE_ALIGN);
                let expected = budget / count + usize::from(i < budget % count);
                assert_eq!(shard.read().capacity(), expected);
                assert_eq!(shard.read().len(), expected);
            }
            if count == 16 {
                assert_eq!(cache.index(0x01_02_04), 7);
                cache.insert_missing_batch(vec![(0, 0), (1, 1), (16, 16), (17, 17)]);
                assert_eq!(
                    cache.batch_locks.load(std::sync::atomic::Ordering::Relaxed),
                    count + 2
                );
            }
        }
    }

    #[test]
    fn duplicate_prefetch_neither_replaces_nor_heats_a_resident() {
        let cache = HotCache::new(2, 0);
        let first = Arc::new(1);
        cache.insert_if_absent(0, first.clone());
        cache.insert_if_absent(1, Arc::new(2));
        cache.insert_missing_batch(vec![(0, Arc::new(3))]);
        assert!(Arc::ptr_eq(
            cache.shards[0].read().peek(&0).unwrap(),
            &first
        ));
        cache.insert_if_absent(2, Arc::new(4));
        assert!(cache.get(0).is_none());
        assert!(cache.get(1).is_some());
    }

    #[test]
    fn simultaneous_loads_return_one_resident_per_index() {
        let cache = HotCache::new(17, 0);
        let other = HotCache::new(17, 0);
        let barrier = Barrier::new(4);
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|i| {
                    let (cache, barrier) = (&cache, &barrier);
                    scope.spawn(move || {
                        let candidate = Arc::new(i);
                        barrier.wait();
                        cache.insert_if_absent(1, candidate)
                    })
                })
                .collect();
            for thread in threads {
                let result = thread.join().unwrap();
                assert!(Arc::ptr_eq(&result, &cache.get(1).unwrap()));
            }
        });
        assert_eq!(cache.len(), 1);
        assert!(other.get(1).is_none());
        let independent = other.insert_if_absent(1, Arc::new(5));
        assert!(!Arc::ptr_eq(&independent, &cache.get(1).unwrap()));
    }
}
