use contracts::containers::{BucketInstance, Container, Kind};
use model::{DatasetId, ShardedCache, ShardedTtlClockCache};
use std::time::Duration;

const MAX_RESOLUTION_CACHE_ENTRIES: usize = 4096;
const RESOLUTION_CACHE_SHARDS: usize = 16;

struct KindPair<T> {
    buckets: T,
    shares: T,
}

impl<T> KindPair<T> {
    fn by_kind(&self, kind: Kind) -> &T {
        match kind {
            Kind::Bucket => &self.buckets,
            Kind::Share => &self.shares,
        }
    }
}

pub(super) struct ResolutionCache {
    entries: KindPair<ShardedTtlClockCache<String, BucketInstance>>,
    known_datasets: KindPair<ShardedCache<String, DatasetId>>,
}

impl ResolutionCache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            entries: KindPair {
                buckets: ShardedTtlClockCache::with_shards(
                    MAX_RESOLUTION_CACHE_ENTRIES,
                    RESOLUTION_CACHE_SHARDS,
                    ttl,
                ),
                shares: ShardedTtlClockCache::with_shards(
                    MAX_RESOLUTION_CACHE_ENTRIES,
                    RESOLUTION_CACHE_SHARDS,
                    ttl,
                ),
            },
            known_datasets: KindPair {
                buckets: ShardedCache::with_shards(
                    MAX_RESOLUTION_CACHE_ENTRIES,
                    RESOLUTION_CACHE_SHARDS,
                ),
                shares: ShardedCache::with_shards(
                    MAX_RESOLUTION_CACHE_ENTRIES,
                    RESOLUTION_CACHE_SHARDS,
                ),
            },
        }
    }

    pub(super) fn get(&self, kind: Kind, name: &str) -> Option<BucketInstance> {
        self.entries.by_kind(kind).get(name)
    }

    pub(super) fn insert(&self, kind: Kind, name: &str, dataset: BucketInstance) {
        self.entries.by_kind(kind).insert(name.to_owned(), dataset);
        self.known_datasets
            .by_kind(kind)
            .insert(name.to_owned(), dataset.dataset);
    }

    pub(super) fn invalidate(&self, kind: Kind, name: &str) -> Option<DatasetId> {
        let from_entry = self.entries.by_kind(kind).remove(name);
        let from_known = self.known_datasets.by_kind(kind).remove(name);
        from_known.or(from_entry.map(|i| i.dataset))
    }

    pub(super) fn record_containers(&self, kind: Kind, containers: &[Container]) {
        let known = self.known_datasets.by_kind(kind);
        for c in containers {
            known.insert(c.name.clone(), DatasetId(c.dataset));
        }
    }

    pub(super) fn clear(&self) {
        self.entries.buckets.clear();
        self.entries.shares.clear();
        self.known_datasets.buckets.clear();
        self.known_datasets.shares.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, thread};

    #[test]
    fn resolution_cache_shards_across_all_16_buckets_and_enforces_capacity() {
        let cache = ResolutionCache::new(Duration::from_secs(30));
        let per_shard = MAX_RESOLUTION_CACHE_ENTRIES / RESOLUTION_CACHE_SHARDS;
        assert_eq!(cache.entries.buckets.shard_count(), RESOLUTION_CACHE_SHARDS);

        // Exceed total cap (4096) with live unexpired entries and verify per-shard and total bounds.
        for i in 0..5000u64 {
            cache.insert(
                Kind::Bucket,
                &format!("live-{i}"),
                BucketInstance {
                    dataset: DatasetId(i + 1),
                    revision: 1,
                    owner_generation: 0,
                },
            );
        }
        for shard_idx in 0..RESOLUTION_CACHE_SHARDS {
            assert!(cache.entries.buckets.shard_len(shard_idx).unwrap() <= per_shard);
            assert!(cache.known_datasets.buckets.shard_len(shard_idx).unwrap() <= per_shard);
        }
        assert!(cache.entries.buckets.len() <= MAX_RESOLUTION_CACHE_ENTRIES);
        assert!(cache.known_datasets.buckets.len() <= MAX_RESOLUTION_CACHE_ENTRIES);

        let containers: Vec<Container> = (0..64u64)
            .map(|i| Container {
                kind: Kind::Share,
                name: format!("share-{i}"),
                id: format!("id-{i}"),
                dataset: 10_000 + i,
                revision: 1,
                slot: i as u32,
                read_only: false,
                creation_token: None,
            })
            .collect();
        cache.record_containers(Kind::Share, &containers);
        assert_eq!(
            cache.invalidate(Kind::Share, "share-17"),
            Some(DatasetId(10_017))
        );
        assert_eq!(cache.invalidate(Kind::Share, "share-17"), None);
    }

    #[test]
    fn resolution_cache_concurrent_reads_writes_and_invalidations() {
        let cache = Arc::new(ResolutionCache::new(Duration::from_secs(10)));
        thread::scope(|scope| {
            for t in 0..8u64 {
                let c = Arc::clone(&cache);
                scope.spawn(move || {
                    for i in 0..128u64 {
                        let name = format!("tenant-{t}-bucket-{i}");
                        c.insert(
                            Kind::Bucket,
                            &name,
                            BucketInstance {
                                dataset: DatasetId(t * 1000 + i + 1),
                                revision: 1,
                                owner_generation: 0,
                            },
                        );
                        let _ = c.get(Kind::Bucket, &name);
                        if i % 4 == 0 {
                            assert_eq!(
                                c.invalidate(Kind::Bucket, &name),
                                Some(DatasetId(t * 1000 + i + 1))
                            );
                            assert!(c.get(Kind::Bucket, &name).is_none());
                        }
                    }
                });
            }
        });
    }
}
