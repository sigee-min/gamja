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

