//! TTL-bounded container-list and export-info caches backed by [`model::TtlCache`],
//! plus cache-backed share opening and stale-entry retry logic.

use super::{RemoteFilesStorage, io::SingleShareAdapter, policy::RemoteFilesPolicy};
use contracts::{
    containers::{Container, Directory as CatalogDirectory, Kind as ContainerKind},
    files::{FilesExportInfo, FilesPort},
};
use model::{DatasetId, Error, Result, TtlCache};
use parking_lot::{Condvar, Mutex, RwLock};
use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, OnceLock},
    time::Duration,
};

/// Default TTL for cached catalog container lists.
pub const SHARE_CACHE_TTL: Duration = Duration::from_secs(3);
const EXPORT_INFO_CACHE_CAP: usize = 1024;
const EXPORT_INFO_CACHE_TTL: Duration = Duration::from_secs(3600);

type Flight<V> = Arc<OnceLock<Result<V>>>;

/// In-flight slots and TTL entries share a publication boundary. Removing a slot
/// detaches its whole generation, including callers already waiting for its result.
struct MetadataCache<K, V> {
    values: RwLock<TtlCache<K, V>>,
    flights: Mutex<HashMap<K, Flight<V>>>,
    slot_available: Condvar,
    capacity: usize,
}

impl<K: Copy + Eq + Hash, V: Clone> MetadataCache<K, V> {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            values: RwLock::new(TtlCache::new(capacity, ttl)),
            flights: Mutex::new(HashMap::new()),
            slot_available: Condvar::new(),
            capacity,
        }
    }

    fn get_or_load(&self, key: K, load: impl FnOnce() -> Result<V>) -> Result<(V, bool)> {
        if let Some(value) = self.values.read().get(&key).cloned() {
            return Ok((value, true));
        }
        let flight = {
            let mut flights = self.flights.lock();
            loop {
                if let Some(value) = self.values.read().get(&key).cloned() {
                    return Ok((value, true));
                }
                if let Some(flight) = flights.get(&key) {
                    break Arc::clone(flight);
                }
                if flights.len() < self.capacity {
                    let flight = Arc::new(OnceLock::new());
                    flights.insert(key, Arc::clone(&flight));
                    break flight;
                }
                self.slot_available.wait(&mut flights);
            }
        };
        let result = flight.get_or_init(|| {
            let mut guard = FlightGuard {
                cache: self,
                key,
                flight: &flight,
                publish: None,
            };
            let result = load();
            guard.publish = result.as_ref().ok().cloned();
            result
        });
        result
            .as_ref()
            .map(|value| (value.clone(), false))
            .map_err(Error::duplicate)
    }

    fn remove(&self, key: K) {
        let mut flights = self.flights.lock();
        flights.remove(&key);
        self.values.write().remove(&key);
        self.slot_available.notify_all();
    }

}

struct FlightGuard<'a, K: Copy + Eq + Hash, V> {
    cache: &'a MetadataCache<K, V>,
    key: K,
    flight: &'a Flight<V>,
    publish: Option<V>,
}

impl<K: Copy + Eq + Hash, V> Drop for FlightGuard<'_, K, V> {
    fn drop(&mut self) {
        let mut flights = self.cache.flights.lock();
        if flights
            .get(&self.key)
            .is_some_and(|f| Arc::ptr_eq(f, self.flight))
        {
            if let Some(value) = self.publish.take() {
                self.cache.values.write().insert(self.key, value);
            }
            flights.remove(&self.key);
            self.cache.slot_available.notify_all();
        }
    }
}

/// TTL cache for catalog container lists backed by [`TtlCache`].
pub struct ContainerListCache {
    kind: ContainerKind,
    inner: MetadataCache<(), Arc<[Container]>>,
}

impl ContainerListCache {
    // The share-list API historically disables warm hits for TTLs under 1 ms.
    fn effective_ttl(ttl: Duration) -> Duration {
        if ttl.as_millis() == 0 {
            Duration::ZERO
        } else {
            ttl
        }
    }

    pub fn new(kind: ContainerKind, ttl: Duration) -> Self {
        Self {
            kind,
            inner: MetadataCache::new(1, Self::effective_ttl(ttl)),
        }
    }

    /// Returns `(containers, from_cache)` using a shared read lock on warm hits.
    pub fn get_or_load(&self, catalog: &dyn CatalogDirectory) -> Result<(Arc<[Container]>, bool)> {
        self.inner
            .get_or_load((), || Ok(catalog.containers(self.kind)?.into()))
    }

    /// Invalidate both the warm entry and its in-flight generation.
    pub fn invalidate(&self) {
        self.inner.remove(());
    }

    /// Invalidates and immediately reloads the container list from `catalog`.
    pub fn refresh(&self, catalog: &dyn CatalogDirectory) -> Result<Arc<[Container]>> {
        self.invalidate();
        let (items, _) = self.get_or_load(catalog)?;
        Ok(items)
    }

    /// Updates the cache TTL dynamically (for example in tests or runtime tuning).
    pub fn set_ttl(&self, ttl: Duration) {
        self.inner.values.write().set_ttl(Self::effective_ttl(ttl));
    }
}

pub(super) struct ExportInfoCache {
    inner: MetadataCache<DatasetId, FilesExportInfo>,
}

impl ExportInfoCache {

    pub(super) fn new() -> Self {
        Self {
            inner: MetadataCache::new(EXPORT_INFO_CACHE_CAP, EXPORT_INFO_CACHE_TTL),
        }
    }

    pub(super) fn get_or_load(
        &self,
        dataset: DatasetId,
        files: &Arc<dyn FilesPort>,
    ) -> Result<FilesExportInfo> {
        self.inner
            .get_or_load(dataset, || Ok(files.export_info()?))
            .map(|(info, _)| info)
    }

    pub(super) fn remove(&self, dataset: DatasetId) {
        self.inner.remove(dataset);
    }
}

pub(super) struct EnteredShare {
    pub(super) container: Container,
    pub(super) shares: Arc<[Container]>,
    pub(super) lease: Box<dyn Send + Sync>,
    pub(super) from_cache: bool,
}

pub(super) struct OpenedShare {
    pub(super) container: Container,
    pub(super) shares: Arc<[Container]>,
    pub(super) _lease: Box<dyn Send + Sync>,
    pub(super) adapter: SingleShareAdapter,
}

impl<P: RemoteFilesPolicy> RemoteFilesStorage<P> {
    /// Invalidates the cached share list so the next lookup refreshes from the catalog.
    pub fn invalidate_cache(&self) {
        self.shares_cache.invalidate();
    }

    /// Updates the share-list cache TTL.
    pub fn set_cache_ttl(&self, ttl: Duration) {
        self.shares_cache.set_ttl(ttl);
    }

    pub(super) fn refresh_shares(&self) -> Result<Arc<[Container]>> {
        self.shares_cache.refresh(self.catalog.as_ref())
    }

    fn lookup_share(&self, share: &str) -> Result<(Container, Arc<[Container]>, bool)> {
        let (shares, from_cache) = self.shares_cache.get_or_load(self.catalog.as_ref())?;
        if let Some(found) = shares
            .iter()
            .find(|c| c.id == share || c.name == share)
            .cloned()
        {
            return Ok((found, shares, from_cache));
        }
        if from_cache {
            let fresh = self.refresh_shares()?;
            if let Some(found) = fresh
                .iter()
                .find(|c| c.id == share || c.name == share)
                .cloned()
            {
                return Ok((found, fresh, false));
            }
        }
        Err(Error::NotFound)
    }

    pub(super) fn enter_share(&self, share: &str) -> Result<EnteredShare> {
        let (container, shares, from_cache) = self.lookup_share(share)?;
        match self.catalog.enter(DatasetId(container.dataset)) {
            Ok(lease) => Ok(EnteredShare {
                container,
                shares,
                lease,
                from_cache,
            }),
            Err(Error::NotFound | Error::Conflict(_)) if from_cache => {
                self.shares_cache.invalidate();
                let (fresh, fresh_shares, _) = self.lookup_share(share)?;
                let lease = self.catalog.enter(DatasetId(fresh.dataset))?;
                Ok(EnteredShare {
                    container: fresh,
                    shares: fresh_shares,
                    lease,
                    from_cache: false,
                })
            }
            Err(err) => Err(err),
        }
    }

    fn build_opened_share(
        &self,
        entered: EnteredShare,
        files: Arc<dyn FilesPort>,
        info: FilesExportInfo,
    ) -> OpenedShare {
        let read_only = self.policy.is_share_read_only(&entered.container);
        OpenedShare {
            container: entered.container,
            shares: entered.shares,
            _lease: entered.lease,
            adapter: SingleShareAdapter {
                files,
                root: info.root,
                read_only,
            },
        }
    }

    fn open_share_adapter(&self, share: &str) -> Result<OpenedShare> {
        let entered = self.enter_share(share)?;
        let dataset = DatasetId(entered.container.dataset);
        let files = (self.open_files)(dataset);
        match self.export_info_cache.get_or_load(dataset, &files) {
            Ok(info) => Ok(self.build_opened_share(entered, files, info)),
            Err(Error::NotFound | Error::Conflict(_)) if entered.from_cache => {
                drop(entered.lease);
                self.export_info_cache.remove(dataset);
                self.shares_cache.invalidate();
                let fresh = self.enter_share(share)?;
                let fresh_dataset = DatasetId(fresh.container.dataset);
                let fresh_files = (self.open_files)(fresh_dataset);
                let info = self
                    .export_info_cache
                    .get_or_load(fresh_dataset, &fresh_files)?;
                Ok(self.build_opened_share(fresh, fresh_files, info))
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn with_share<T>(
        &self,
        share: &str,
        run: impl FnOnce(&SingleShareAdapter, &Container, &[Container]) -> Result<T>,
    ) -> Result<T> {
        let opened = self.open_share_adapter(share)?;
        let result = run(&opened.adapter, &opened.container, &opened.shares);
        if matches!(result, Err(Error::Conflict(_))) {
            self.shares_cache.invalidate();
        }
        result
    }

    pub(super) fn check_writable_path(
        &self,
        current: &Container,
        all_shares: &[Container],
        path: &str,
    ) -> Result<()> {
        self.policy
            .check_writable_path(current, all_shares, path, &|| self.refresh_shares())
    }
}
