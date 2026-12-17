use super::{Result, encoding};
use model::{CachePadded, cache::ShardedCache};
use std::sync::Arc;

pub(super) const WRITE_SHARDS: usize = 64;
const TABLE_PATH_CACHE_CAPACITY: usize = 1024;

pub(super) struct TablePaths {
    pub(super) registry_key: Arc<Vec<u8>>,
    pub(super) prefix: Arc<Vec<u8>>,
    pub(super) delta_prefix: Arc<Vec<u8>>,
}

pub(super) type TablePathCache = Arc<ShardedCache<String, Arc<TablePaths>>>;

impl TablePaths {
    fn derive(namespace: &[u8], name: &str) -> Result<Self> {
        Ok(Self {
            registry_key: Arc::new(encoding::table_prefix(namespace, name, true)?),
            prefix: Arc::new(encoding::table_prefix(namespace, name, false)?),
            delta_prefix: Arc::new(encoding::table_delta_prefix(namespace, name)?),
        })
    }

    pub(super) fn resolve(
        cache: Option<&TablePathCache>,
        namespace: &[u8],
        name: &str,
    ) -> Result<Arc<TablePaths>> {
        match cache {
            Some(cache) => {
                cache.get_or_try_insert_with(name, || Self::derive(namespace, name).map(Arc::new))
            }
            None => Self::derive(namespace, name).map(Arc::new),
        }
    }
}

pub struct Database {
    pub(super) store: Arc<crate::Store>,
    pub(super) namespace: Vec<u8>,
    #[allow(clippy::disallowed_types)]
    pub(super) exclusive_lock: Arc<std::sync::RwLock<()>>,
    #[allow(clippy::disallowed_types)]
    pub(super) write_shards: Arc<[CachePadded<std::sync::Mutex<()>>; WRITE_SHARDS]>,
    pub(super) table_paths: TablePathCache,
}

impl Database {
    /// Byte prefix shared by the table registry and all rows of a native namespace.
    pub fn native_namespace_prefix(namespace: &[u8]) -> Result<Vec<u8>> {
        encoding::namespace(namespace)
    }

    pub fn raw_store(&self) -> Arc<crate::Store> {
        self.store.clone()
    }

    pub fn raw(store: Arc<crate::Store>, namespace: &[u8]) -> Result<Self> {
        Ok(Self {
            store,
            namespace: encoding::namespace(namespace)?,
            #[allow(clippy::disallowed_types)]
            exclusive_lock: Arc::new(std::sync::RwLock::new(())),
            #[allow(clippy::disallowed_types)]
            write_shards: Arc::new(std::array::from_fn(|_| {
                CachePadded::new(std::sync::Mutex::new(()))
            })),
            table_paths: Arc::new(ShardedCache::new(TABLE_PATH_CACHE_CAPACITY)),
        })
    }
}
