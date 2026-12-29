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

pub(super) type Publisher =
    dyn Fn(&[crate::KvGuard<'_>], &[crate::KvOp<'_>]) -> Result<bool> + Send + Sync;
pub struct Database {
    pub(super) publisher: Option<Arc<Publisher>>,
    pub(super) store: Arc<crate::Store>,
    pub(super) namespace: Vec<u8>,
    #[allow(clippy::disallowed_types)]
    pub(super) exclusive_lock: Arc<std::sync::RwLock<()>>,
    #[allow(clippy::disallowed_types)]
    pub(super) write_shards: Arc<[CachePadded<std::sync::Mutex<()>>; WRITE_SHARDS]>,
    pub(super) table_paths: TablePathCache,
}

impl Database {
    /// Formatting installs empty table registries. Their row counts belong to the incoming cut.
    pub(crate) fn empty_registry(key: &[u8], local: &[u8], incoming: &[u8]) -> Result<bool> {
        use model::binary::{BinaryReader, Endian, Magic};
        let Some(rest) = key.strip_prefix(Magic::KvNamespace.as_bytes()) else {
            return Ok(false);
        };
        let mut reader = BinaryReader::new(rest, "table registry");
        let namespace = reader.read_bytes_u16(encoding::MAX_NAME, "namespace", Endian::Big)?;
        if reader.read_u8()? != 0 {
            return Ok(false);
        }
        let table = reader.read_str_u16(encoding::MAX_NAME, "table name", Endian::Big)?;
        reader.finish()?;
        if namespace.is_empty() || table.is_empty() {
            return Ok(false);
        }
        let mut schema = encoding::Registry::decode(incoming)?;
        schema.rows = 0;
        Ok(schema.encode()? == local)
    }

    pub fn has_publisher(&self) -> bool {
        self.publisher.is_some()
    }

    pub fn set_publisher(
        &mut self,
        publish: impl Fn(&[crate::KvGuard<'_>], &[crate::KvOp<'_>]) -> Result<bool>
        + Send
        + Sync
        + 'static,
    ) {
        self.publisher = Some(Arc::new(publish));
    }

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
            publisher: None,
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
