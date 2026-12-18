//! Sharded bounded CLOCK directory/schema cache backed by [`model::cache::ShardedCache`].

use contracts::table::{PartitionDirectorySnapshot, TableId, TableSchema};
use model::{Result, cache::ShardedCache};
use parking_lot::Mutex;
use std::sync::Arc;

/// Default bounded capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;

/// Custom callback for refreshing a table's [`PartitionDirectorySnapshot`] on cache miss or
/// split-fence rejection ([`contracts::table::is_partition_moved_error`]).
pub type DirectoryFetcher = dyn Fn(TableId) -> Result<PartitionDirectorySnapshot> + Send + Sync;

/// Bounded sharded directory + schema cache maintaining atomic pairing between
/// `TableId -> Arc<TableSchema>` and `TableName -> TableId`.
pub(super) struct TableDirectoryCache {
    pub(super) directories: ShardedCache<TableId, Arc<PartitionDirectorySnapshot>>,
    pub(super) schemas: ShardedCache<TableId, Arc<TableSchema>>,
    schema_ids_by_name: ShardedCache<Arc<str>, TableId>,
    schema_write_lock: Mutex<()>,
}

impl TableDirectoryCache {
    pub(super) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            directories: ShardedCache::new(cap),
            schemas: ShardedCache::new(cap),
            schema_ids_by_name: ShardedCache::new(cap),
            schema_write_lock: Mutex::new(()),
        }
    }

    pub(super) fn get_schema_by_name(&self, name: &str) -> Option<Arc<TableSchema>> {
        let table_id = self.schema_ids_by_name.get(name)?;
        let schema = self.schemas.get(&table_id)?;
        (schema.name == name).then_some(schema)
    }

    pub(super) fn put_schema(&self, schema: Arc<TableSchema>) {
        let _guard = self.schema_write_lock.lock();
        if let Some(prev) = self.schemas.insert(schema.id, Arc::clone(&schema))
            && prev.name != schema.name
            && self.schema_ids_by_name.get(prev.name.as_str()) == Some(schema.id)
        {
            self.schema_ids_by_name.remove(prev.name.as_str());
        }
        if let Some(prev_id) = self
            .schema_ids_by_name
            .insert(Arc::from(schema.name.as_str()), schema.id)
            && prev_id != schema.id
        {
            // A re-created table reusing the same name receives a new TableId: purge the
            // superseded TableId's schema and directory so stale routing cannot survive.
            self.schemas.remove(&prev_id);
            self.directories.remove(&prev_id);
        }
    }

    pub(super) fn invalidate_schema(&self, table_id: TableId) {
        let _guard = self.schema_write_lock.lock();
        if let Some(removed) = self.schemas.remove(&table_id)
            && self.schema_ids_by_name.get(removed.name.as_str()) == Some(table_id)
        {
            self.schema_ids_by_name.remove(removed.name.as_str());
        }
    }

    pub(super) fn invalidate_by_name(&self, name: &str) {
        let _guard = self.schema_write_lock.lock();
        if let Some(table_id) = self.schema_ids_by_name.remove(name) {
            self.schemas.remove(&table_id);
            self.directories.remove(&table_id);
        }
    }

    pub(super) fn clear(&self) {
        let _guard = self.schema_write_lock.lock();
        self.directories.clear();
        self.schemas.clear();
        self.schema_ids_by_name.clear();
    }
}
