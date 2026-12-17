//! Sharded bounded CLOCK (`RwLock<ClockCache>`) directory/schema cache (`CachePadded`).

use contracts::table::{PartitionDirectorySnapshot, TableId, TableSchema};
use model::{
    CachePadded, Result,
    cache::{ClockCache, ShardedCache},
};
use parking_lot::{Mutex, RwLock};
use std::sync::Arc;

/// Default bounded capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;

const TABLE_CACHE_SHARDS: usize = 16;

/// Custom callback for refreshing a table's [`PartitionDirectorySnapshot`] on cache miss or
/// split-fence rejection ([`contracts::table::is_partition_moved_error`]).
pub type DirectoryFetcher = dyn Fn(TableId) -> Result<PartitionDirectorySnapshot> + Send + Sync;

pub(super) struct ShardedBoundedLru<V> {
    total_capacity: usize,
    shards: [CachePadded<RwLock<ClockCache<TableId, V>>>; TABLE_CACHE_SHARDS],
}

impl<V> ShardedBoundedLru<V> {
    pub(super) fn new(total_capacity: usize) -> Self {
        let total_capacity = total_capacity.max(1);
        let shards = if total_capacity < TABLE_CACHE_SHARDS {
            std::array::from_fn(|idx| {
                let cap = if idx == 0 { total_capacity } else { 1 };
                CachePadded::new(RwLock::new(ClockCache::new(cap)))
            })
        } else {
            let base = total_capacity / TABLE_CACHE_SHARDS;
            let rem = total_capacity % TABLE_CACHE_SHARDS;
            std::array::from_fn(|idx| {
                let cap = base + usize::from(idx < rem);
                CachePadded::new(RwLock::new(ClockCache::new(cap)))
            })
        };
        Self {
            total_capacity,
            shards,
        }
    }

    #[inline]
    fn active_shards(&self) -> usize {
        if self.total_capacity < TABLE_CACHE_SHARDS {
            1
        } else {
            TABLE_CACHE_SHARDS
        }
    }

    #[inline]
    fn shard_index(&self, table_id: TableId) -> usize {
        if self.total_capacity < TABLE_CACHE_SHARDS {
            0
        } else {
            (table_id.0 as usize) & (TABLE_CACHE_SHARDS - 1)
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.shards[..self.active_shards()]
            .iter()
            .map(|shard| shard.read().capacity())
            .sum()
    }

    pub(super) fn len(&self) -> usize {
        self.shards[..self.active_shards()]
            .iter()
            .map(|shard| shard.read().len())
            .sum()
    }

    pub(super) fn get_cloned(&self, table_id: TableId) -> Option<V>
    where
        V: Clone,
    {
        self.shards[self.shard_index(table_id)]
            .read()
            .get(&table_id)
            .cloned()
    }

    pub(super) fn insert(&self, table_id: TableId, value: V) -> Option<V> {
        self.shards[self.shard_index(table_id)]
            .write()
            .insert(table_id, value)
    }

    pub(super) fn remove(&self, table_id: TableId) -> Option<V> {
        self.shards[self.shard_index(table_id)]
            .write()
            .remove(&table_id)
    }

    pub(super) fn clear(&self) {
        for shard in &self.shards[..self.active_shards()] {
            shard.write().clear();
        }
    }
}

/// Bounded sharded directory + schema cache maintaining atomic pairing between
/// `TableId -> Arc<TableSchema>` and `TableName -> TableId`.
pub(super) struct TableDirectoryCache {
    directories: ShardedBoundedLru<Arc<PartitionDirectorySnapshot>>,
    schemas: ShardedBoundedLru<Arc<TableSchema>>,
    schema_ids_by_name: ShardedCache<Arc<str>, TableId>,
    schema_write_lock: Mutex<()>,
}

impl TableDirectoryCache {
    pub(super) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            directories: ShardedBoundedLru::new(cap),
            schemas: ShardedBoundedLru::new(cap),
            schema_ids_by_name: ShardedCache::new(cap),
            schema_write_lock: Mutex::new(()),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.directories.capacity()
    }

    pub(super) fn directory_len(&self) -> usize {
        self.directories.len()
    }

    pub(super) fn schema_len(&self) -> usize {
        self.schemas.len()
    }

    pub(super) fn get_directory(
        &self,
        table_id: TableId,
    ) -> Option<Arc<PartitionDirectorySnapshot>> {
        self.directories.get_cloned(table_id)
    }

    pub(super) fn put_directory(&self, directory: PartitionDirectorySnapshot) {
        self.directories
            .insert(directory.table_id, Arc::new(directory));
    }

    pub(super) fn invalidate_directory(&self, table_id: TableId) {
        self.directories.remove(table_id);
    }

    pub(super) fn get_schema(&self, table_id: TableId) -> Option<Arc<TableSchema>> {
        self.schemas.get_cloned(table_id)
    }

    pub(super) fn get_schema_by_name(&self, name: &str) -> Option<Arc<TableSchema>> {
        let table_id = self.schema_ids_by_name.get(name)?;
        let schema = self.schemas.get_cloned(table_id)?;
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
            self.schemas.remove(prev_id);
            self.directories.remove(prev_id);
        }
    }

    pub(super) fn invalidate_schema(&self, table_id: TableId) {
        let _guard = self.schema_write_lock.lock();
        if let Some(removed) = self.schemas.remove(table_id)
            && self.schema_ids_by_name.get(removed.name.as_str()) == Some(table_id)
        {
            self.schema_ids_by_name.remove(removed.name.as_str());
        }
    }

    pub(super) fn invalidate_by_name(&self, name: &str) {
        let _guard = self.schema_write_lock.lock();
        if let Some(table_id) = self.schema_ids_by_name.remove(name) {
            self.schemas.remove(table_id);
            self.directories.remove(table_id);
        }
    }

    pub(super) fn invalidate_table(&self, table_id: TableId) {
        self.directories.remove(table_id);
        self.invalidate_schema(table_id);
    }

    pub(super) fn clear(&self) {
        let _guard = self.schema_write_lock.lock();
        self.directories.clear();
        self.schemas.clear();
        self.schema_ids_by_name.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::{
        AttributeType, KeyAttribute, KeySchema, PartitionId, PartitionRange, ProvisionedThroughput,
        ReplicaGroupId,
    };

    fn test_schema(id: u64, name: &str) -> Arc<TableSchema> {
        Arc::new(TableSchema {
            id: TableId(id),
            name: name.to_owned(),
            ownership: contracts::table::TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        })
    }

    fn test_dir(id: u64) -> PartitionDirectorySnapshot {
        PartitionDirectorySnapshot {
            table_id: TableId(id),
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(id),
                table_id: TableId(id),
                start_key: vec![],
                end_key: None,
                group_id: ReplicaGroupId([1; 16]),
                epoch: 1,
            }],
        }
    }

    #[test]
    fn sharded_bounded_lru_distributes_across_16_shards_and_enforces_total_cap() {
        let cache = ShardedBoundedLru::new(32);
        assert_eq!(cache.capacity(), 32);

        for id in 0..16u64 {
            cache.insert(TableId(id), id * 10);
        }
        assert_eq!(cache.len(), 16);
        for shard in &cache.shards {
            assert_eq!(shard.read().len(), 1);
        }

        // Insert 32 more entries (2 per shard), evicting the initial 16 entries.
        for id in 16..48u64 {
            cache.insert(TableId(id), id * 10);
        }
        assert_eq!(cache.len(), 32);
        for id in 0..16u64 {
            assert!(cache.get_cloned(TableId(id)).is_none());
        }
        for id in 16..48u64 {
            assert_eq!(cache.get_cloned(TableId(id)), Some(id * 10));
        }
    }

    #[test]
    fn table_directory_cache_pairs_name_and_id_and_handles_recreation_and_clear() {
        let cache = TableDirectoryCache::new(4);

        // Paired put + lookup by id and name.
        cache.put_schema(test_schema(10, "orders"));
        cache.put_directory(test_dir(10));
        assert_eq!(cache.schema_len(), 1);
        assert_eq!(cache.schema_ids_by_name.len(), 1);
        assert_eq!(cache.get_schema(TableId(10)).unwrap().name, "orders");
        assert_eq!(cache.get_schema_by_name("orders").unwrap().id, TableId(10));

        // Re-created table reusing the same name with a new TableId evicts old id & directory.
        cache.put_schema(test_schema(20, "orders"));
        assert_eq!(cache.schema_len(), 1);
        assert_eq!(cache.schema_ids_by_name.len(), 1);
        assert!(cache.get_schema(TableId(10)).is_none());
        assert!(cache.get_directory(TableId(10)).is_none());
        assert_eq!(cache.get_schema(TableId(20)).unwrap().name, "orders");
        assert_eq!(cache.get_schema_by_name("orders").unwrap().id, TableId(20));

        // invalidate_schema removes both id and name entries.
        cache.invalidate_schema(TableId(20));
        assert_eq!((cache.schema_len(), cache.schema_ids_by_name.len()), (0, 0));
        assert!(cache.get_schema_by_name("orders").is_none());

        // invalidate_by_name removes name, schema, and directory entries.
        cache.put_schema(test_schema(30, "users"));
        cache.put_directory(test_dir(30));
        cache.invalidate_by_name("users");
        assert_eq!(
            (
                cache.schema_len(),
                cache.schema_ids_by_name.len(),
                cache.directory_len()
            ),
            (0, 0, 0)
        );

        // clear wipes all maps atomically.
        cache.put_schema(test_schema(40, "alpha"));
        cache.put_directory(test_dir(40));
        cache.clear();
        assert_eq!(
            (
                cache.schema_len(),
                cache.schema_ids_by_name.len(),
                cache.directory_len()
            ),
            (0, 0, 0)
        );
    }
}
