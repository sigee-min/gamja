use super::PersistentMap;
use crate::store::{StoredGenerationTable, TableSchemaPublication, TableSplitOp};
use contracts::table::{PartitionDirectorySnapshot, PlatformTableIdRecord, TableId, TableSchema};
use std::{collections::BTreeMap, sync::Arc};

/// Wait-free read projection of all quorum-committed table schemas.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TableCatalog {
    // Derived lookup only. The single persisted row remains keyed by policy.
    pub(in crate::store) rag_by_id: PersistentMap<TableId, Arc<str>>,
    pub(crate) rag_bindings: PersistentMap<Arc<str>, Arc<contracts::table::RagBinding>>,
    pub(in crate::store) tables: PersistentMap<Arc<str>, Arc<TableSchema>>,
    pub(in crate::store) table_ids: PersistentMap<TableId, Arc<str>>,
    /// Hidden staging/draining generation tables keyed by `TableId` (excluded from `list_tables`).
    pub(in crate::store) generation_tables: PersistentMap<TableId, Arc<StoredGenerationTable>>,
}

impl TableCatalog {
    pub(in crate::store) fn insert_binding(&mut self, row: contracts::table::RagBinding) {
        let key: Arc<str> = Arc::from(row.policy_id.as_str());
        for slot in row.slots() {
            self.rag_by_id.insert(slot.table_id, Arc::clone(&key));
        }
        self.rag_bindings.insert(key, Arc::new(row));
    }
}

/// Wait-free read projection of all quorum-committed table partition directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct PartitionDirectory {
    pub(in crate::store) partitions: PersistentMap<TableId, Arc<PartitionDirectorySnapshot>>,
}

/// Wait-free read projection of committed platform-table name -> `TableId` bindings (#889).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct PlatformTableIds {
    pub(in crate::store) by_name: PersistentMap<Arc<str>, Arc<PlatformTableIdRecord>>,
    pub(in crate::store) by_id: PersistentMap<TableId, Arc<str>>,
}

impl PlatformTableIds {
    pub(in crate::store) fn insert(&mut self, record: PlatformTableIdRecord) {
        let name: Arc<str> = Arc::from(record.name());
        self.by_id.insert(record.table_id(), Arc::clone(&name));
        self.by_name.insert(name, Arc::new(record));
    }
}

/// Table schemas, ID mappings, partition directories, in-flight split operations, and staged
/// schema publications awaiting primary fan-out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct CatalogSnapshot {
    pub(in crate::store) table_catalog: Arc<TableCatalog>,
    pub(in crate::store) partition_directory: Arc<PartitionDirectory>,
    pub(in crate::store) split_ops: PersistentMap<TableId, Arc<TableSplitOp>>,
    pub(in crate::store) pending_ddl:
        PersistentMap<TableId, Arc<crate::store::publication::Pending>>,
    pub(in crate::store) ddl_names: PersistentMap<Arc<str>, TableId>,
    pub(in crate::store) schema_publications: PersistentMap<TableId, Arc<TableSchemaPublication>>,
    pub(in crate::store) platform_table_ids: Arc<PlatformTableIds>,
}

/// Incremental table catalog, partition directory, split-op, and schema-publication mutations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct CatalogSnapshotDelta {
    pub(in crate::store) rag_bindings: BTreeMap<String, Option<contracts::table::RagBinding>>,
    pub(in crate::store) upsert_tables: Vec<TableSchema>,
    pub(in crate::store) delete_tables: Vec<(TableId, String)>,
    pub(in crate::store) upsert_generation_tables: Vec<StoredGenerationTable>,
    pub(in crate::store) delete_generation_tables: Vec<TableId>,
    pub(in crate::store) upsert_directories: Vec<PartitionDirectorySnapshot>,
    pub(in crate::store) delete_directories: Vec<TableId>,
    pub(in crate::store) upsert_split_ops: Vec<TableSplitOp>,
    pub(in crate::store) delete_split_ops: Vec<TableId>,
    pub(in crate::store) pending_ddl: BTreeMap<TableId, Option<crate::store::publication::Pending>>,
    pub(in crate::store) schema_publications: BTreeMap<TableId, Option<TableSchemaPublication>>,
    pub(in crate::store) upsert_platform_table_ids: Vec<PlatformTableIdRecord>,
}

impl CatalogSnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        // Later lifecycle deletes supersede earlier schema publications in a Raft batch.
        self.rag_bindings.extend(other.rag_bindings);
        self.upsert_generation_tables
            .retain(|g| !other.delete_generation_tables.contains(&g.schema.id));
        self.upsert_directories
            .retain(|d| !other.delete_directories.contains(&d.table_id));
        self.upsert_tables
            .retain(|schema| !other.delete_tables.iter().any(|(id, _)| *id == schema.id));
        self.upsert_tables.extend(other.upsert_tables);
        self.delete_tables.extend(other.delete_tables);
        self.upsert_generation_tables
            .extend(other.upsert_generation_tables);
        self.delete_generation_tables
            .extend(other.delete_generation_tables);
        self.upsert_directories.extend(other.upsert_directories);
        self.delete_directories.extend(other.delete_directories);
        self.upsert_split_ops.extend(other.upsert_split_ops);
        self.delete_split_ops.extend(other.delete_split_ops);
        self.pending_ddl.extend(other.pending_ddl);
        self.schema_publications.extend(other.schema_publications);
        self.upsert_platform_table_ids
            .extend(other.upsert_platform_table_ids);
    }
}

impl CatalogSnapshot {
    pub(in crate::store) fn apply_delta(&mut self, delta: CatalogSnapshotDelta) {
        if !delta.rag_bindings.is_empty()
            || !delta.delete_tables.is_empty()
            || !delta.upsert_tables.is_empty()
            || !delta.delete_generation_tables.is_empty()
            || !delta.upsert_generation_tables.is_empty()
        {
            let catalog = Arc::make_mut(&mut self.table_catalog);
            for (policy, row) in delta.rag_bindings {
                if let Some(old) = catalog.rag_bindings.remove(policy.as_str()) {
                    for slot in old.slots() {
                        catalog.rag_by_id.remove(&slot.table_id);
                    }
                }
                if let Some(row) = row {
                    catalog.insert_binding(row);
                }
            }
            for (table_id, name) in delta.delete_tables {
                catalog.tables.remove(name.as_str());
                catalog.table_ids.remove(&table_id);
            }
            for schema in delta.upsert_tables {
                let name: Arc<str> = Arc::from(schema.name.as_str());
                if let Some(prev) = catalog.tables.get(name.as_ref())
                    && prev.id != schema.id
                {
                    let prev_id = prev.id;
                    catalog.table_ids.remove(&prev_id);
                }
                catalog.table_ids.insert(schema.id, Arc::clone(&name));
                catalog.tables.insert(name, Arc::new(schema));
            }
            for table_id in delta.delete_generation_tables {
                catalog.generation_tables.remove(&table_id);
            }
            for gen_table in delta.upsert_generation_tables {
                catalog
                    .generation_tables
                    .insert(gen_table.schema.id, Arc::new(gen_table));
            }
        }
        if !delta.delete_directories.is_empty() || !delta.upsert_directories.is_empty() {
            let dirs = Arc::make_mut(&mut self.partition_directory);
            for table_id in delta.delete_directories {
                dirs.partitions.remove(&table_id);
            }
            for dir in delta.upsert_directories {
                dirs.partitions.insert(dir.table_id, Arc::new(dir));
            }
        }
        for table_id in delta.delete_split_ops {
            self.split_ops.remove(&table_id);
        }
        for op in delta.upsert_split_ops {
            self.split_ops.insert(op.table_id, Arc::new(op));
        }
        for (id, entry) in delta.pending_ddl {
            if let Some(old) = self.pending_ddl.remove(&id) {
                self.ddl_names.remove(old.image.plan.schema.name.as_str());
            }
            if let Some(work) = entry {
                self.ddl_names
                    .insert(Arc::from(work.image.plan.schema.name.as_str()), id);
                self.pending_ddl.insert(id, Arc::new(work));
            }
        }
        for (table_id, publication) in delta.schema_publications {
            match publication {
                Some(pub_rec) => {
                    self.schema_publications.insert(table_id, Arc::new(pub_rec));
                }
                None => {
                    self.schema_publications.remove(&table_id);
                }
            }
        }
        if !delta.upsert_platform_table_ids.is_empty() {
            let ids = Arc::make_mut(&mut self.platform_table_ids);
            for record in delta.upsert_platform_table_ids {
                ids.insert(record);
            }
        }
    }
}
