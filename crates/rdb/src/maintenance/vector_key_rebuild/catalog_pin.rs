//! Pinned catalog snapshot, catalog lookups, and durable export/import.

mod codec;

use super::{ExitCode, MaintenanceError};
use crate::catalog::{
    DatabaseMeta, IndexMeta, RdbCatalog, RoleMeta, SchemaMeta, SnapshotMeta, TableMeta,
};
use contracts::rdb::RdbError;
use model::fs::read_bounded;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// Complete immutable catalog view pinned before an offline inventory/rebuild/verify run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPin {
    pub cluster_id: String,
    pub schema_epoch: u64,
    pub databases: Vec<DatabaseMeta>,
    pub schemas: Vec<SchemaMeta>,
    pub tables: Vec<TableMeta>,
    pub indexes: Vec<IndexMeta>,
    pub roles: Vec<RoleMeta>,
    pub snapshots: Vec<SnapshotMeta>,
}

impl CatalogPin {
    /// Capture a consistent pinned catalog snapshot from `catalog`, rejecting concurrent
    /// `schema_epoch` advancement during capture.
    pub fn capture(catalog: &RdbCatalog, cluster_id: &str) -> Result<Self, MaintenanceError> {
        let unsafe_err = |e: RdbError| MaintenanceError::new(ExitCode::SourceUnsafe, e.message);
        let epoch_before = catalog.live_cluster_epoch(cluster_id).map_err(unsafe_err)?;
        let mut databases = catalog.list_databases(cluster_id).map_err(unsafe_err)?;
        databases.sort_by_key(|d| d.db_id);

        let mut schemas = Vec::new();
        let mut tables = Vec::new();
        let mut indexes = Vec::new();
        let mut snapshots = Vec::new();
        for db in &databases {
            schemas.extend(catalog.list_schemas(db.db_id).map_err(unsafe_err)?);
            tables.extend(catalog.list_tables(db.db_id).map_err(unsafe_err)?);
            indexes.extend(catalog.list_indexes(db.db_id).map_err(unsafe_err)?);
            snapshots.extend(catalog.list_snapshots(db.db_id).map_err(unsafe_err)?);
        }
        let mut roles = catalog.list_roles(cluster_id).map_err(unsafe_err)?;
        schemas.sort_by_key(|s| (s.db_id, s.schema_oid));
        tables.sort_by_key(|t| (t.db_id, t.table_oid));
        indexes.sort_by_key(|i| (i.db_id, i.index_oid));
        roles.sort_by_key(|r| r.role_oid);
        snapshots.sort_by(|a, b| (a.db_id, &a.snapshot_id).cmp(&(b.db_id, &b.snapshot_id)));

        let epoch_after = catalog.live_cluster_epoch(cluster_id).map_err(unsafe_err)?;
        if epoch_before != epoch_after {
            return Err(MaintenanceError::new(
                ExitCode::SourceUnsafe,
                format!(
                    "catalog schema_epoch changed during pin capture ({epoch_before} -> {epoch_after})"
                ),
            ));
        }

        Ok(Self {
            cluster_id: cluster_id.to_owned(),
            schema_epoch: epoch_after,
            databases,
            schemas,
            tables,
            indexes,
            roles,
            snapshots,
        })
    }

    /// Re-check the live catalog epoch against this pin to catch concurrent DDL writes.
    pub fn check_epoch(&self, catalog: &RdbCatalog) -> Result<(), MaintenanceError> {
        let live = catalog
            .live_cluster_epoch(&self.cluster_id)
            .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.message))?;
        if live != self.schema_epoch {
            return Err(MaintenanceError::new(
                ExitCode::StaleInventory,
                format!(
                    "catalog schema_epoch drifted (pinned {}, live {live})",
                    self.schema_epoch
                ),
            ));
        }
        Ok(())
    }

    /// Persist this catalog pin exclusively and durably (never overwrites existing files).
    pub fn write_to_file(&self, path: &Path) -> Result<(), MaintenanceError> {
        let bytes = self.encode()?;
        super::write_exclusive_durable(path, &bytes)
    }

    /// Read a persisted catalog pin using `model::fs::read_bounded`.
    pub fn read_from_file(path: &Path) -> Result<Self, MaintenanceError> {
        if !path.exists() {
            return Err(MaintenanceError::new(
                ExitCode::MissingInput,
                format!("catalog pin file not found: {}", path.display()),
            ));
        }
        let bytes = read_bounded(path, codec::MAX_CATALOG_PIN_BYTES).map_err(|e| {
            MaintenanceError::new(ExitCode::IoError, format!("read catalog pin: {e}"))
        })?;
        Self::decode(&bytes)
    }

    /// Lookup map from `root_db_id` to `DatabaseMeta`.
    pub fn root_db_ids(&self) -> BTreeSet<u32> {
        self.databases
            .iter()
            .map(|d| d.parent_db_id.unwrap_or(d.db_id))
            .collect()
    }

    /// Map `(db_id, table_oid)` -> `&TableMeta` for exact scope-aware schema resolution.
    pub fn tables_by_db_and_oid(&self) -> BTreeMap<(u32, u32), &TableMeta> {
        self.tables
            .iter()
            .map(|t| ((t.db_id, t.table_oid), t))
            .collect()
    }

    /// Resolve `(root_db_id, table_oid)` in the context of an optional branch id,
    /// preferring the branch's own catalog entry when it exists (handles branch-local DDL).
    pub fn resolve_table(
        &self,
        root_db_id: u32,
        table_oid: u32,
        branch_id: Option<&str>,
    ) -> Option<&TableMeta> {
        if let Some(bid) = branch_id
            && let Some(db) = self.database_for_branch(bid)
            && db.parent_db_id.unwrap_or(db.db_id) == root_db_id
            && let Some(t) = self
                .tables
                .iter()
                .find(|t| t.db_id == db.db_id && t.table_oid == table_oid)
        {
            return Some(t);
        }
        if let Some(t) = self
            .tables
            .iter()
            .find(|t| t.db_id == root_db_id && t.table_oid == table_oid)
        {
            return Some(t);
        }
        self.table_for_storage(root_db_id, table_oid)
    }

    /// Resolve B-tree/vector indexes belonging to `(root_db_id, table_oid)` in `branch_id`.
    pub fn resolve_indexes(
        &self,
        root_db_id: u32,
        table_oid: u32,
        branch_id: Option<&str>,
    ) -> Vec<&IndexMeta> {
        let target_db = branch_id
            .and_then(|bid| self.database_for_branch(bid))
            .filter(|db| db.parent_db_id.unwrap_or(db.db_id) == root_db_id)
            .map_or(root_db_id, |db| db.db_id);
        let mut out: Vec<&IndexMeta> = self
            .indexes
            .iter()
            .filter(|ix| ix.db_id == target_db && ix.table_oid == table_oid)
            .collect();
        if out.is_empty() && target_db != root_db_id {
            out = self
                .indexes
                .iter()
                .filter(|ix| ix.db_id == root_db_id && ix.table_oid == table_oid)
                .collect();
        }
        out.sort_by_key(|ix| ix.index_oid);
        out
    }

    /// Lookup map from `(root_db_id, table_oid)` to `&TableMeta`.
    /// Note: branch databases share their root's `root_db_id` prefix in KV storage.
    pub fn tables_by_storage_key(&self) -> BTreeMap<(u32, u32), &TableMeta> {
        let root_by_db = self.root_by_db();
        let mut out = BTreeMap::new();
        for t in &self.tables {
            if let Some(&root) = root_by_db.get(&t.db_id) {
                out.insert((root, t.table_oid), t);
            }
        }
        out
    }

    /// Indexes grouped by `(root_db_id, table_oid)`.
    pub fn indexes_by_storage_table(&self) -> BTreeMap<(u32, u32), Vec<&IndexMeta>> {
        let root_by_db = self.root_by_db();
        let mut out: BTreeMap<(u32, u32), Vec<&IndexMeta>> = BTreeMap::new();
        for ix in &self.indexes {
            if let Some(&root) = root_by_db.get(&ix.db_id) {
                out.entry((root, ix.table_oid)).or_default().push(ix);
            }
        }
        for list in out.values_mut() {
            list.sort_by_key(|i| i.index_oid);
        }
        out
    }

    /// Resolve a branch's database record by `branch_id`.
    pub fn database_for_branch(&self, branch_id: &str) -> Option<&DatabaseMeta> {
        self.databases
            .iter()
            .find(|d| d.branch_id.as_deref() == Some(branch_id))
    }

    /// Resolve a `(root_db_id, table_oid)` table belonging to a specific branch (or root).
    pub fn table_for_storage(&self, root_db_id: u32, table_oid: u32) -> Option<&TableMeta> {
        let root_by_db = self.root_by_db();
        self.tables
            .iter()
            .find(|t| t.table_oid == table_oid && root_by_db.get(&t.db_id) == Some(&root_db_id))
    }

    /// Map `(db_id, index_oid)` -> `&IndexMeta`.
    pub fn vector_index_map(&self) -> BTreeMap<(u32, u32), &IndexMeta> {
        self.indexes
            .iter()
            .filter(|i| {
                matches!(
                    i.method,
                    crate::catalog::IndexMethod::Hnsw | crate::catalog::IndexMethod::Spfresh
                )
            })
            .map(|i| ((i.db_id, i.index_oid), i))
            .collect()
    }

    /// Resolve required persisted HNSW/SPFresh `(db_id, index_oid)` pairs for a store owning
    /// `store_roots`, excluding branch entries cloned from an existing root index.
    pub(super) fn expected_vector_indexes(
        &self,
        store_roots: &BTreeSet<u32>,
    ) -> Result<BTreeSet<(u32, u32)>, MaintenanceError> {
        let vec_catalog = self.vector_index_map();
        if vec_catalog.is_empty() {
            return Ok(BTreeSet::new());
        }
        if store_roots.is_empty() {
            return Err(MaintenanceError::new(
                ExitCode::VerificationFailed,
                format!(
                    "cannot establish store database scope: no RDB keys observed while catalog pin contains {} vector index(es); an independent store-scoped inventory is required",
                    vec_catalog.len()
                ),
            ));
        }
        let db_by_id: BTreeMap<u32, &DatabaseMeta> =
            self.databases.iter().map(|d| (d.db_id, d)).collect();
        let mut expected = BTreeSet::new();
        for &(db_id, index_oid) in vec_catalog.keys() {
            let Some(db) = db_by_id.get(&db_id) else {
                return Err(MaintenanceError::new(
                    ExitCode::VerificationFailed,
                    format!(
                        "vector index ({db_id}, {index_oid}) references missing database {db_id} in catalog pin"
                    ),
                ));
            };
            let root = db.parent_db_id.unwrap_or(db.db_id);
            if !store_roots.contains(&root) {
                continue;
            }
            if db.parent_db_id.is_none() || !vec_catalog.contains_key(&(root, index_oid)) {
                expected.insert((db_id, index_oid));
            }
        }
        Ok(expected)
    }

    /// Root database id for a logical `db_id`.
    pub fn root_of(&self, db_id: u32) -> Option<u32> {
        self.databases
            .iter()
            .find(|d| d.db_id == db_id)
            .map(|d| d.parent_db_id.unwrap_or(d.db_id))
    }

    fn root_by_db(&self) -> BTreeMap<u32, u32> {
        self.databases
            .iter()
            .map(|d| (d.db_id, d.parent_db_id.unwrap_or(d.db_id)))
            .collect()
    }
}
