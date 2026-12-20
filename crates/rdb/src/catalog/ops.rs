//! CRUD operations on `_gamja.rdb.{databases,schemas,tables,indexes,roles,snapshots}`.

mod batch;
mod items;

pub(super) use items::{build_database_item, build_role_item, build_schema_item};

use super::{
    DatabaseMeta, EnsuredRdbTables, IndexMeta, RdbCatalog, RoleMeta, SchemaMeta, SnapshotMeta,
    TableMeta, codec::CatalogRecord, decode_item_record, normalize_ident,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    table::TableId,
};
use items::{build_item, qualified_key};
use model::Error;

macro_rules! variant {
    ($name:ident) => {
        |record| match record {
            CatalogRecord::$name(value) => Some(value),
            _ => None,
        }
    };
}

impl RdbCatalog {
    pub fn get_database(&self, cluster_id: &str, db_name: &str) -> RdbResult<Option<DatabaseMeta>> {
        let cid = normalize_ident(cluster_id, "default");
        let name = db_name.to_ascii_lowercase();
        // The database row is the lifecycle fence. A cached entry cannot
        // authorize a write during delivery of a multi-participant close.
        let tables = self.ensure_tables()?;
        let Some(item) = self
            .client
            .tables()
            .get_settled_item(&super::GetItemReq {
                table_id: tables.databases,
                key: super::publication::key(&cid, Some(&name)),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
        else {
            return Ok(None);
        };
        super::publication::require_open(&item)?;
        let CatalogRecord::Database(db) = decode_item_record(&item)? else {
            return Err(RdbError::internal("corrupt database catalog record"));
        };
        self.db_cluster_cache.insert(db.db_id, cid);
        Ok(Some(db))
    }

    pub fn put_database(&self, db: &DatabaseMeta) -> RdbResult<()> {
        let t = self.ensure_tables()?;
        let item = build_database_item(db)?;
        self.put_catalog_object(t.databases, &db.cluster_id, &db.name, item)?;
        self.bump_epoch(&db.cluster_id)?;
        self.db_cluster_cache
            .insert(db.db_id, db.cluster_id.clone());
        Ok(())
    }

    pub(crate) fn put_database_if_absent(&self, db: &DatabaseMeta) -> RdbResult<bool> {
        let t = self.ensure_tables()?;
        let cond = batch::attribute_not_exists("cluster_id");
        match self.put_raw_conditional(t.databases, build_database_item(db)?, Some(cond)) {
            Ok(()) => {
                self.bump_epoch(&db.cluster_id)?;
                self.db_cluster_cache
                    .insert(db.db_id, db.cluster_id.clone());
                Ok(true)
            }
            Err(Error::Conflict(_)) => Ok(false),
            Err(err) => Err(RdbError::from_model_error(err)),
        }
    }

    pub fn delete_database(&self, cluster_id: &str, db_name: &str) -> RdbResult<()> {
        let cid = normalize_ident(cluster_id, "default");
        let name = db_name.to_ascii_lowercase();
        let tables = self.ensure_tables()?;
        let Some(row) = self.get_raw(tables.databases, &cid, Some(&name))? else {
            return Ok(());
        };
        super::publication::require_open(&row)?;
        self.client.tables().delete_item(&super::DeleteItemReq {
            table_id: tables.databases,
            key: super::publication::key(&cid, Some(&name)),
            condition: Some(super::publication::condition(Some(&row), "cluster_id")?),
            return_values: super::ReturnValues::None,
        })?;
        let _ = self.bump_epoch(&cid)?;
        Ok(())
    }

    pub fn list_databases(&self, cluster_id: &str) -> RdbResult<Vec<DatabaseMeta>> {
        let cid = normalize_ident(cluster_id, "default");
        self.list_records(
            |t| t.databases,
            "cluster_id",
            &cid,
            |r| {
                let CatalogRecord::Database(d) = r else {
                    return None;
                };
                self.db_cluster_cache.insert(d.db_id, cid.clone());
                Some(d)
            },
        )
    }

    pub fn get_schema(&self, db_id: u32, schema_name: &str) -> RdbResult<Option<SchemaMeta>> {
        let sk = schema_name.to_ascii_lowercase();
        self.get_record(
            |t| t.schemas,
            &db_id.to_string(),
            &sk,
            variant!(Schema),
            "schema",
        )
    }

    pub fn put_schema(&self, schema: &SchemaMeta) -> RdbResult<()> {
        self.put_raw(self.ensure_tables()?.schemas, build_schema_item(schema)?)
    }

    pub fn delete_schema(&self, db_id: u32, schema_name: &str) -> RdbResult<()> {
        let sk = schema_name.to_ascii_lowercase();
        self.delete_raw(self.ensure_tables()?.schemas, &db_id.to_string(), Some(&sk))
    }

    pub fn list_schemas(&self, db_id: u32) -> RdbResult<Vec<SchemaMeta>> {
        self.list_records(|t| t.schemas, "db_id", &db_id.to_string(), variant!(Schema))
    }

    pub fn get_table(
        &self,
        db_id: u32,
        schema_name: &str,
        table_name: &str,
    ) -> RdbResult<Option<TableMeta>> {
        let s = schema_name.to_ascii_lowercase();
        let t = table_name.to_ascii_lowercase();
        let epoch = self.live_epoch_for_db(db_id)?;
        let cache_key = (epoch, db_id, s.clone(), t.clone());
        if let Some(hit) = self.table_cache.get(&cache_key) {
            return Ok(Some(hit));
        }
        let sk = format!("{s}.{t}");
        let meta = self.get_record(
            |t| t.tables,
            &db_id.to_string(),
            &sk,
            variant!(Table),
            "table",
        )?;
        if let Some(ref m) = meta {
            self.table_cache.insert(cache_key, m.clone());
        }
        Ok(meta)
    }

    /// Look up an existing table requiring exact `schema_name` and `table_name` identity
    /// after SQL identifier normalization.
    pub(crate) fn get_table_exact(
        &self,
        db_id: u32,
        schema_name: &str,
        table_name: &str,
    ) -> RdbResult<Option<TableMeta>> {
        Ok(self
            .get_table(db_id, schema_name, table_name)?
            .filter(|t| t.schema_name == schema_name && t.name == table_name))
    }

    pub fn put_table(&self, cluster_id: &str, table: &TableMeta) -> RdbResult<()> {
        let t = self.ensure_tables()?;
        self.put_raw(t.tables, build_item(CatalogRecord::Table(table.clone()))?)?;
        let epoch = self.bump_epoch(cluster_id)?;
        self.cache_tables(cluster_id, epoch, [table]);
        Ok(())
    }

    pub fn delete_table(
        &self,
        cluster_id: &str,
        db_id: u32,
        schema_name: &str,
        table_name: &str,
    ) -> RdbResult<()> {
        let sk = qualified_key(schema_name, table_name);
        self.delete_raw(self.ensure_tables()?.tables, &db_id.to_string(), Some(&sk))?;
        let _ = self.bump_epoch(cluster_id)?;
        Ok(())
    }

    pub fn list_tables(&self, db_id: u32) -> RdbResult<Vec<TableMeta>> {
        self.list_records(|t| t.tables, "db_id", &db_id.to_string(), variant!(Table))
    }

    /// Return all tables in `db_id` that declare at least one foreign key referencing
    /// `schema.table` (case-insensitive), including self-referencing tables.
    pub(crate) fn list_inbound_fk_tables(
        &self,
        db_id: u32,
        schema: &str,
        table: &str,
    ) -> RdbResult<Vec<TableMeta>> {
        Ok(self
            .list_tables(db_id)?
            .into_iter()
            .filter(|t| {
                t.constraints
                    .iter()
                    .any(|c| super::types::fk_targets_table(c, schema, table))
            })
            .collect())
    }

    pub fn put_index(&self, cluster_id: &str, index: &IndexMeta) -> RdbResult<()> {
        let t = self.ensure_tables()?;
        self.put_raw(t.indexes, build_item(CatalogRecord::Index(index.clone()))?)?;
        let _ = self.bump_epoch(cluster_id)?;
        Ok(())
    }

    pub fn delete_index(
        &self,
        cluster_id: &str,
        db_id: u32,
        schema_name: &str,
        index_name: &str,
    ) -> RdbResult<()> {
        let sk = qualified_key(schema_name, index_name);
        self.delete_raw(self.ensure_tables()?.indexes, &db_id.to_string(), Some(&sk))?;
        let _ = self.bump_epoch(cluster_id)?;
        Ok(())
    }

    pub fn list_indexes(&self, db_id: u32) -> RdbResult<Vec<IndexMeta>> {
        let epoch = self.live_epoch_for_db(db_id)?;
        let cache_key = (epoch, db_id);
        if let Some(cached) = self.index_cache.get(&cache_key) {
            return Ok(cached);
        }
        let out = self.list_records(|t| t.indexes, "db_id", &db_id.to_string(), variant!(Index))?;
        self.index_cache.insert(cache_key, out.clone());
        Ok(out)
    }

    pub fn list_indexes_for_table(&self, db_id: u32, table_oid: u32) -> RdbResult<Vec<IndexMeta>> {
        Ok(self
            .list_indexes(db_id)?
            .into_iter()
            .filter(|ix| ix.table_oid == table_oid)
            .collect())
    }

    pub fn get_role(&self, cluster_id: &str, role_name: &str) -> RdbResult<Option<RoleMeta>> {
        let cid = normalize_ident(cluster_id, "default");
        let sk = role_name.to_ascii_lowercase();
        self.get_record(|t| t.roles, &cid, &sk, variant!(Role), "role")
    }

    pub fn put_role(&self, role: &RoleMeta) -> RdbResult<()> {
        let t = self.ensure_tables()?;
        let item = build_role_item(role)?;
        self.put_catalog_object(t.roles, &role.cluster_id, &role.name, item)
    }

    pub(super) fn put_role_if_absent(&self, role: &RoleMeta) -> RdbResult<bool> {
        let t = self.ensure_tables()?;
        let cond = batch::attribute_not_exists("cluster_id");
        match self.put_raw_conditional(t.roles, build_role_item(role)?, Some(cond)) {
            Ok(()) => Ok(true),
            Err(Error::Conflict(_)) => Ok(false),
            Err(err) => Err(RdbError::from_model_error(err)),
        }
    }

    pub fn delete_role(&self, cluster_id: &str, role_name: &str) -> RdbResult<()> {
        let cid = normalize_ident(cluster_id, "default");
        let sk = role_name.to_ascii_lowercase();
        self.delete_raw(self.ensure_tables()?.roles, &cid, Some(&sk))
    }

    pub fn list_roles(&self, cluster_id: &str) -> RdbResult<Vec<RoleMeta>> {
        let cid = normalize_ident(cluster_id, "default");
        self.list_records(|t| t.roles, "cluster_id", &cid, variant!(Role))
    }

    fn get_record<T>(
        &self,
        table: fn(EnsuredRdbTables) -> TableId,
        pk: &str,
        sk: &str,
        project: impl FnOnce(CatalogRecord) -> Option<T>,
        kind: &str,
    ) -> RdbResult<Option<T>> {
        let Some(item) = self.get_raw(table(self.ensure_tables()?), pk, Some(sk))? else {
            return Ok(None);
        };
        project(decode_item_record(&item)?)
            .map(Some)
            .ok_or_else(|| RdbError::internal(format!("corrupt {kind} catalog record")))
    }

    fn list_records<T>(
        &self,
        table: fn(EnsuredRdbTables) -> TableId,
        pk_attr: &str,
        pk_val: &str,
        mut project: impl FnMut(CatalogRecord) -> Option<T>,
    ) -> RdbResult<Vec<T>> {
        self.query_pk(table(self.ensure_tables()?), pk_attr, pk_val)?
            .iter()
            .filter_map(|item| match decode_item_record(item) {
                Ok(rec) => project(rec).map(Ok),
                Err(e) => Some(Err(e)),
            })
            .collect()
    }

    pub fn put_snapshot(&self, snap: &SnapshotMeta) -> RdbResult<()> {
        let t = self.ensure_tables()?;
        self.put_raw(
            t.snapshots,
            build_item(CatalogRecord::Snapshot(snap.clone()))?,
        )
    }

    pub fn list_snapshots(&self, db_id: u32) -> RdbResult<Vec<SnapshotMeta>> {
        self.list_records(
            |t| t.snapshots,
            "db_id",
            &db_id.to_string(),
            variant!(Snapshot),
        )
    }
}
