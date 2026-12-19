//! CRUD operations on `_gamja.rdb.{databases,schemas,tables,indexes,roles,snapshots}`.

use super::{
    DatabaseMeta, IndexMeta, RdbCatalog, RoleMeta, SchemaMeta, SnapshotMeta, TableMeta,
    codec::{CatalogRecord, encode_catalog_record},
    decode_item_record, normalize_ident,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    table::{
        AttributeValue, ConditionExpr, MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction,
        TransactWriteReq,
    },
};
use model::Error;
use std::collections::BTreeMap;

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
        match decode_item_record(&item)? {
            CatalogRecord::Database(d) => {
                self.db_cluster_cache.insert(d.db_id, cid);
                Ok(Some(d))
            }
            _ => Err(RdbError::internal("corrupt database catalog record")),
        }
    }

    pub fn put_database(&self, db: &DatabaseMeta) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        let item = build_database_item(db)?;
        self.put_catalog_object(tables.databases, &db.cluster_id, &db.name, item)?;
        self.bump_epoch(&db.cluster_id)?;
        self.db_cluster_cache
            .insert(db.db_id, db.cluster_id.clone());
        Ok(())
    }

    pub(crate) fn put_database_if_absent(&self, db: &DatabaseMeta) -> RdbResult<bool> {
        let tables = self.ensure_tables()?;
        let item = build_database_item(db)?;
        let cond = ConditionExpr {
            expression: "attribute_not_exists(cluster_id)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        match self.put_raw_conditional(tables.databases, item, Some(cond)) {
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
        let tables = self.ensure_tables()?;
        let items = self.query_pk(tables.databases, "cluster_id", &cid)?;
        let mut out = Vec::with_capacity(items.len());
        for item in &items {
            if let CatalogRecord::Database(d) = decode_item_record(item)? {
                self.db_cluster_cache.insert(d.db_id, cid.clone());
                out.push(d);
            }
        }
        Ok(out)
    }

    pub fn get_schema(&self, db_id: u32, schema_name: &str) -> RdbResult<Option<SchemaMeta>> {
        let tables = self.ensure_tables()?;
        let Some(item) = self.get_raw(
            tables.schemas,
            &db_id.to_string(),
            Some(&schema_name.to_ascii_lowercase()),
        )?
        else {
            return Ok(None);
        };
        match decode_item_record(&item)? {
            CatalogRecord::Schema(s) => Ok(Some(s)),
            _ => Err(RdbError::internal("corrupt schema catalog record")),
        }
    }

    pub fn put_schema(&self, schema: &SchemaMeta) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        let item = build_schema_item(schema)?;
        self.put_raw(tables.schemas, item)
    }

    pub fn delete_schema(&self, db_id: u32, schema_name: &str) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        self.delete_raw(
            tables.schemas,
            &db_id.to_string(),
            Some(&schema_name.to_ascii_lowercase()),
        )
    }

    pub fn list_schemas(&self, db_id: u32) -> RdbResult<Vec<SchemaMeta>> {
        let tables = self.ensure_tables()?;
        let items = self.query_pk(tables.schemas, "db_id", &db_id.to_string())?;
        let mut out = Vec::with_capacity(items.len());
        for item in &items {
            if let CatalogRecord::Schema(s) = decode_item_record(item)? {
                out.push(s);
            }
        }
        Ok(out)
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
        let tables = self.ensure_tables()?;
        let sk = format!("{s}.{t}");
        let Some(item) = self.get_raw(tables.tables, &db_id.to_string(), Some(&sk))? else {
            return Ok(None);
        };
        match decode_item_record(&item)? {
            CatalogRecord::Table(meta) => {
                self.table_cache.insert(cache_key, meta.clone());
                Ok(Some(meta))
            }
            _ => Err(RdbError::internal("corrupt table catalog record")),
        }
    }

    pub fn put_table(&self, cluster_id: &str, table: &TableMeta) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        let s = table.schema_name.to_ascii_lowercase();
        let t = table.name.to_ascii_lowercase();
        self.put_raw(tables.tables, build_table_item(table)?)?;
        let epoch = self.bump_epoch(cluster_id)?;
        self.db_cluster_cache
            .insert(table.db_id, normalize_ident(cluster_id, "default"));
        self.table_cache
            .insert((epoch, table.db_id, s, t), table.clone());
        Ok(())
    }

    pub fn delete_table(
        &self,
        cluster_id: &str,
        db_id: u32,
        schema_name: &str,
        table_name: &str,
    ) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        let s = schema_name.to_ascii_lowercase();
        let t = table_name.to_ascii_lowercase();
        self.delete_raw(tables.tables, &db_id.to_string(), Some(&format!("{s}.{t}")))?;
        let _ = self.bump_epoch(cluster_id)?;
        Ok(())
    }

    pub fn list_tables(&self, db_id: u32) -> RdbResult<Vec<TableMeta>> {
        let tables = self.ensure_tables()?;
        let items = self.query_pk(tables.tables, "db_id", &db_id.to_string())?;
        let mut out = Vec::with_capacity(items.len());
        for item in &items {
            if let CatalogRecord::Table(t) = decode_item_record(item)? {
                out.push(t);
            }
        }
        Ok(out)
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

    pub(crate) fn update_table_with_dependents(
        &self,
        cluster_id: &str,
        primary: (&TableMeta, &TableMeta),
        dependent_tables: &[(TableMeta, TableMeta)],
        indexes_to_update: &[(IndexMeta, IndexMeta)],
        new_indexes: &[IndexMeta],
    ) -> RdbResult<()> {
        let (expected, updated) = primary;
        let old_s = expected.schema_name.to_ascii_lowercase();
        let old_t = expected.name.to_ascii_lowercase();
        let new_s = updated.schema_name.to_ascii_lowercase();
        let new_t = updated.name.to_ascii_lowercase();
        if expected.db_id != updated.db_id || expected.table_oid != updated.table_oid {
            return Err(RdbError::internal("table update changed table identity"));
        }
        let is_rename = old_s != new_s || old_t != new_t;
        let total_writes = (if is_rename { 2 } else { 1 })
            + dependent_tables.len()
            + indexes_to_update.len()
            + new_indexes.len();
        if total_writes > MAX_TRANSACT_WRITE_ITEMS {
            return Err(RdbError::feature_not_supported(format!(
                "too many dependent catalog objects ({total_writes} > {MAX_TRANSACT_WRITE_ITEMS})"
            )));
        }
        let tables = self.ensure_tables()?;
        let mut actions = Vec::with_capacity(total_writes);
        let old_payload = encode_catalog_record(&CatalogRecord::Table(expected.clone()))
            .map_err(RdbError::from_model_error)?;
        if is_rename {
            actions.push(TransactWriteAction::Delete {
                table_id: tables.tables,
                key: super::publication::key(
                    &expected.db_id.to_string(),
                    Some(&format!("{old_s}.{old_t}")),
                ),
                condition: Some(payload_eq_condition(old_payload)),
            });
            actions.push(TransactWriteAction::Put {
                table_id: tables.tables,
                item: build_table_item(updated)?,
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(db_id)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                }),
            });
        } else {
            actions.push(TransactWriteAction::Put {
                table_id: tables.tables,
                item: build_table_item(updated)?,
                condition: Some(payload_eq_condition(old_payload)),
            });
        }
        push_dependent_table_puts(tables.tables, dependent_tables, &mut actions)?;
        for (ix_expected, ix_updated) in indexes_to_update {
            let ix_payload = encode_catalog_record(&CatalogRecord::Index(ix_expected.clone()))
                .map_err(RdbError::from_model_error)?;
            actions.push(TransactWriteAction::Put {
                table_id: tables.indexes,
                item: build_index_item(ix_updated)?,
                condition: Some(payload_eq_condition(ix_payload)),
            });
        }
        for ix_new in new_indexes {
            actions.push(TransactWriteAction::Put {
                table_id: tables.indexes,
                item: build_index_item(ix_new)?,
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(db_id)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                }),
            });
        }
        self.client
            .tables()
            .transact_write(&TransactWriteReq::untokenized(actions))
            .map_err(RdbError::from_model_error)?;
        let epoch = self.bump_epoch(cluster_id)?;
        let cid = normalize_ident(cluster_id, "default");
        for meta in std::iter::once(updated).chain(dependent_tables.iter().map(|(_, u)| u)) {
            self.db_cluster_cache.insert(meta.db_id, cid.clone());
            let s = meta.schema_name.to_ascii_lowercase();
            let t = meta.name.to_ascii_lowercase();
            self.table_cache
                .insert((epoch, meta.db_id, s, t), meta.clone());
        }
        Ok(())
    }

    pub(crate) fn drop_tables_with_dependents(
        &self,
        cluster_id: &str,
        targets: &[TableMeta],
        dependent_tables: &[(TableMeta, TableMeta)],
        indexes_to_delete: &[IndexMeta],
        schema: Option<&SchemaMeta>,
    ) -> RdbResult<()> {
        let total_writes = targets.len()
            + dependent_tables.len()
            + indexes_to_delete.len()
            + usize::from(schema.is_some());
        if total_writes == 0 {
            return Ok(());
        }
        if total_writes > MAX_TRANSACT_WRITE_ITEMS {
            return Err(RdbError::feature_not_supported(format!(
                "too many dependent catalog objects ({total_writes} > {MAX_TRANSACT_WRITE_ITEMS})"
            )));
        }
        let tables = self.ensure_tables()?;
        let mut actions = Vec::with_capacity(total_writes);
        for target in targets {
            let old_s = target.schema_name.to_ascii_lowercase();
            let old_t = target.name.to_ascii_lowercase();
            let old_payload = encode_catalog_record(&CatalogRecord::Table(target.clone()))
                .map_err(RdbError::from_model_error)?;
            actions.push(TransactWriteAction::Delete {
                table_id: tables.tables,
                key: super::publication::key(
                    &target.db_id.to_string(),
                    Some(&format!("{old_s}.{old_t}")),
                ),
                condition: Some(payload_eq_condition(old_payload)),
            });
        }
        push_dependent_table_puts(tables.tables, dependent_tables, &mut actions)?;
        for ix in indexes_to_delete {
            let ix_sk = format!(
                "{}.{}",
                ix.schema_name.to_ascii_lowercase(),
                ix.name.to_ascii_lowercase()
            );
            let ix_payload = encode_catalog_record(&CatalogRecord::Index(ix.clone()))
                .map_err(RdbError::from_model_error)?;
            actions.push(TransactWriteAction::Delete {
                table_id: tables.indexes,
                key: super::publication::key(&ix.db_id.to_string(), Some(&ix_sk)),
                condition: Some(payload_eq_condition(ix_payload)),
            });
        }
        if let Some(schema) = schema {
            let schema_payload = encode_catalog_record(&CatalogRecord::Schema(schema.clone()))
                .map_err(RdbError::from_model_error)?;
            actions.push(TransactWriteAction::Delete {
                table_id: tables.schemas,
                key: super::publication::key(
                    &schema.db_id.to_string(),
                    Some(&schema.name.to_ascii_lowercase()),
                ),
                condition: Some(payload_eq_condition(schema_payload)),
            });
        }
        self.client
            .tables()
            .transact_write(&TransactWriteReq::untokenized(actions))
            .map_err(RdbError::from_model_error)?;
        let epoch = self.bump_epoch(cluster_id)?;
        let cid = normalize_ident(cluster_id, "default");
        for (_, u) in dependent_tables {
            self.db_cluster_cache.insert(u.db_id, cid.clone());
            self.table_cache.insert(
                (
                    epoch,
                    u.db_id,
                    u.schema_name.to_ascii_lowercase(),
                    u.name.to_ascii_lowercase(),
                ),
                u.clone(),
            );
        }
        Ok(())
    }

    pub fn put_index(&self, cluster_id: &str, index: &IndexMeta) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        self.put_raw(tables.indexes, build_index_item(index)?)?;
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
        let tables = self.ensure_tables()?;
        let sk = format!(
            "{}.{}",
            schema_name.to_ascii_lowercase(),
            index_name.to_ascii_lowercase()
        );
        self.delete_raw(tables.indexes, &db_id.to_string(), Some(&sk))?;
        let _ = self.bump_epoch(cluster_id)?;
        Ok(())
    }

    pub fn list_indexes(&self, db_id: u32) -> RdbResult<Vec<IndexMeta>> {
        let epoch = self.live_epoch_for_db(db_id)?;
        let cache_key = (epoch, db_id);
        if let Some(cached) = self.index_cache.get(&cache_key) {
            return Ok(cached);
        }
        let tables = self.ensure_tables()?;
        let items = self.query_pk(tables.indexes, "db_id", &db_id.to_string())?;
        let mut out = Vec::with_capacity(items.len());
        for item in &items {
            if let CatalogRecord::Index(ix) = decode_item_record(item)? {
                out.push(ix);
            }
        }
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
        let tables = self.ensure_tables()?;
        let Some(item) = self.get_raw(tables.roles, &cid, Some(&role_name.to_ascii_lowercase()))?
        else {
            return Ok(None);
        };
        match decode_item_record(&item)? {
            CatalogRecord::Role(role) => Ok(Some(role)),
            _ => Err(RdbError::internal("corrupt role catalog record")),
        }
    }

    pub fn put_role(&self, role: &RoleMeta) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        let item = build_role_item(role)?;
        self.put_catalog_object(tables.roles, &role.cluster_id, &role.name, item)
    }

    pub(super) fn put_role_if_absent(&self, role: &RoleMeta) -> RdbResult<bool> {
        let tables = self.ensure_tables()?;
        let item = build_role_item(role)?;
        let cond = ConditionExpr {
            expression: "attribute_not_exists(cluster_id)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        match self.put_raw_conditional(tables.roles, item, Some(cond)) {
            Ok(()) => Ok(true),
            Err(Error::Conflict(_)) => Ok(false),
            Err(err) => Err(RdbError::from_model_error(err)),
        }
    }

    pub fn delete_role(&self, cluster_id: &str, role_name: &str) -> RdbResult<()> {
        let cid = normalize_ident(cluster_id, "default");
        let tables = self.ensure_tables()?;
        self.delete_raw(tables.roles, &cid, Some(&role_name.to_ascii_lowercase()))
    }

    pub fn list_roles(&self, cluster_id: &str) -> RdbResult<Vec<RoleMeta>> {
        let cid = normalize_ident(cluster_id, "default");
        let tables = self.ensure_tables()?;
        let items = self.query_pk(tables.roles, "cluster_id", &cid)?;
        let mut out = Vec::with_capacity(items.len());
        for item in &items {
            if let CatalogRecord::Role(r) = decode_item_record(item)? {
                out.push(r);
            }
        }
        Ok(out)
    }

    pub fn put_snapshot(&self, snap: &SnapshotMeta) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        let payload = encode_catalog_record(&CatalogRecord::Snapshot(snap.clone()))
            .map_err(RdbError::from_model_error)?;
        let mut item = BTreeMap::new();
        item.insert("db_id".into(), AttributeValue::S(snap.db_id.to_string()));
        item.insert(
            "snapshot_id".into(),
            AttributeValue::S(snap.snapshot_id.clone()),
        );
        item.insert("payload".into(), AttributeValue::B(payload));
        self.put_raw(tables.snapshots, item)
    }
}

pub(super) fn build_database_item(
    db: &DatabaseMeta,
) -> RdbResult<BTreeMap<String, AttributeValue>> {
    let payload = encode_catalog_record(&CatalogRecord::Database(db.clone()))
        .map_err(RdbError::from_model_error)?;
    let mut item = BTreeMap::new();
    item.insert(
        "cluster_id".into(),
        AttributeValue::S(db.cluster_id.clone()),
    );
    item.insert(
        "db_name".into(),
        AttributeValue::S(db.name.to_ascii_lowercase()),
    );
    item.insert("payload".into(), AttributeValue::B(payload));
    Ok(item)
}

pub(super) fn build_role_item(role: &RoleMeta) -> RdbResult<BTreeMap<String, AttributeValue>> {
    let payload = encode_catalog_record(&CatalogRecord::Role(role.clone()))
        .map_err(RdbError::from_model_error)?;
    let mut item = BTreeMap::new();
    item.insert(
        "cluster_id".into(),
        AttributeValue::S(role.cluster_id.clone()),
    );
    item.insert(
        "role_name".into(),
        AttributeValue::S(role.name.to_ascii_lowercase()),
    );
    item.insert("payload".into(), AttributeValue::B(payload));
    Ok(item)
}

fn push_dependent_table_puts(
    table_id: contracts::table::TableId,
    dependent_tables: &[(TableMeta, TableMeta)],
    actions: &mut Vec<TransactWriteAction>,
) -> RdbResult<()> {
    for (dep_expected, dep_updated) in dependent_tables {
        if dep_expected.db_id != dep_updated.db_id
            || dep_expected.table_oid != dep_updated.table_oid
        {
            return Err(RdbError::internal(
                "dependent table update changed table identity",
            ));
        }
        let dep_payload = encode_catalog_record(&CatalogRecord::Table(dep_expected.clone()))
            .map_err(RdbError::from_model_error)?;
        actions.push(TransactWriteAction::Put {
            table_id,
            item: build_table_item(dep_updated)?,
            condition: Some(payload_eq_condition(dep_payload)),
        });
    }
    Ok(())
}

fn payload_eq_condition(old_payload: Vec<u8>) -> ConditionExpr {
    ConditionExpr {
        expression: "payload = :old".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":old".into(), AttributeValue::B(old_payload))]),
    }
}

fn build_index_item(index: &IndexMeta) -> RdbResult<BTreeMap<String, AttributeValue>> {
    let sk = format!(
        "{}.{}",
        index.schema_name.to_ascii_lowercase(),
        index.name.to_ascii_lowercase()
    );
    let payload = encode_catalog_record(&CatalogRecord::Index(index.clone()))
        .map_err(RdbError::from_model_error)?;
    let mut item = BTreeMap::new();
    item.insert("db_id".into(), AttributeValue::S(index.db_id.to_string()));
    item.insert("index_key".into(), AttributeValue::S(sk));
    item.insert("payload".into(), AttributeValue::B(payload));
    Ok(item)
}

fn build_table_item(table: &TableMeta) -> RdbResult<BTreeMap<String, AttributeValue>> {
    let s = table.schema_name.to_ascii_lowercase();
    let t = table.name.to_ascii_lowercase();
    let payload = encode_catalog_record(&CatalogRecord::Table(table.clone()))
        .map_err(RdbError::from_model_error)?;
    let mut item = BTreeMap::new();
    item.insert("db_id".into(), AttributeValue::S(table.db_id.to_string()));
    item.insert("table_key".into(), AttributeValue::S(format!("{s}.{t}")));
    item.insert("payload".into(), AttributeValue::B(payload));
    Ok(item)
}

pub(super) fn build_schema_item(
    schema: &SchemaMeta,
) -> RdbResult<BTreeMap<String, AttributeValue>> {
    let payload = encode_catalog_record(&CatalogRecord::Schema(schema.clone()))
        .map_err(RdbError::from_model_error)?;
    let mut item = BTreeMap::new();
    item.insert("db_id".into(), AttributeValue::S(schema.db_id.to_string()));
    item.insert(
        "schema_name".into(),
        AttributeValue::S(schema.name.to_ascii_lowercase()),
    );
    item.insert("payload".into(), AttributeValue::B(payload));
    Ok(item)
}
