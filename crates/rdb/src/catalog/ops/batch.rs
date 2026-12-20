//! Atomic catalog batch orchestration, guards, and conditional writes.

use super::{
    super::{
        IndexMeta, RdbCatalog, SchemaMeta, TableMeta,
        codec::{CatalogRecord, encode_catalog_record},
        normalize_ident, publication,
    },
    items::{build_item, record_key},
};
use contracts::{
    rdb::{RdbError, RdbResult},
    table::{
        AttributeValue, ConditionExpr, MAX_TRANSACT_WRITE_ITEMS, TableId, TransactWriteAction,
        TransactWriteReq,
    },
};
use std::collections::BTreeMap;

impl RdbCatalog {
    pub(crate) fn update_table_with_dependents(
        &self,
        cluster_id: &str,
        primary: (&TableMeta, &TableMeta),
        dependent_tables: &[(TableMeta, TableMeta)],
        indexes_to_update: &[(IndexMeta, IndexMeta)],
        new_indexes: &[IndexMeta],
    ) -> RdbResult<()> {
        let (expected, updated) = primary;
        ensure_table_identity(expected, updated, "table update")?;
        let is_rename = !expected
            .schema_name
            .eq_ignore_ascii_case(&updated.schema_name)
            || !expected.name.eq_ignore_ascii_case(&updated.name);
        let total_writes = (if is_rename { 2 } else { 1 })
            + dependent_tables.len()
            + indexes_to_update.len()
            + new_indexes.len();
        ensure_batch_limit(total_writes)?;
        let tables = self.ensure_tables()?;
        let mut actions = Vec::with_capacity(total_writes);
        let old_primary = CatalogRecord::Table(expected.clone());
        let new_primary = CatalogRecord::Table(updated.clone());
        if is_rename {
            actions.push(conditional_delete(tables.tables, old_primary)?);
            actions.push(put_action(
                tables.tables,
                new_primary,
                attribute_not_exists("db_id"),
            )?);
        } else {
            actions.push(conditional_put(tables.tables, old_primary, new_primary)?);
        }
        push_dependent_table_puts(tables.tables, dependent_tables, &mut actions)?;
        for (ix_expected, ix_updated) in indexes_to_update {
            actions.push(conditional_put(
                tables.indexes,
                CatalogRecord::Index(ix_expected.clone()),
                CatalogRecord::Index(ix_updated.clone()),
            )?);
        }
        for ix_new in new_indexes {
            actions.push(put_action(
                tables.indexes,
                CatalogRecord::Index(ix_new.clone()),
                attribute_not_exists("db_id"),
            )?);
        }
        self.commit_table_catalog_batch(
            cluster_id,
            actions,
            std::iter::once(updated).chain(dependent_tables.iter().map(|(_, u)| u)),
        )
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
        ensure_batch_limit(total_writes)?;
        let tables = self.ensure_tables()?;
        let mut actions = Vec::with_capacity(total_writes);
        for target in targets {
            actions.push(conditional_delete(
                tables.tables,
                CatalogRecord::Table(target.clone()),
            )?);
        }
        push_dependent_table_puts(tables.tables, dependent_tables, &mut actions)?;
        for ix in indexes_to_delete {
            actions.push(conditional_delete(
                tables.indexes,
                CatalogRecord::Index(ix.clone()),
            )?);
        }
        if let Some(schema) = schema {
            actions.push(conditional_delete(
                tables.schemas,
                CatalogRecord::Schema(schema.clone()),
            )?);
        }
        self.commit_table_catalog_batch(
            cluster_id,
            actions,
            dependent_tables.iter().map(|(_, u)| u),
        )
    }

    fn commit_table_catalog_batch<'a>(
        &self,
        cluster_id: &str,
        actions: Vec<TransactWriteAction>,
        surviving_tables: impl IntoIterator<Item = &'a TableMeta>,
    ) -> RdbResult<()> {
        self.client
            .tables()
            .transact_write(&TransactWriteReq::untokenized(actions))
            .map_err(RdbError::from_model_error)?;
        let epoch = self.bump_epoch(cluster_id)?;
        self.cache_tables(cluster_id, epoch, surviving_tables);
        Ok(())
    }

    pub(super) fn cache_tables<'a>(
        &self,
        cluster_id: &str,
        epoch: u64,
        tables: impl IntoIterator<Item = &'a TableMeta>,
    ) {
        let cid = normalize_ident(cluster_id, "default");
        for meta in tables {
            self.db_cluster_cache.insert(meta.db_id, cid.clone());
            let key = (
                epoch,
                meta.db_id,
                meta.schema_name.to_ascii_lowercase(),
                meta.name.to_ascii_lowercase(),
            );
            self.table_cache.insert(key, meta.clone());
        }
    }
}

fn ensure_table_identity(expected: &TableMeta, updated: &TableMeta, label: &str) -> RdbResult<()> {
    if expected.db_id != updated.db_id || expected.table_oid != updated.table_oid {
        return Err(RdbError::internal(format!(
            "{label} changed table identity"
        )));
    }
    Ok(())
}

fn push_dependent_table_puts(
    table_id: TableId,
    dependent_tables: &[(TableMeta, TableMeta)],
    actions: &mut Vec<TransactWriteAction>,
) -> RdbResult<()> {
    for (expected, updated) in dependent_tables {
        ensure_table_identity(expected, updated, "dependent table update")?;
        actions.push(conditional_put(
            table_id,
            CatalogRecord::Table(expected.clone()),
            CatalogRecord::Table(updated.clone()),
        )?);
    }
    Ok(())
}

fn ensure_batch_limit(total_writes: usize) -> RdbResult<()> {
    if total_writes > MAX_TRANSACT_WRITE_ITEMS {
        return Err(RdbError::feature_not_supported(format!(
            "too many dependent catalog objects ({total_writes} > {MAX_TRANSACT_WRITE_ITEMS})"
        )));
    }
    Ok(())
}

fn put_action(
    table_id: TableId,
    record: CatalogRecord,
    condition: ConditionExpr,
) -> RdbResult<TransactWriteAction> {
    Ok(TransactWriteAction::Put {
        table_id,
        item: build_item(record)?,
        condition: Some(condition),
    })
}

fn conditional_put(
    table_id: TableId,
    expected: CatalogRecord,
    updated: CatalogRecord,
) -> RdbResult<TransactWriteAction> {
    put_action(table_id, updated, payload_eq_condition(&expected)?)
}

fn conditional_delete(
    table_id: TableId,
    expected: CatalogRecord,
) -> RdbResult<TransactWriteAction> {
    let condition = Some(payload_eq_condition(&expected)?);
    let (_, pk, _, sk) = record_key(&expected)?;
    Ok(TransactWriteAction::Delete {
        table_id,
        key: publication::key(&pk, Some(&sk)),
        condition,
    })
}

pub(super) fn attribute_not_exists(attr: &str) -> ConditionExpr {
    ConditionExpr {
        expression: format!("attribute_not_exists({attr})"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

fn payload_eq_condition(expected: &CatalogRecord) -> RdbResult<ConditionExpr> {
    let old_payload = encode_catalog_record(expected).map_err(RdbError::from_model_error)?;
    Ok(ConditionExpr {
        expression: "payload = :old".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":old".into(), AttributeValue::B(old_payload))]),
    })
}
