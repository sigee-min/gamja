//! Record item and sort-key builders for `_gamja.rdb.*` catalog rows.

use super::super::{
    codec::{encode_catalog_record, CatalogRecord},
    DatabaseMeta, RoleMeta, SchemaMeta,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    table::{AttributeValue, Item},
};
use std::collections::BTreeMap;

type RowKey = (&'static str, String, &'static str, String);

fn cid_row(cid: &str, sk_attr: &'static str, sk: &str) -> RowKey {
    ("cluster_id", cid.into(), sk_attr, sk.to_ascii_lowercase())
}

fn db_row(db_id: u32, sk_attr: &'static str, sk: String) -> RowKey {
    ("db_id", db_id.to_string(), sk_attr, sk)
}

pub(super) fn qualified_key(schema: &str, name: &str) -> String {
    format!(
        "{}.{}",
        schema.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    )
}

pub(super) fn record_key(record: &CatalogRecord) -> RdbResult<RowKey> {
    Ok(match record {
        CatalogRecord::Database(d) => cid_row(&d.cluster_id, "db_name", &d.name),
        CatalogRecord::Role(r) => cid_row(&r.cluster_id, "role_name", &r.name),
        CatalogRecord::Schema(s) => db_row(s.db_id, "schema_name", s.name.to_ascii_lowercase()),
        CatalogRecord::Table(t) => {
            db_row(t.db_id, "table_key", qualified_key(&t.schema_name, &t.name))
        }
        CatalogRecord::Index(i) => {
            db_row(i.db_id, "index_key", qualified_key(&i.schema_name, &i.name))
        }
        CatalogRecord::Snapshot(s) => db_row(s.db_id, "snapshot_id", s.snapshot_id.clone()),
        CatalogRecord::Cluster(_) => {
            return Err(RdbError::internal("cluster uses dedicated item builder"));
        }
    })
}

pub(super) fn build_item(record: CatalogRecord) -> RdbResult<Item> {
    let (pk_attr, pk_val, sk_attr, sk_val) = record_key(&record)?;
    let payload = encode_catalog_record(&record).map_err(RdbError::from_model_error)?;
    Ok(BTreeMap::from([
        (pk_attr.into(), AttributeValue::S(pk_val)),
        (sk_attr.into(), AttributeValue::S(sk_val)),
        ("payload".into(), AttributeValue::B(payload)),
    ]))
}

pub(in crate::catalog) fn build_database_item(db: &DatabaseMeta) -> RdbResult<Item> {
    build_item(CatalogRecord::Database(db.clone()))
}

pub(in crate::catalog) fn build_role_item(role: &RoleMeta) -> RdbResult<Item> {
    build_item(CatalogRecord::Role(role.clone()))
}

pub(in crate::catalog) fn build_schema_item(schema: &SchemaMeta) -> RdbResult<Item> {
    build_item(CatalogRecord::Schema(schema.clone()))
}
