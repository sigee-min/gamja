//! Primary-key, B-tree index, and uniqueness key construction.
//!
//! Pure key-encoding leaf with no dependency on `binding`, catalog lookups, or transactional
//! mutation state.

use super::super::DmlTableCtx;
use crate::{
    catalog::{IndexMeta, IndexMethod, TableMeta},
    exec::index_key::btree_index_key_for_slots,
    storage::keys::encode_order_key_into,
};
use contracts::rdb::{RdbError, RdbResult, RdbValue};
use std::collections::BTreeSet;

/// Single authority for indexes that enforce uniqueness via B-tree entry keys.
pub(super) fn unique_btree_indexes(indexes: &[IndexMeta]) -> impl Iterator<Item = &IndexMeta> {
    indexes
        .iter()
        .filter(|i| i.unique && i.method == IndexMethod::BTree)
}

/// Encode explicit primary-key columns in declaration order, or `None` for rowid tables.
pub(super) fn encode_pk_values(tbl: &TableMeta, values: &[RdbValue]) -> Option<Vec<u8>> {
    if tbl.primary_key_cols.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    encode_order_key_into(&mut out, tbl.primary_key_cols.iter().map(|&i| &values[i]));
    Some(out)
}

/// Build the encoded B-tree index entry key for `values`, preserving composite column order,
/// SQL NULL uniqueness (`None` for unique indexes containing any NULL), and PK suffixing
/// (omitted for unique indexes, appended for non-unique indexes).
pub(super) fn btree_index_key(
    root_db_id: u32,
    tbl: &TableMeta,
    ix: &IndexMeta,
    pk_bytes: &[u8],
    values: &[RdbValue],
) -> RdbResult<Option<Vec<u8>>> {
    if ix.columns.is_empty() {
        return Err(RdbError::internal(format!(
            "index \"{}\" on table \"{}\" has no columns",
            ix.name, tbl.name
        )));
    }
    let col_indices = ix
        .columns
        .iter()
        .map(|cname| {
            tbl.column_index(cname).ok_or_else(|| {
                RdbError::internal(format!(
                    "index \"{}\" references missing column \"{cname}\" on table \"{}\"",
                    ix.name, tbl.name
                ))
            })
        })
        .collect::<RdbResult<Vec<_>>>()?;
    Ok(btree_index_key_for_slots(
        root_db_id,
        ix,
        &col_indices,
        pk_bytes,
        values,
    ))
}

pub(in crate::exec::dml) fn collect_unique_btree_keys(
    dctx: &DmlTableCtx<'_>,
    values: &[RdbValue],
    skip_oids: &BTreeSet<u32>,
) -> RdbResult<Vec<(Vec<u8>, String)>> {
    let mut keys = Vec::new();
    for ix in unique_btree_indexes(dctx.indexes).filter(|ix| !skip_oids.contains(&ix.index_oid)) {
        if let Some(ik) = btree_index_key(dctx.root_db_id, dctx.tbl, ix, &[], values)? {
            keys.push((ik, ix.name.clone()));
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::ColumnDef,
        storage::keys::{encode_order_key, index_entry_key},
    };
    use contracts::rdb::RdbColumnType;

    #[test]
    fn btree_index_key_preserves_order_null_uniqueness_and_pk_suffix() {
        let col = |name: &str| ColumnDef {
            name: name.to_owned(),
            col_type: RdbColumnType::Int4,
            nullable: true,
            default_sql: None,
            is_serial: false,
            is_identity: false,
            is_primary_key: false,
            is_unique: false,
        };
        let tbl = TableMeta {
            table_oid: 7,
            db_id: 3,
            schema_name: "public".to_owned(),
            name: "t".to_owned(),
            owner: String::new(),
            columns: vec![col("a"), col("b")],
            constraints: Vec::new(),
            primary_key_cols: vec![0],
            schema_version: 1,
            created_at_ms: 0,
        };
        let mk_ix = |unique, cols: &[&str]| IndexMeta {
            index_oid: 11,
            db_id: 3,
            schema_name: "public".to_owned(),
            table_oid: 7,
            table_name: "t".to_owned(),
            name: "idx".to_owned(),
            unique,
            method: IndexMethod::BTree,
            columns: cols.iter().map(|s| (*s).to_owned()).collect(),
            vector_op_class: None,
            created_at_ms: 0,
        };
        let pk = encode_order_key(&[RdbValue::Int4(99)]);
        let vals = [RdbValue::Int4(1), RdbValue::Int4(2)];
        let null_vals = [RdbValue::Int4(1), RdbValue::Null];

        // Composite column order is preserved verbatim.
        let ab = btree_index_key(3, &tbl, &mk_ix(true, &["a", "b"]), &pk, &vals).unwrap();
        let ba = btree_index_key(3, &tbl, &mk_ix(true, &["b", "a"]), &pk, &vals).unwrap();
        let expected_ab = index_entry_key(3, 7, 11, &encode_order_key(&vals), None);
        assert_eq!(ab.as_deref(), Some(expected_ab.as_slice()));
        assert_ne!(ab, ba);

        // Unique index with any NULL returns None; non-unique keeps the entry with PK suffix.
        assert_eq!(
            btree_index_key(3, &tbl, &mk_ix(true, &["a", "b"]), &pk, &null_vals).unwrap(),
            None
        );
        let non_uq = btree_index_key(3, &tbl, &mk_ix(false, &["a", "b"]), &pk, &null_vals)
            .unwrap()
            .unwrap();
        assert_eq!(
            non_uq,
            index_entry_key(3, 7, 11, &encode_order_key(&null_vals), Some(&pk))
        );
    }
}
