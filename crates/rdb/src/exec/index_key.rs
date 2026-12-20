//! Shared B-tree secondary index entry key construction.

use crate::{
    catalog::IndexMeta,
    storage::keys::{encode_order_key, index_entry_key},
};
use contracts::rdb::RdbValue;

/// Build a secondary B-tree index entry key from pre-resolved column slots.
///
/// Preserves composite column order, skips unique entries containing any SQL NULL,
/// and appends `pk_bytes` only for non-unique indexes.
pub(super) fn btree_index_key_for_slots(
    root_db_id: u32,
    meta: &IndexMeta,
    col_indices: &[usize],
    pk_bytes: &[u8],
    values: &[RdbValue],
) -> Option<Vec<u8>> {
    if meta.unique && col_indices.iter().any(|&i| values[i].is_null()) {
        return None;
    }
    let idx_vals: Vec<RdbValue> = col_indices.iter().map(|&i| values[i].clone()).collect();
    Some(index_entry_key(
        root_db_id,
        meta.table_oid,
        meta.index_oid,
        &encode_order_key(&idx_vals),
        (!meta.unique).then_some(pk_bytes),
    ))
}
