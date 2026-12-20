//! Shared B-tree secondary index entry key construction.

use crate::{catalog::IndexMeta, storage::keys::encode_key_with_values};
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
    let mut key = encode_key_with_values(
        b'i',
        root_db_id,
        meta.table_oid,
        Some(meta.index_oid),
        col_indices.iter().map(|&i| &values[i]),
        (!meta.unique).then_some(0x00),
    );
    if !meta.unique && !pk_bytes.is_empty() {
        key.reserve_exact(pk_bytes.len());
        key.extend_from_slice(pk_bytes);
    }
    Some(key)
}
