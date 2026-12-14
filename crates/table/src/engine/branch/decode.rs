//! Typed decoding of `\x82tbl/<tid>/row/...` branch overlay entries for diff and merge.

use crate::{
    engine::{
        TableEngine, codec::decode_row_from_snapshot_with_limit,
        projection::validate_key_against_schema, schema_cache::global_table_name_key,
    },
    expr::update::seed_item_from_key,
    keys,
};
use contracts::{
    branch_merge::DecodedTableRow,
    table::{TableId, TableKey},
};
use model::{Error, Result};
use volume::Snapshot;

/// Resolve the row range for a named table from the snapshot being diffed.
pub fn branch_row_prefix(snap: &Snapshot, table: &str) -> Result<Vec<u8>> {
    let id = snap
        .get_with(&global_table_name_key(table)?, model::binary::read_u64_be)?
        .ok_or(Error::NotFound)?;
    keys::row_prefix(TableId(id))
}

impl TableEngine {
    /// Resolve a parsed primary row against the same snapshot as its payload.
    pub fn decode_branch_row(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        key: TableKey,
        raw_value: Option<&[u8]>,
    ) -> Result<DecodedTableRow> {
        let schema = self.get_table_schema_from_snap(snap, table_id)?;
        // Merge admission decodes keys without payloads, including tombstones.
        validate_key_against_schema(&key, &schema.key_schema)?;
        let pk = seed_item_from_key(&key, &schema.key_schema);
        let item = match raw_value {
            Some(bytes) => Some(decode_row_from_snapshot_with_limit(
                snap,
                self.slab_port().as_ref(),
                bytes,
                contracts::table::MAX_ITEM_BYTES,
            )?),
            None => None,
        };
        Ok(DecodedTableRow {
            table_id,
            table_name: schema.name.as_str().to_owned(),
            key,
            pk,
            item,
        })
    }
}
