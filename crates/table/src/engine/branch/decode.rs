//! Typed decoding of `\x82tbl/<tid>/row/...` branch overlay entries for diff and merge.

use crate::{
    engine::{
        TableEngine, codec::decode_row_from_snapshot_with_limit,
        projection::validate_key_against_schema, schema_cache::global_table_name_key,
    },
    expr::update::seed_item_from_key,
    keys,
};
use contracts::table::{Item, TABLE_KEY_PREFIX, TableId, TableKey};
use model::{Error, Result};
use volume::Snapshot;

const ROW_TAG: &[u8] = b"/row/";

/// Decoded primary table row key and optional decoded item from a branch overlay snapshot.
#[derive(Clone, Debug)]
pub struct DecodedBranchRow {
    pub table_id: TableId,
    pub table_name: String,
    pub key: TableKey,
    pub pk: Item,
    pub item: Option<Item>,
}

/// Extract the [`TableId`] from a `\x82tbl/<table_id_be>/row/...` key, returning `None` for
/// non-row keys (e.g. derived `/lsi/`, `/gsi/`, `/ttl/`, `/cdc/` keys).
pub fn parse_row_key_table_id(raw_key: &[u8]) -> Option<TableId> {
    let rest = raw_key.strip_prefix(TABLE_KEY_PREFIX)?;
    if rest.len() < 8 + ROW_TAG.len() || &rest[8..8 + ROW_TAG.len()] != ROW_TAG {
        return None;
    }
    let tid = model::binary::read_u64_be(&rest[..8]).ok()?;
    Some(TableId(tid))
}

/// Resolve the row range for a named table from the snapshot being diffed.
pub fn branch_row_prefix(snap: &Snapshot, table: &str) -> Result<Vec<u8>> {
    let id = snap
        .get_with(&global_table_name_key(table)?, model::binary::read_u64_be)?
        .ok_or(Error::NotFound)?;
    keys::row_prefix(TableId(id))
}

impl TableEngine {
    /// Decode a raw `\x82tbl/<tid>/row/...` key (and optional encoded row bytes) from `snap`.
    /// Returns `Ok(None)` for derived non-row table keys such as `/lsi/` index entries.
    pub fn decode_branch_row(
        &self,
        snap: &Snapshot,
        raw_key: &[u8],
        raw_value: Option<&[u8]>,
    ) -> Result<Option<DecodedBranchRow>> {
        let Some(table_id) = parse_row_key_table_id(raw_key) else {
            return Ok(None);
        };
        let key = keys::decode_row_key(table_id, raw_key)?;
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
        Ok(Some(DecodedBranchRow {
            table_id,
            table_name: schema.name.as_str().to_owned(),
            key,
            pk,
            item,
        }))
    }
}
