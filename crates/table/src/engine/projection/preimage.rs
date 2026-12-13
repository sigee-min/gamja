use crate::{
    engine::{
        codec::{
            declared_bytes, decode_row_from_write_tx_with_limit, decode_slab_row_ptrs,
            row_is_expired, stored_row_logical_bytes,
        },
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::slab::ExtentPtr;
use contracts::table::{Item, MAX_ITEM_BYTES, TableId, TableKey};
use model::Result;

/// The physical row is retained for projections, byte accounting, and Slab release.
#[derive(Default)]
pub(crate) struct RowPreimage {
    pub(crate) item: Option<Item>,
    pub(crate) logical_bytes: usize,
    expired: bool,
    // Keep only the physical slab descriptor for release guards, never inline item bytes.
    pub(in crate::engine) descriptor: Option<Vec<u8>>,
    pub(in crate::engine) releases: Vec<ExtentPtr>,
}

impl RowPreimage {
    // Keep ownership with the transaction's savepoint and commit machinery.
    pub(in crate::engine) fn schedule_releases(&self, tx: &mut TableWriteTx) {
        for &ptr in &self.releases {
            tx.schedule_slab_release(ptr);
        }
    }

    #[cfg(test)]
    pub(crate) fn for_cdc(item: Option<Item>) -> Self {
        Self {
            item,
            ..Self::default()
        }
    }

    pub(crate) fn logical_item(&self) -> Option<&Item> {
        if self.expired {
            None
        } else {
            self.item.as_ref()
        }
    }
}

pub(crate) fn load_row_preimage_tx(
    tx: &TableWriteTx,
    row_key: &[u8],
    max_item_bytes: usize,
) -> Result<RowPreimage> {
    Ok(tx
        .with_value(row_key, |raw| {
            let item = decode_row_from_write_tx_with_limit(tx, raw, max_item_bytes)?;
            let releases = decode_slab_row_ptrs(raw)?;
            let logical_bytes = if releases.is_empty() {
                stored_row_logical_bytes(raw)?
            } else {
                declared_bytes(&releases)?
            };
            Ok(RowPreimage {
                item: Some(item),
                logical_bytes,
                descriptor: (!releases.is_empty()).then(|| raw.to_vec()),
                releases,
                expired: row_is_expired(raw),
            })
        })?
        .unwrap_or_default())
}

/// Reads an existing `Item` at `(table_id, key)` inside `tx`, returning `(old_item, logical_bytes)`.
pub fn load_row_tx(
    tx: &TableWriteTx,
    table_id: TableId,
    key: &TableKey,
) -> Result<Option<(Item, usize)>> {
    load_row_tx_with_limit(tx, table_id, key, MAX_ITEM_BYTES)
}

/// Reads an existing `Item` at `(table_id, key)` inside `tx` enforcing `max_item_bytes`.
pub fn load_row_tx_with_limit(
    tx: &TableWriteTx,
    table_id: TableId,
    key: &TableKey,
    max_item_bytes: usize,
) -> Result<Option<(Item, usize)>> {
    let preimage = load_row_preimage_tx(tx, &keys::row_key(table_id, key)?, max_item_bytes)?;
    Ok(preimage.item.map(|item| (item, preimage.logical_bytes)))
}
