//! Transaction-scoped branch overlay mutation transitions over [`TableWriteTx`].

use crate::{
    engine::{
        codec::encode_row_for_write_tx,
        projection::{project_gsi_entries, project_lsi_entries, validate_gsi_key_types},
        write_tx::TableWriteTx,
    },
    keys,
};
use branch::view::OverlayWrite;
use contracts::{
    branch::{BranchId, BranchSelector},
    table::{Item, TableConflict, TableKey, TableSchema},
};
use model::{Error, Result};

pub(crate) fn require_writable_branch(selector: &BranchSelector) -> Result<BranchId> {
    selector.validate()?;
    if selector.as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate historical as_of branch view".into(),
        ));
    }
    let bid = selector.branch_id()?.unwrap_or_else(BranchId::main);
    if bid.is_main() {
        return Err(Error::InvalidArgument(
            "cannot write branch overlay on reserved 'main' branch".into(),
        ));
    }
    Ok(bid)
}

pub(crate) struct BranchTransition<'a> {
    pub branch_id: &'a BranchId,
}

pub(crate) fn apply_branch_transition(
    tx: &mut TableWriteTx,
    transition: BranchTransition<'_>,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<()> {
    let BranchTransition { branch_id } = transition;
    validate_gsi_key_types(schema, new_item)?;
    let encoded = if let Some(item) = new_item {
        let extracted = TableKey::from_item(item, &schema.key_schema)?;
        if &extracted != key {
            return Err(Error::InvalidArgument(
                "item primary key attributes do not match target key".into(),
            ));
        }
        Some(encode_row_for_write_tx(tx, item, None)?)
    } else {
        None
    };
    let snap = tx
        .snapshot_ref()
        .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
    let mut write = OverlayWrite::open(snap, branch_id, || {
        contracts::table::branch_not_active(branch_id)
    })?;
    if encoded.is_some() || old_item.is_some() {
        write.stage(keys::row_key(schema.id, key)?, encoded.as_deref())?;
    }

    project_lsi_entries(schema, key, old_item, new_item, |key, value| {
        write.stage(key, value.as_deref())
    })?;

    project_gsi_entries(schema, key, old_item, new_item, |key, value| {
        write.stage(key, value.as_deref())
    })?;

    for (key, value) in write.finish()? {
        tx.put_branch_kv(&key, &value)?;
    }
    Ok(())
}
