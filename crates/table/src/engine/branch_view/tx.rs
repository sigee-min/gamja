//! Transaction-scoped branch overlay mutation transitions over [`TableWriteTx`].

use crate::{
    engine::{
        codec::{encode_lsi_value, encode_row_for_write_tx},
        projection::{GsiPage, project_gsi_entries, validate_gsi_key_types},
        write_tx::TableWriteTx,
    },
    keys,
};
use branch::view::OverlayWrite;
use contracts::{
    branch::{BranchFrameFormat, BranchId, BranchSelector},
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
    pub frame_format: BranchFrameFormat,
    pub route: &'a dyn GsiPage,
}

pub(crate) fn apply_branch_transition(
    tx: &mut TableWriteTx,
    transition: BranchTransition<'_>,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<()> {
    let BranchTransition {
        branch_id,
        frame_format,
        route,
    } = transition;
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
    let mut write = OverlayWrite::open(snap, branch_id, frame_format, || {
        contracts::table::branch_not_active(branch_id)
    })?;
    if encoded.is_some() || old_item.is_some() {
        write.stage(keys::row_key(schema.id, key)?, encoded.as_deref())?;
    }

    if !schema.lsis.is_empty() {
        let base_sk = key.sk.as_ref().ok_or_else(|| {
            Error::InvalidArgument("table with LSIs requires a base sort key".into())
        })?;
        for lsi in &schema.lsis {
            let lsi_id = keys::deterministic_index_id(&lsi.name);
            let old_sk = old_item
                .and_then(|item| item.get(&lsi.sort_key.name))
                .and_then(|v| v.as_key_scalar(lsi.sort_key.kind).ok());
            let new_sk = new_item
                .and_then(|item| item.get(&lsi.sort_key.name))
                .map(|v| v.as_key_scalar(lsi.sort_key.kind))
                .transpose()?;
            let old_k = old_sk
                .as_ref()
                .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
                .transpose()?;
            let new_k = new_sk
                .as_ref()
                .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
                .transpose()?;
            if let Some(ok) = old_k
                && new_k.as_ref() != Some(&ok)
            {
                write.stage(ok, None)?;
            }
            if let (Some(nk), Some(item)) = (new_k, new_item) {
                let enc = encode_lsi_value(item)?;
                write.stage(nk, Some(&enc))?;
            }
        }
    }

    project_gsi_entries(
        schema,
        key,
        old_item,
        new_item,
        |owner| route.require_branch_local(owner),
        |key, value| write.stage(key, value.as_deref()),
    )?;

    for (key, value) in write.finish()? {
        tx.put_branch_kv(&key, &value)?;
    }
    Ok(())
}
