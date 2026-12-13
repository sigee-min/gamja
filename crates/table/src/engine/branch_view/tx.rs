//! Transaction-scoped branch overlay mutation transitions over [`TableWriteTx`].

use crate::{
    engine::{
        codec::{encode_lsi_value, encode_row_for_write_tx},
        write_tx::TableWriteTx,
    },
    keys,
};
use branch::{
    codec::{State, decode_ref_with_format, encode_branch_rewrite},
    keys::{self as br_keys, branch_meta_key, branch_overlay_key, branch_state_key},
};
use contracts::{
    branch::{BranchFrameFormat, BranchId, BranchSelector, BranchStatus},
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

fn write_overlay_kv(
    tx: &mut TableWriteTx,
    branch_id: &BranchId,
    user_key: &[u8],
    val_opt: Option<&[u8]>,
    added_keys: &mut u64,
    history_gen: Option<u64>,
) -> Result<()> {
    let okey = branch_overlay_key(branch_id, user_key)?;
    let previous = tx.get(&okey)?;
    if previous.is_none() {
        *added_keys = added_keys.saturating_add(1);
    }
    if let Some(write_gen) = history_gen {
        let history = br_keys::branch_ohist_key(branch_id, user_key, write_gen)?;
        tx.put_branch_kv(
            &history,
            previous.as_deref().unwrap_or(&br_keys::encode_absent()),
        )?;
    }
    match val_opt {
        Some(v) => tx.put_branch_kv(&okey, &br_keys::encode_live_value(v)?)?,
        None => tx.put_branch_kv(&okey, &br_keys::encode_tombstone())?,
    }
    Ok(())
}

pub(crate) fn apply_branch_transition(
    tx: &mut TableWriteTx,
    branch_id: &BranchId,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
    frame_format: BranchFrameFormat,
) -> Result<()> {
    let snap_gen = branch::view::effective_latest_gen(
        tx.snapshot_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?,
    )?;
    let meta_key = branch_meta_key(branch_id);
    let meta_raw = tx.get(&meta_key)?.ok_or(Error::NotFound)?;
    let (mut meta, stored) = decode_ref_with_format(&meta_raw)?;
    if meta.status != BranchStatus::Active {
        return Err(contracts::table::branch_not_active(branch_id));
    }
    let state_key = branch_state_key(branch_id);
    let mut state = match tx.get(&state_key)? {
        Some(existing) if existing.len() == State::ENCODED_BYTES => State::decode(&existing)?,
        _ => State::default(),
    };
    let write_gen =
        contracts::branch_cow::next_history_generation(snap_gen, state.last_overlay_gen)?;
    let history_gen = branch::view::has_live_child(
        tx.snapshot_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?,
        branch_id,
    )?
    .then_some(write_gen);
    let mut added = 0u64;
    let r_key = keys::row_key(schema.id, key)?;

    if let Some(item) = new_item {
        let extracted = TableKey::from_item(item, &schema.key_schema)?;
        if &extracted != key {
            return Err(Error::InvalidArgument(
                "item primary key attributes do not match target key".into(),
            ));
        }
        let encoded = encode_row_for_write_tx(tx, item, None)?;
        write_overlay_kv(
            tx,
            branch_id,
            &r_key,
            Some(&encoded),
            &mut added,
            history_gen,
        )?;
    } else if old_item.is_some() {
        write_overlay_kv(tx, branch_id, &r_key, None, &mut added, history_gen)?;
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
            if let Some(ok) = &old_k
                && new_k.as_ref() != Some(ok)
            {
                write_overlay_kv(tx, branch_id, ok, None, &mut added, history_gen)?;
            }
            if let (Some(nk), Some(item)) = (&new_k, new_item) {
                let enc = encode_lsi_value(item)?;
                write_overlay_kv(tx, branch_id, nk, Some(&enc), &mut added, history_gen)?;
            }
        }
    }

    meta.overlay_key_count = meta.overlay_key_count.saturating_add(added);
    let encoded_meta = encode_branch_rewrite(&meta, stored, frame_format)?;
    tx.put_branch_kv(&meta_key, &encoded_meta)?;
    state.last_overlay_gen = write_gen;
    tx.put_branch_kv(&state_key, &state.encode())?;
    Ok(())
}
