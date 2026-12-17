//! Validate every page before a destructive pass under the store commit guard.
use super::*;
use std::ops::ControlFlow;

fn visit(
    snap: &Snapshot,
    prefix: &[u8],
    mut check: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    visit_prefix_stream(
        snap,
        None,
        None,
        prefix,
        DELETE_BATCH_LIMIT,
        |key, value| {
            check(key, value)?;
            Ok(ControlFlow::Continue(()))
        },
    )
}

pub(crate) fn rows(snap: &Snapshot, branch: Option<&str>, prefix: &[u8]) -> Result<()> {
    if let Some(name) = branch {
        // Inherited rows are only masked. Only the overlay owns references here.
        return overlay(
            snap,
            &bkeys::branch_overlay_key(&BranchId::parse(name)?, prefix)?,
            false,
        );
    }
    visit(snap, prefix, |k, v| {
        if is_rdb_row_key(k) {
            Retirement::default().collect(snap, k, v)?;
        }
        Ok(())
    })
}

pub(super) fn overlay(snap: &Snapshot, prefix: &[u8], history: bool) -> Result<()> {
    visit(snap, prefix, |k, v| {
        collect_overlay(&mut Retirement::default(), snap, k, v, history)
    })
}

pub(super) fn collect_overlay(
    page: &mut Retirement,
    snap: &Snapshot,
    k: &[u8],
    v: &[u8],
    history: bool,
) -> Result<()> {
    let (owner, row) = if history {
        let (branch, key, _) = bkeys::decode_branch_ohist_key(k)?;
        (
            bkeys::branch_overlay_key(&branch, &key)?,
            is_rdb_row_key(&key),
        )
    } else {
        (
            k.to_vec(),
            is_rdb_row_key(bkeys::decode_branch_overlay_key(k)?.1),
        )
    };
    if row && let bkeys::OverlayHistoryEntry::Live(raw) = bkeys::decode_overlay_history_value(v)? {
        page.collect(snap, &owner, raw)?;
    }
    Ok(())
}

pub(crate) fn history(snap: &Snapshot, floor: Option<u64>) -> Result<()> {
    branch::require_ordered_history(snap)?;
    visit(snap, &bkeys::history_namespace(RDB_NS_PREFIX), |k, v| {
        let (key, generation) = bkeys::decode_branch_hist_key(k)?;
        if floor.is_none_or(|min| generation <= min)
            && is_rdb_row_key(&key)
            && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(v)?
        {
            Retirement::default().collect(snap, &key, raw)?;
        }
        Ok(())
    })
}

pub(super) fn after_unpin(snap: &Snapshot, pin: &[u8]) -> Result<Option<u64>> {
    // Subtract exactly one occurrence only if the targeted pin exists.
    // Equal-generation anchors, including dataset pins, still protect history.
    let mut remove = snap
        .get(pin)?
        .map(|value| contracts::branch_cow::pins::decode(pin, &value).map(|p| p.generation))
        .transpose()?;
    let mut floor: Option<u64> = None;
    branch::history_pins::visit_history_pins(snap, now_ms(), |generation| {
        if remove == Some(generation) {
            remove = None;
        } else {
            floor = Some(floor.map_or(generation, |old| old.min(generation)));
        }
        Ok(())
    })?;
    history(snap, floor)?;
    Ok(floor)
}
