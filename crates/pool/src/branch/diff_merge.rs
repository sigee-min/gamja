#![forbid(unsafe_code)]
//! `O(|delta|)` branch diff and atomic multi-strategy branch merge.

use super::catalog::{
    BranchPinPresenceCache, has_active_child_branch_snap, read_internal_state_snap,
    read_main_last_write_gen_snap, record_main_preimage_ops,
};
use crate::branch::commit::{
    OwnedKvOp, commit_branch_ops, lock_catalog, lock_overlay, lock_two_overlays,
};
use branch::{
    codec::{State, encode_branch_rewrite},
    iter::{RangeScanner, ScanRange},
    keys::{self, HistoryChangeKind, OverlayEntry},
    view::{get_branch_from_snapshot, read_base_at},
};
use contracts::branch::{
    BranchDiffEntry, BranchDiffKind, BranchFrameFormat, BranchId, BranchRef, BranchStatus,
    DiffBranchReq, MAX_BRANCH_DIFF_LIMIT, MergeBranchReq, MergeConflict, MergeReport,
    MergeStrategy,
};
use contracts::storage::KvDurabilityPort;
use model::{Error, Result};
use std::{cmp::Ordering, sync::Arc};
use volume::{Snapshot, Store};

type OverlayRow = (Vec<u8>, Option<Vec<u8>>);

/// Scan ONLY `\x82br/<source>\0` and `\x82br/<target>\0` overlay key ranges (`O(|delta|)`).
pub(super) fn diff_branches(
    store: &Arc<Store>,
    req: &DiffBranchReq,
) -> Result<Vec<BranchDiffEntry>> {
    let snap = store.snapshot()?;
    let source_ref = get_branch_from_snapshot(&snap, &req.source_branch)?;
    let target_ref = get_branch_from_snapshot(&snap, &req.target_branch)?;
    if req.source_branch == req.target_branch {
        return Ok(Vec::new());
    }
    let prefix_bytes = req
        .prefix_hex
        .as_deref()
        .map(model::hex::decode_vec)
        .transpose()?
        .unwrap_or_default();
    let end_bytes = keys::prefix_end(&prefix_bytes);
    let range = ScanRange {
        start_inclusive: &prefix_bytes,
        end_exclusive: end_bytes.as_deref(),
        after_exclusive: None,
        forward: true,
    };
    let limit = req.limit.unwrap_or(MAX_BRANCH_DIFF_LIMIT);

    let mut src_iter = RangeScanner::new(&snap, &req.source_branch, range)?;
    let mut dst_iter = RangeScanner::new(&snap, &req.target_branch, range)?;
    let mut entries = Vec::new();

    while entries.len() < limit {
        src_iter.ensure_buffered()?;
        dst_iter.ensure_buffered()?;
        enum TakeSide {
            Src,
            Dst,
            Both,
        }
        let side = match (src_iter.head_key(), dst_iter.head_key()) {
            (None, None) => break,
            (Some(_), None) => TakeSide::Src,
            (None, Some(_)) => TakeSide::Dst,
            (Some(sk), Some(dk)) => match sk.cmp(dk) {
                Ordering::Less => TakeSide::Src,
                Ordering::Greater => TakeSide::Dst,
                Ordering::Equal => TakeSide::Both,
            },
        };
        let (user_key, src_val, dst_val) = match side {
            TakeSide::Src => {
                let Some((k, v)) = src_iter.head_entry()? else {
                    break;
                };
                let row = (k.to_vec(), v.map(<[u8]>::to_vec));
                src_iter.discard_head();
                (row.0, Some(row.1), None)
            }
            TakeSide::Dst => {
                let Some((k, v)) = dst_iter.head_entry()? else {
                    break;
                };
                let row = (k.to_vec(), v.map(<[u8]>::to_vec));
                dst_iter.discard_head();
                (row.0, None, Some(row.1))
            }
            TakeSide::Both => {
                let Some((k, sv)) = src_iter.head_entry()? else {
                    break;
                };
                let Some((_, dv)) = dst_iter.head_entry()? else {
                    break;
                };
                let key = k.to_vec();
                let s = sv.map(<[u8]>::to_vec);
                let d = dv.map(<[u8]>::to_vec);
                src_iter.discard_head();
                dst_iter.discard_head();
                (key, Some(s), Some(d))
            }
        };

        if let Some(diff) = classify_diff(
            &snap,
            &source_ref,
            &target_ref,
            &user_key,
            src_val.as_ref(),
            dst_val.as_ref(),
        )? {
            entries.push(diff);
        }
    }
    Ok(entries)
}

fn classify_diff(
    snap: &Snapshot,
    source_ref: &BranchRef,
    target_ref: &BranchRef,
    user_key: &[u8],
    src_val: Option<&Option<Vec<u8>>>,
    dst_val: Option<&Option<Vec<u8>>>,
) -> Result<Option<BranchDiffEntry>> {
    let key_hex = model::hex::encode(user_key);
    let entry = match (src_val, dst_val) {
        (Some(Some(s)), Some(Some(t))) => {
            if s == t {
                return Ok(None);
            }
            BranchDiffEntry {
                key_hex,
                kind: BranchDiffKind::Modified,
                source_size: Some(s.len() as u64),
                target_size: Some(t.len() as u64),
            }
        }
        (Some(Some(s)), Some(None)) => BranchDiffEntry {
            key_hex,
            kind: BranchDiffKind::Added,
            source_size: Some(s.len() as u64),
            target_size: None,
        },
        (Some(None), Some(Some(t))) => BranchDiffEntry {
            key_hex,
            kind: BranchDiffKind::Deleted,
            source_size: None,
            target_size: Some(t.len() as u64),
        },
        (Some(None), Some(None)) => return Ok(None),
        (Some(Some(s)), None) => {
            let base = read_base_at(snap, None, target_ref.base_generation, user_key)?;
            match base {
                Some(bv) if bv.as_ref() == s.as_slice() => return Ok(None),
                Some(bv) => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Modified,
                    source_size: Some(s.len() as u64),
                    target_size: Some(bv.len() as u64),
                },
                None => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Added,
                    source_size: Some(s.len() as u64),
                    target_size: None,
                },
            }
        }
        (Some(None), None) => {
            let base = read_base_at(snap, None, target_ref.base_generation, user_key)?;
            BranchDiffEntry {
                key_hex,
                kind: BranchDiffKind::Deleted,
                source_size: None,
                target_size: base.map(|b| b.len() as u64),
            }
        }
        (None, Some(Some(t))) => {
            let base = read_base_at(snap, None, source_ref.base_generation, user_key)?;
            match base {
                Some(sv) if sv.as_ref() == t.as_slice() => return Ok(None),
                Some(sv) => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Modified,
                    source_size: Some(sv.len() as u64),
                    target_size: Some(t.len() as u64),
                },
                None => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Deleted,
                    source_size: None,
                    target_size: Some(t.len() as u64),
                },
            }
        }
        (None, Some(None)) => {
            let base = read_base_at(snap, None, source_ref.base_generation, user_key)?;
            match base {
                Some(sv) => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Added,
                    source_size: Some(sv.len() as u64),
                    target_size: None,
                },
                None => return Ok(None),
            }
        }
        (None, None) => return Ok(None),
    };
    Ok(Some(entry))
}

/// Atomically merge `source_branch` into `target_branch` through [`KvDurabilityPort`].
pub(super) fn merge_branch(
    store: &Arc<Store>,
    bridge: &dyn KvDurabilityPort,
    pin_cache: &BranchPinPresenceCache,
    req: &MergeBranchReq,
    now_ms: u64,
    frame_format: BranchFrameFormat,
) -> Result<MergeReport> {
    bridge.before_write(0)?;
    let _catalog_guard = lock_catalog();
    let _overlay_locks = if req.target_branch.is_main() {
        (lock_overlay(&req.source_branch), None)
    } else {
        lock_two_overlays(&req.source_branch, &req.target_branch)
    };
    let source_entries = collect_branch_overlay(store, &req.source_branch)?;
    let snap = store.snapshot()?;
    let (mut source_ref, source_state, source_format) =
        load_active_branch_in_snap(&snap, &req.source_branch, "source")?;
    let mut target_branch_state = if req.target_branch.is_main() {
        None
    } else {
        Some(load_active_branch_in_snap(
            &snap,
            &req.target_branch,
            "target",
        )?)
    };

    if req.strategy == MergeStrategy::FastForward {
        check_fast_forward_precondition_snap(
            &snap,
            &req.target_branch,
            &source_ref,
            source_state,
            target_branch_state.as_ref(),
        )?;
    }

    let conflicts = detect_conflicts_in_snap(
        &snap,
        &req.target_branch,
        source_ref.base_generation,
        &source_entries,
    )?;

    if req.strategy == MergeStrategy::FastForward
        && req.target_branch.is_main()
        && !conflicts.is_empty()
    {
        return Err(Error::Conflict(
            "fast-forward merge rejected: main keys changed since branch base generation".into(),
        ));
    }

    if req.strategy == MergeStrategy::FailOnConflict && !conflicts.is_empty() {
        return Ok(conflict_report(req, conflicts, now_ms));
    }

    let write_gen = snap.generation().saturating_add(1);
    let overwritten_keys = conflicts.len() as u64;
    let mut ops = Vec::with_capacity(source_entries.len().saturating_mul(2) + 4);
    let (merged_keys, deleted_keys) = if req.target_branch.is_main() {
        apply_merge_to_main_ops(
            &snap,
            pin_cache,
            &source_entries,
            write_gen,
            now_ms,
            &mut ops,
        )?
    } else if let Some((mut tref, mut tstate, target_format)) = target_branch_state.take() {
        apply_merge_to_branch_ops(
            &snap,
            &req.target_branch,
            &mut tref,
            &mut tstate,
            &source_entries,
            &mut ops,
            (target_format, frame_format),
        )?
    } else {
        (0, 0)
    };

    source_ref.status = BranchStatus::Merged;
    let encoded_src = encode_branch_rewrite(&source_ref, source_format, frame_format)?;
    ops.push(OwnedKvOp::Put(
        keys::branch_meta_key(&req.source_branch),
        encoded_src,
    ));
    drop(snap);

    commit_branch_ops(store, bridge, &ops, true)?;
    Ok(MergeReport {
        source_branch: req.source_branch.clone(),
        target_branch: req.target_branch.clone(),
        strategy: req.strategy,
        merged_keys,
        deleted_keys,
        overwritten_keys,
        conflicts: Vec::new(),
        committed_generation: Some(write_gen),
        merged_at_ms: now_ms,
    })
}

fn conflict_report(
    req: &MergeBranchReq,
    conflicts: Vec<MergeConflict>,
    now_ms: u64,
) -> MergeReport {
    MergeReport {
        source_branch: req.source_branch.clone(),
        target_branch: req.target_branch.clone(),
        strategy: req.strategy,
        merged_keys: 0,
        deleted_keys: 0,
        overwritten_keys: 0,
        conflicts,
        committed_generation: None,
        merged_at_ms: now_ms,
    }
}

fn load_active_branch_in_snap(
    snap: &Snapshot,
    branch_id: &BranchId,
    role: &str,
) -> Result<(BranchRef, State, BranchFrameFormat)> {
    let (branch_ref, stored) = branch::view::stored_branch_from_snapshot(snap, branch_id)?;
    if branch_ref.status != BranchStatus::Active {
        return Err(Error::Conflict(
            format!("{role} branch '{branch_id}' is not active").into(),
        ));
    }
    let state = read_internal_state_snap(snap, branch_id, branch_ref.base_generation)?;
    Ok((branch_ref, state, stored))
}

fn apply_merge_to_main_ops(
    snap: &Snapshot,
    pin_cache: &BranchPinPresenceCache,
    source_entries: &[OverlayRow],
    write_gen: u64,
    now_ms: u64,
    ops: &mut Vec<OwnedKvOp>,
) -> Result<(u64, u64)> {
    let mut merged_keys = 0u64;
    let mut deleted_keys = 0u64;
    let pinned = pin_cache.has_any_pins_snap(snap)?;
    let stamp_marker = pinned && branch::should_stamp_ready_marker(snap)?;
    for (uk, val_opt) in source_entries {
        if pinned {
            let change = if val_opt.is_some() {
                HistoryChangeKind::Put
            } else {
                HistoryChangeKind::Delete
            };
            ops.extend(record_main_preimage_ops(snap, uk, write_gen, change)?);
        }
        match val_opt {
            Some(val) => {
                ops.push(OwnedKvOp::Put(uk.clone(), val.clone()));
                merged_keys = merged_keys.saturating_add(1);
            }
            None => {
                ops.push(OwnedKvOp::Delete(uk.clone()));
                deleted_keys = deleted_keys.saturating_add(1);
            }
        }
    }
    if stamp_marker {
        ops.push(OwnedKvOp::Put(
            keys::HIST_GEN_MARKER.to_vec(),
            keys::HIST_GEN_MARKER_VALUE.to_vec(),
        ));
    }
    ops.push(OwnedKvOp::Put(
        keys::MAIN_LAST_GEN.to_vec(),
        write_gen.to_be_bytes().to_vec(),
    ));
    ops.push(OwnedKvOp::Put(
        keys::branch_ts_key(now_ms, write_gen).to_vec(),
        write_gen.to_be_bytes().to_vec(),
    ));
    Ok((merged_keys, deleted_keys))
}

fn apply_merge_to_branch_ops(
    snap: &Snapshot,
    target_branch: &BranchId,
    tref: &mut BranchRef,
    tstate: &mut State,
    source_entries: &[OverlayRow],
    ops: &mut Vec<OwnedKvOp>,
    (stored, frame_format): (BranchFrameFormat, BranchFrameFormat),
) -> Result<(u64, u64)> {
    let write_gen = tstate
        .last_overlay_gen
        .saturating_add(1)
        .max(snap.generation().saturating_add(1));
    let has_children = has_active_child_branch_snap(snap, target_branch)?;
    let mut merged_keys = 0u64;
    let mut deleted_keys = 0u64;
    for (uk, val_opt) in source_entries {
        let okey = keys::branch_overlay_key(target_branch, uk)?;
        let prev = if has_children {
            let existing = snap.get(&okey)?;
            let hist_val = match &existing {
                Some(raw) => {
                    let _ = keys::decode_overlay_value(raw)?;
                    raw.to_vec()
                }
                None => keys::encode_absent().to_vec(),
            };
            ops.push(OwnedKvOp::Put(
                keys::branch_ohist_key(target_branch, uk, write_gen)?,
                hist_val,
            ));
            existing.is_none()
        } else {
            snap.get_with(&okey, |_| Ok(()))?.is_none()
        };
        if prev {
            tref.overlay_key_count = tref.overlay_key_count.saturating_add(1);
        }
        match val_opt {
            Some(val) => {
                ops.push(OwnedKvOp::Put(okey, keys::encode_live_value(val)?));
                merged_keys = merged_keys.saturating_add(1);
            }
            None => {
                ops.push(OwnedKvOp::Put(okey, keys::encode_tombstone().to_vec()));
                deleted_keys = deleted_keys.saturating_add(1);
            }
        }
    }
    tstate.last_overlay_gen = write_gen;
    let encoded_tref = encode_branch_rewrite(tref, stored, frame_format)?;
    ops.push(OwnedKvOp::Put(
        keys::branch_meta_key(target_branch),
        encoded_tref,
    ));
    ops.push(OwnedKvOp::Put(
        keys::branch_state_key(target_branch),
        tstate.encode().to_vec(),
    ));
    Ok((merged_keys, deleted_keys))
}

fn check_fast_forward_precondition_snap(
    snap: &Snapshot,
    target_branch: &BranchId,
    source_ref: &BranchRef,
    source_state: State,
    target_state_opt: Option<&(BranchRef, State, BranchFrameFormat)>,
) -> Result<()> {
    if target_branch.is_main() {
        let current_main_gen = read_main_last_write_gen_snap(snap)?;
        let effective_base_main_gen = source_state
            .base_main_write_gen
            .min(source_ref.base_generation);
        if current_main_gen > effective_base_main_gen {
            return Err(Error::Conflict(
                "fast-forward merge rejected: main changed since branch point".into(),
            ));
        }
        return Ok(());
    }
    let Some((tref, tstate, _)) = target_state_opt else {
        return Err(Error::NotFound);
    };
    let same_lineage = source_ref.parent_branch.as_ref() == Some(target_branch);
    let target_mutated = if same_lineage {
        tstate.last_overlay_gen > source_state.base_target_overlay_gen
    } else {
        tref.overlay_key_count > 0 || tstate.last_overlay_gen > 0
    };
    if target_mutated {
        return Err(Error::Conflict(
            "fast-forward merge rejected: target branch overlay changed since branch point".into(),
        ));
    }
    Ok(())
}

fn detect_conflicts_in_snap(
    snap: &Snapshot,
    target_branch: &BranchId,
    source_base_gen: u64,
    source_entries: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<Vec<MergeConflict>> {
    let mut conflicts = Vec::new();
    for (uk, src_val) in source_entries {
        let source_kind = if src_val.is_some() {
            BranchDiffKind::Modified
        } else {
            BranchDiffKind::Deleted
        };
        let source_size = src_val.as_ref().map(|v| v.len() as u64);

        if target_branch.is_main() {
            if main_key_changed_since_snap(snap, uk, source_base_gen)? {
                let cur_target = snap.get(uk)?;
                if cur_target.as_deref() != src_val.as_deref() {
                    conflicts.push(MergeConflict {
                        key_hex: model::hex::encode(uk),
                        source_kind,
                        source_size,
                        target_size: cur_target.map(|v| v.len() as u64),
                        reason: "key modified on main since branch point".into(),
                    });
                }
            }
        } else {
            let okey = keys::branch_overlay_key(target_branch, uk)?;
            if let Some(raw_target) = snap.get(&okey)? {
                let target_val = match keys::decode_overlay_value(&raw_target)? {
                    OverlayEntry::Live(bytes) => Some(bytes),
                    OverlayEntry::Tombstone => None,
                };
                if target_val != src_val.as_deref() {
                    conflicts.push(MergeConflict {
                        key_hex: model::hex::encode(uk),
                        source_kind,
                        source_size,
                        target_size: target_val.map(|v| v.len() as u64),
                        reason: format!(
                            "overlapping key modified in both source and target '{}' overlays",
                            target_branch
                        ),
                    });
                }
            }
        }
    }
    Ok(conflicts)
}

fn main_key_changed_since_snap(
    snap: &Snapshot,
    user_key: &[u8],
    source_base_gen: u64,
) -> Result<bool> {
    let hist_prefix = keys::branch_hist_prefix(user_key)?;
    if !snap.may_contain_prefix(&hist_prefix) {
        return Ok(false);
    }
    let initial_after = keys::branch_hist_key(user_key, source_base_gen)?;
    let changed = volume::PageCursorIter::from_fetcher(
        &hist_prefix,
        8,
        |after: Option<&[u8]>, limit: usize| {
            snap.scan_prefix(&hist_prefix, after.or(Some(&initial_after)), limit)
        },
    )
    .visit_until(|hk, _| {
        let (hk_user, write_gen) = keys::decode_branch_hist_key(hk)?;
        if hk_user == user_key && write_gen > source_base_gen {
            return Ok(std::ops::ControlFlow::Break(true));
        }
        Ok(std::ops::ControlFlow::Continue(()))
    })?
    .unwrap_or(false);
    Ok(changed)
}

fn collect_branch_overlay(store: &Arc<Store>, branch_id: &BranchId) -> Result<Vec<OverlayRow>> {
    let snap = store.snapshot()?;
    let prefix = keys::branch_overlay_prefix(branch_id);
    let mut entries = Vec::new();
    crate::scan_prefix_paged(&snap, &prefix).visit(|k, v| {
        if let Some(uk) = k.strip_prefix(prefix.as_slice()) {
            let decoded = match keys::decode_overlay_value(v)? {
                OverlayEntry::Live(bytes) => Some(bytes.to_vec()),
                OverlayEntry::Tombstone => None,
            };
            entries.push((uk.to_vec(), decoded));
        }
        Ok(())
    })?;
    Ok(entries)
}
