#![forbid(unsafe_code)]
//! Typed overlay scanning, key/value decoding, and 3-way base-etag resolution for branch diff/merge.

mod classify;

use super::diff_history::{self, HistoryScan};
use branch::{
    iter::{RangeScanner, ScanRange},
    keys,
    view::{View, get_branch_from_snapshot},
};
pub(super) use classify::ScanCtx;
use classify::{OverlayHead, classify_typed_change, table_decoder};
use contracts::{
    branch::{BranchId, BranchScope, TypedChange, TypedChangePayload},
    table::TABLE_KEY_PREFIX,
};
use model::{Error, Result};

pub(super) struct ScannedPage {
    pub(super) changes: Vec<ScannedChange>,
    pub(super) last_raw_key: Option<Vec<u8>>,
    pub(super) has_more: bool,
}

pub(super) struct ScannedChange {
    pub(super) raw_key: Vec<u8>,
    pub(super) typed: TypedChange,
    pub(super) main_changed: bool,
}

pub(super) fn scan_typed_page(
    ctx: &mut ScanCtx<'_>,
    target_branch: &BranchId,
    after_exclusive: Option<&[u8]>,
    limit: usize,
) -> Result<ScannedPage> {
    let target_ref = (!target_branch.is_main())
        .then(|| get_branch_from_snapshot(ctx.snap, target_branch))
        .transpose()?;
    let scope = match (&ctx.source_ref.scope, target_ref.as_ref().map(|b| &b.scope)) {
        (source, Some(target))
            if !ctx.source_ref.branch_id.is_main()
                && source != target
                && (matches!(source, BranchScope::Table(_) | BranchScope::Bucket(_))
                    || matches!(target, BranchScope::Table(_) | BranchScope::Bucket(_))) =>
        {
            return Err(Error::InvalidArgument(
                "branch diff requires matching scopes".into(),
            ));
        }
        (_, Some(target)) if ctx.source_ref.branch_id.is_main() => target,
        (source, _) => source,
    };
    // Even an empty bucket page can lead to a durable merge fence.
    if ctx.merge_candidates && matches!(scope, BranchScope::Bucket(_)) {
        ctx.registry.s3_reader(true)?;
    }
    let scope_prefix = match scope {
        BranchScope::Bucket(_) if ctx.restore_cut.is_some() || !target_branch.is_main() => {
            use contracts::branch_cow::{branch_obj_prefix, pins};
            let member = target_ref.as_ref().unwrap_or(ctx.source_ref);
            let pin_keys = super::catalog::matching_history_pin_keys(
                ctx.snap,
                member.base_generation,
                &member.branch_id,
                pins::HistoryPinKind::Branch,
            )?;
            let [pin] = pin_keys.as_slice() else {
                return Err(Error::Conflict(
                    "bucket diff requires one scoped history pin".into(),
                ));
            };
            let Some(dataset) = pins::decode(pin, &[])?.scope.dataset() else {
                return Err(Error::Conflict(
                    "bucket diff requires one scoped history pin".into(),
                ));
            };
            if !ctx.source_ref.branch_id.is_main()
                && ctx
                    .snap
                    .get(&pins::key(
                        ctx.source_ref.base_generation,
                        pins::HistoryPinScope::Dataset(dataset),
                        pins::HistoryPinKind::Branch,
                        &ctx.source_ref.branch_id,
                    ))?
                    .is_none()
            {
                return Err(Error::Conflict(
                    "bucket pins refer to different datasets".into(),
                ));
            }
            Some(branch_obj_prefix(dataset))
        }
        BranchScope::Table(name) => Some(table_decoder(ctx)?.row_prefix(ctx.snap, name)?),
        _ => None,
    };
    let binding = diff_history::binding(
        ctx.source_ref,
        target_ref.as_ref(),
        scope_prefix.as_deref().unwrap_or_default(),
    );
    let after_exclusive = if ctx.merge_candidates {
        after_exclusive
    } else {
        after_exclusive
            .map(|cursor| {
                cursor
                    .strip_prefix(binding.as_slice())
                    .filter(|key| !key.is_empty())
                    .ok_or_else(|| {
                        Error::InvalidArgument(
                            "diff cursor does not match branch scope or pins".into(),
                        )
                    })
            })
            .transpose()?
    };
    let range_end = scope_prefix.as_deref().and_then(keys::prefix_end);
    let range = ScanRange {
        start_inclusive: scope_prefix.as_deref().unwrap_or_default(),
        end_exclusive: range_end.as_deref(),
        after_exclusive,
        forward: true,
    };
    let source_view = View::open_branch(ctx.snap, &ctx.source_ref.branch_id, None)?;
    // Main is read directly from the page snapshot. Only a branch target needs
    // overlay resolution and a historical generation.
    let target_view = target_ref
        .as_ref()
        .map(|_| View::open_branch(ctx.snap, target_branch, None))
        .transpose()?;
    let mut src_iter = RangeScanner::new(ctx.snap, &ctx.source_ref.branch_id, range)?;
    let mut dst_iter = RangeScanner::new(ctx.snap, target_branch, range)?;
    let mut extra = Vec::new();
    let table_end = keys::prefix_end(TABLE_KEY_PREFIX);
    if ctx.restore_cut.is_some() {
        // Resolve the pinned historical image, including deleted keys. The
        // ordinary merge cursor and service appliers still own publication.
        let prefix = scope_prefix
            .as_deref()
            .ok_or_else(|| Error::conflict("unscoped restore"))?;
        extra.push(ExtraScanner::Changed(HistoryScan::open(
            ctx,
            binding,
            prefix,
            source_view.as_of_gen,
            None,
            after_exclusive,
        )?));
    } else if !ctx.merge_candidates
        && let Some(target_view) = &target_view
        && matches!(
            scope,
            BranchScope::Table(_) | BranchScope::Namespace(_) | BranchScope::Bucket(_)
        )
    {
        let scope_range = if scope_prefix.is_some() {
            range
        } else {
            ScanRange {
                start_inclusive: TABLE_KEY_PREFIX,
                end_exclusive: table_end.as_deref(),
                ..range
            }
        };
        // Distinct historical bases can differ without a top-level overlay. Enumerate the
        // ancestor overlays and history candidates, not the whole live table.
        for view in [&source_view, target_view] {
            for (id, cutoff) in view.chain.iter().zip(&view.overlay_cutoffs).skip(1) {
                extra.push(ExtraScanner::Overlay(Box::new(RangeScanner::new_at(
                    ctx.snap,
                    id,
                    *cutoff,
                    scope_range,
                )?)));
            }
        }
        if ctx.source_ref.branch_id.is_main() || source_view.as_of_gen != target_view.as_of_gen {
            let min_gen = if ctx.source_ref.branch_id.is_main() {
                target_view.as_of_gen
            } else {
                source_view.as_of_gen.min(target_view.as_of_gen)
            };
            let max_gen = (!ctx.source_ref.branch_id.is_main())
                .then(|| source_view.as_of_gen.max(target_view.as_of_gen));
            let history_prefix = scope_prefix.as_deref().unwrap_or(TABLE_KEY_PREFIX);
            extra.push(ExtraScanner::Changed(HistoryScan::open(
                ctx,
                binding,
                history_prefix,
                min_gen,
                max_gen,
                after_exclusive,
            )?));
        }
    }
    let mut inherited = source_view.clone();
    if !inherited.chain.is_empty() {
        inherited.chain.remove(0);
        inherited.overlay_cutoffs.remove(0);
    }
    // Reserve a worst-case logical body before decoding a table put. A full
    // page still classifies lookahead, but never loads its slab. Display and
    // preflight scans carry only keys, as do deletes.
    const TABLE_BODY_BUDGET: usize = 4 * 1024 * 1024;
    const BODY: usize = contracts::table::MAX_ITEM_BYTES;
    const _: () = assert!(BODY <= TABLE_BODY_BUDGET);
    let mut remaining = TABLE_BODY_BUDGET;
    let mut changes = Vec::with_capacity(limit.min(256));
    let mut has_more = false;

    loop {
        src_iter.ensure_buffered()?;
        dst_iter.ensure_buffered()?;
        for iter in &mut extra {
            iter.ensure_buffered(ctx)?;
        }
        let Some(user_key) = src_iter
            .head_key()
            .into_iter()
            .chain(dst_iter.head_key())
            .chain(extra.iter().filter_map(ExtraScanner::head_key))
            .min()
            .map(<[u8]>::to_vec)
        else {
            break;
        };

        // Heads own the page leases. Classify while both are still buffered,
        // then advance every matching stream even for a filtered-out row.
        let src_val = overlay_head(&src_iter, &user_key)?;
        let dst_val = overlay_head(&dst_iter, &user_key)?;
        let emit =
            changes.len() < limit && (remaining >= BODY || !user_key.starts_with(TABLE_KEY_PREFIX));
        let classified = classify_typed_change(
            ctx,
            scope,
            &user_key,
            (
                if ctx.restore_cut.is_some() {
                    None
                } else {
                    src_val
                },
                dst_val,
            ),
            &inherited,
            target_view.as_ref(),
            emit,
        )?;
        if src_val.is_some() {
            src_iter.discard_head();
        }
        if dst_val.is_some() {
            dst_iter.discard_head();
        }
        for iter in &mut extra {
            if iter.head_key() == Some(user_key.as_slice()) {
                iter.discard_head();
            }
        }
        let Some((mut typed, history_changed)) = classified else {
            continue;
        };
        if !emit {
            has_more = true;
            break;
        }
        let main_changed = if let Some(cut) = ctx.restore_cut {
            // A rollback targets the historical image, but compares against
            // the safety image. The applier rechecks this ETag or HEAD version.
            if branch::view::changed_after(ctx.snap, cut, &user_key)? {
                return Err(Error::conflict("main changed after safety cut"));
            }
            typed.entry.base_etag.clone_from(&typed.entry.main_etag);
            false
        } else {
            typed.entry.main_etag != typed.entry.base_etag || history_changed
        };
        if let TypedChangePayload::TableItem {
            item: Some(item), ..
        } = &typed.payload
        {
            remaining -= contracts::table::validated_item_bytes(item, BODY)?;
        }
        changes.push(ScannedChange {
            main_changed,
            raw_key: user_key,
            typed,
        });
    }
    if changes.is_empty() {
        branch::change_index::require_history_index(ctx.snap)?;
    }
    for scanner in extra {
        if let ExtraScanner::Changed(history) = scanner {
            history.finish(has_more);
        }
    }
    let last_raw_key = changes.last().map(|change| {
        if !ctx.merge_candidates && has_more {
            [binding.as_slice(), change.raw_key.as_slice()].concat()
        } else {
            change.raw_key.clone()
        }
    });
    Ok(ScannedPage {
        changes,
        last_raw_key,
        has_more,
    })
}

fn overlay_head<'a>(iter: &'a RangeScanner<'_>, key: &[u8]) -> Result<OverlayHead<'a>> {
    if iter.head_key() != Some(key) {
        return Ok(None);
    }
    Ok(iter.head_entry()?.map(|(_, value)| value))
}

enum ExtraScanner<'a> {
    Overlay(Box<RangeScanner<'a>>),
    Changed(HistoryScan),
}
impl ExtraScanner<'_> {
    fn head_key(&self) -> Option<&[u8]> {
        match self {
            Self::Overlay(i) => i.head_key(),
            Self::Changed(keys) => keys.head(),
        }
    }
    fn discard_head(&mut self) {
        match self {
            Self::Overlay(i) => i.discard_head(),
            Self::Changed(keys) => {
                keys.advance();
            }
        }
    }
    fn ensure_buffered(&mut self, ctx: &mut ScanCtx<'_>) -> Result<()> {
        match self {
            Self::Overlay(i) => i.ensure_buffered(),
            Self::Changed(keys) => keys.ensure_buffered(ctx),
        }
    }
}
