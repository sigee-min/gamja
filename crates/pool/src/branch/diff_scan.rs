#![forbid(unsafe_code)]
//! Typed overlay scanning, key/value decoding, and 3-way base-etag resolution for branch diff/merge.

use super::diff_history::{self, HistoryScan};
use super::{
    appliers::{head_main_object, object_info_etag},
    registry::MergeApplierRegistry,
};
use branch::{
    iter::{RangeScanner, ScanRange},
    keys,
    view::{View, get_branch_from_snapshot},
};
use contracts::{
    branch::{
        BranchDiffEntry, BranchDiffKind, BranchId, BranchRef, BranchScope, DiffKey, MemberService,
        TypedChange, TypedChangePayload,
    },
    table::TABLE_KEY_PREFIX,
};
use model::{Error, Result};
use objects::{BranchObjectEntry, decode_branch_entry, parse_dataset_obj_key};
use volume::Snapshot;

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

pub(super) struct ScanCtx<'a> {
    pub(super) history_index_visits: u64,
    pub(super) store: &'a volume::Store,
    pub(super) snap: &'a Snapshot,
    pub(super) registry: &'a MergeApplierRegistry,
    pub(super) source_ref: &'a BranchRef,
    pub(super) decode_payload: bool,
    pub(super) merge_candidates: bool,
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
    let scope_prefix = match scope {
        BranchScope::Bucket(_) if !target_branch.is_main() => {
            use contracts::branch_cow::{branch_obj_prefix, pins};
            let member = target_ref.as_ref().ok_or(Error::NotFound)?;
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
            let dataset = pins::decode(pin, &[])?.dataset;
            if !ctx.source_ref.branch_id.is_main()
                && ctx
                    .snap
                    .get(&pins::key(
                        ctx.source_ref.base_generation,
                        dataset,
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
    if !ctx.merge_candidates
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
    let mut changes = Vec::with_capacity(limit.min(256));
    let mut last_raw_key = None;
    let mut has_more = false;

    loop {
        src_iter.ensure_buffered()?;
        dst_iter.ensure_buffered()?;
        for iter in &mut extra {
            iter.ensure_buffered()?;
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

        let src_val = take_overlay(&mut src_iter, &user_key)?;
        let dst_val = take_overlay(&mut dst_iter, &user_key)?;
        for iter in &mut extra {
            if iter.head_key() == Some(user_key.as_slice()) {
                iter.discard_head();
            }
        }
        let Some((typed, history_changed)) = classify_typed_change(
            ctx,
            &user_key,
            src_val.as_ref(),
            dst_val.as_ref(),
            &inherited,
            target_view.as_ref(),
        )?
        else {
            continue;
        };
        if changes.len() >= limit {
            has_more = true;
            break;
        }
        last_raw_key = Some(user_key.clone());
        let main_changed = typed.entry.main_etag != typed.entry.base_etag || history_changed;
        changes.push(ScannedChange {
            main_changed,
            raw_key: user_key,
            typed,
        });
    }
    for scanner in extra {
        if let ExtraScanner::Changed(history) = scanner {
            history.finish(&ctx.registry.history, has_more);
        }
    }
    if !ctx.merge_candidates && has_more {
        last_raw_key = last_raw_key.map(|key| [binding.as_slice(), key.as_slice()].concat());
    }
    Ok(ScannedPage {
        changes,
        last_raw_key,
        has_more,
    })
}

type OverlayVal = Option<Vec<u8>>;

fn take_overlay(iter: &mut RangeScanner<'_>, key: &[u8]) -> Result<Option<OverlayVal>> {
    if iter.head_key() != Some(key) {
        return Ok(None);
    }
    let value = iter.head_entry()?.map(|(_, v)| v.map(<[u8]>::to_vec));
    iter.discard_head();
    Ok(value)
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
    fn ensure_buffered(&mut self) -> Result<()> {
        match self {
            Self::Overlay(i) => i.ensure_buffered(),
            Self::Changed(_) => Ok(()),
        }
    }
}

fn classify_typed_change(
    ctx: &mut ScanCtx<'_>,
    user_key: &[u8],
    src_val: Option<&OverlayVal>,
    dst_val: Option<&OverlayVal>,
    inherited: &View,
    target_view: Option<&View>,
) -> Result<Option<(TypedChange, bool)>> {
    if let Some((dataset_id, obj_key)) = parse_dataset_obj_key(user_key) {
        let main = match ctx.registry.s3_objects() {
            Some(objs) => head_main_object(objs.as_ref(), dataset_id, obj_key)?,
            None => None,
        };
        // The overlay is fenced during apply. Revalidate history *after* HEAD so
        // a PUT since the page snapshot cannot become its own inferred base.
        // Later changes are guarded by this HEAD's version in merge_object.
        let fresh = (ctx.merge_candidates && ctx.decode_payload)
            .then(|| ctx.store.snapshot())
            .transpose()?;
        let snap = fresh.as_ref().unwrap_or(ctx.snap);
        let base = inherited.get_key(snap, user_key)?.map(|v| v.to_vec());
        let history_changed = ctx.merge_candidates
            && branch::view::read_base_at(snap, None, inherited.as_of_gen, user_key)?.is_some();
        let target = match target_view {
            Some(view) => view.get_key(ctx.snap, user_key)?.map(|v| v.to_vec()),
            None => None,
        };
        return classify_s3_change(ctx, dataset_id, obj_key, src_val, base, target, main)
            .map(|change| change.map(|typed| (typed, history_changed)));
    }
    if user_key.starts_with(TABLE_KEY_PREFIX) {
        return classify_table_change(ctx, user_key, src_val, dst_val, inherited, target_view)
            .map(|change| change.map(|typed| (typed, false)));
    }
    Err(Error::InvalidArgument(
        "untyped raw branch key cannot be diffed or merged; only typed service keys are supported"
            .into(),
    ))
}

fn classify_s3_change(
    ctx: &mut ScanCtx<'_>,
    dataset_id: model::DatasetId,
    obj_key: &str,
    src_val: Option<&OverlayVal>,
    base: OverlayVal,
    target: OverlayVal,
    main_info: Option<model::ObjectInfo>,
) -> Result<Option<TypedChange>> {
    let bucket = match &ctx.source_ref.scope {
        BranchScope::Bucket(b) => b.clone(),
        _ => dataset_id.0.to_string(),
    };
    let main_etag = main_info.as_ref().map(object_info_etag);
    let main_version = main_info.as_ref().map(|info| info.version);

    let resolved = src_val.or_else(|| base.as_ref().map(|_| &base));
    let (branch_etag, receipt, app_meta) = match resolved {
        Some(Some(raw)) => match decode_branch_entry(raw)? {
            BranchObjectEntry::LiveReceipt {
                receipt,
                application_metadata,
                ..
            } => (
                Some(model::hex::encode(&receipt.content_hash.0)),
                Some(receipt),
                application_metadata,
            ),
            BranchObjectEntry::Deleted => (None, None, Vec::new()),
        },
        Some(None) => (None, None, Vec::new()),
        None => (main_etag.clone(), None, Vec::new()),
    };

    let main_metadata = main_info
        .as_ref()
        .map(|info| info.application_metadata.as_slice());
    let branch_metadata = match resolved {
        Some(_) => receipt.as_ref().map(|_| app_meta.as_slice()),
        None => main_metadata,
    };
    let dst_entry = target.as_deref().map(decode_branch_entry).transpose()?;
    let (target_etag, target_metadata) = match &dst_entry {
        Some(BranchObjectEntry::LiveReceipt {
            receipt,
            application_metadata,
            ..
        }) => (
            Some(model::hex::encode(&receipt.content_hash.0)),
            Some(application_metadata.as_slice()),
        ),
        Some(BranchObjectEntry::Deleted) => (None, None),

        None => (main_etag.clone(), main_metadata),
    };

    let base_etag = match base.as_deref().map(decode_branch_entry).transpose()? {
        Some(BranchObjectEntry::LiveReceipt { receipt, .. }) => {
            Some(model::hex::encode(&receipt.content_hash.0))
        }
        Some(BranchObjectEntry::Deleted) => None,
        None => main_etag.clone(),
    };
    let change = match diff_kind(branch_etag.as_deref(), target_etag.as_deref()) {
        Some(kind) => kind,
        None if branch_metadata != target_metadata => BranchDiffKind::Modified,
        None if ctx.merge_candidates
            && src_val.is_some()
            && (main_etag != base_etag || base.is_some()) =>
        {
            if branch_etag.is_some() {
                BranchDiffKind::Modified
            } else {
                BranchDiffKind::Deleted
            }
        }
        None => return Ok(None),
    };
    let entry = BranchDiffEntry {
        service: MemberService::S3,
        key: DiffKey::S3 {
            bucket: bucket.clone(),
            key: obj_key.to_owned(),
            version_id: main_version.map(|version| version.to_string()),
        },
        change,
        base_etag,
        branch_etag,
        main_etag: target_etag,
    };
    Ok(Some(TypedChange {
        entry,
        payload: TypedChangePayload::S3Object {
            dataset_id,
            bucket,
            key: obj_key.to_owned(),
            receipt,
            application_metadata: app_meta,
            main_version,
        },
    }))
}

fn table_decoder<'a>(ctx: &ScanCtx<'a>) -> Result<&'a dyn super::registry::TableBranchDecoder> {
    ctx.registry
        .table_decoder()
        .map(std::sync::Arc::as_ref)
        .ok_or_else(|| {
            Error::InvalidArgument(
                "no TableBranchDecoder registered for table branch diff/merge".into(),
            )
        })
}

fn classify_table_change(
    ctx: &mut ScanCtx<'_>,
    user_key: &[u8],
    src_val: Option<&OverlayVal>,
    dst_val: Option<&OverlayVal>,
    inherited: &View,
    target_view: Option<&View>,
) -> Result<Option<TypedChange>> {
    let decoder = table_decoder(ctx)?;
    let Some(mut decoded) = decoder.decode_row(ctx.snap, user_key, None)? else {
        return Ok(None); // Derived keys are maintained by the service transition.
    };
    let current = ctx.snap.get(user_key)?;
    let base = if ctx.source_ref.branch_id.is_main() {
        current.as_deref().map(<[u8]>::to_vec)
    } else {
        inherited.get_key(ctx.snap, user_key)?.map(|v| v.to_vec())
    };
    let branch = src_val.cloned().unwrap_or_else(|| base.clone());
    let target = match (target_view, dst_val) {
        (None, _) => current.as_deref().map(<[u8]>::to_vec),
        (Some(_), Some(overlay)) => overlay.clone(),
        (Some(view), None) => view.get_key(ctx.snap, user_key)?.map(|v| v.to_vec()),
    };
    let main_etag = current.as_deref().map(branch::codec::row_etag);
    let base_etag = base.as_deref().map(branch::codec::row_etag);
    let branch_etag = branch.as_deref().map(branch::codec::row_etag);
    let target_etag = target.as_deref().map(branch::codec::row_etag);

    let change = match diff_kind(branch_etag.as_deref(), target_etag.as_deref()) {
        Some(kind) => kind,
        // An explicit source edit converging with main is still a three-way conflict,
        // even though it is not a display difference.
        None if ctx.merge_candidates && src_val.is_some() && main_etag != base_etag => {
            if branch_etag.is_some() {
                BranchDiffKind::Modified
            } else {
                BranchDiffKind::Deleted
            }
        }
        None => return Ok(None),
    };
    if ctx.decode_payload && branch.is_some() {
        decoded = decoder
            .decode_row(ctx.snap, user_key, branch.as_deref())?
            .ok_or_else(|| Error::Corruption("table row decoder changed classification".into()))?;
    }
    let entry = BranchDiffEntry {
        service: MemberService::Table,
        key: DiffKey::Table {
            table: decoded.table_name,
            pk: decoded.pk,
        },
        change,
        base_etag,
        branch_etag,
        main_etag: if target_view.is_none() {
            main_etag
        } else {
            target_etag
        },
    };
    Ok(Some(TypedChange {
        entry,
        payload: TypedChangePayload::TableItem {
            table_id: decoded.table_id,
            key: decoded.key,
            item: decoded.item,
        },
    }))
}

fn diff_kind(branch_etag: Option<&str>, target_etag: Option<&str>) -> Option<BranchDiffKind> {
    match (branch_etag, target_etag) {
        (Some(_), None) => Some(BranchDiffKind::Added),
        (None, Some(_)) => Some(BranchDiffKind::Deleted),
        (Some(b), Some(t)) if b != t => Some(BranchDiffKind::Modified),
        _ => None,
    }
}
