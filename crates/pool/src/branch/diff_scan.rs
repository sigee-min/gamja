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
use bytes::Bytes;
use contracts::{
    branch::{
        BranchDiffEntry, BranchDiffKind, BranchId, BranchRef, BranchScope, DiffImage, DiffImages,
        DiffKey, MemberService, TypedChange, TypedChangePayload,
    },
    table::TABLE_KEY_PREFIX,
};
use filesystem::objects::{BranchObjectEntry, decode_branch_entry, parse_dataset_obj_key};
use model::{Error, Result};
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
    pub(super) peak_history_keys: usize,
    pub(super) catalog: &'a super::BranchStore,
    pub(super) snap: &'a Snapshot,
    pub(super) registry: &'a MergeApplierRegistry,
    pub(super) source_ref: &'a BranchRef,
    pub(super) detail: bool,
    pub(super) read_only: bool,
    pub(super) decode_payload: bool,
    pub(super) merge_candidates: bool,
    pub(super) restore_cut: Option<u64>,
}

impl<'a> ScanCtx<'a> {
    pub(super) fn new(
        catalog: &'a super::BranchStore,
        snap: &'a Snapshot,
        registry: &'a MergeApplierRegistry,
        source_ref: &'a BranchRef,
    ) -> Self {
        Self {
            history_index_visits: 0,
            peak_history_keys: 0,
            catalog,
            snap,
            registry,
            source_ref,
            detail: false,
            read_only: true,
            decode_payload: false,
            merge_candidates: false,
            restore_cut: None,
        }
    }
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

// Outer None means absent, Some(None) is an explicit tombstone.
type OverlayHead<'a> = Option<Option<&'a [u8]>>;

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

fn classify_typed_change(
    ctx: &ScanCtx<'_>,
    scope: &BranchScope,
    user_key: &[u8],
    (src_val, dst_val): (OverlayHead<'_>, OverlayHead<'_>),
    inherited: &View,
    target_view: Option<&View>,
    emit: bool,
) -> Result<Option<(TypedChange, bool)>> {
    if let Some((dataset_id, obj_key)) = parse_dataset_obj_key(user_key) {
        let main = head_main_object(
            ctx.registry.s3_reader(ctx.merge_candidates)?,
            dataset_id,
            obj_key,
        )?;
        // The overlay is fenced during apply. Revalidate history *after* HEAD so
        // a PUT since the page snapshot cannot become its own inferred base.
        // Later changes are guarded by this HEAD's version in merge_object.
        // HEAD can expose a projected PUT. A check rejects pending approvals under
        // the barrier. Only publication may drain them.
        let fresh = ctx
            .merge_candidates
            .then(|| {
                ctx.catalog
                    .merge_snapshot(dataset_id, obj_key, ctx.read_only)
            })
            .transpose()?;
        let snap = fresh.as_ref().unwrap_or(ctx.snap);
        if let Some(cut) = ctx.restore_cut
            && fresh.is_some()
            && branch::view::changed_after(snap, cut, user_key)?
        {
            return Err(Error::conflict("object changed after safety cut"));
        }
        let base = inherited.get_key(snap, user_key)?;
        let history_changed = ctx.merge_candidates
            && branch::view::changed_after(snap, inherited.as_of_gen, user_key)?;
        // Absence of a post-cut change establishes an unchanged HEAD only
        // while this fork still owns retention for the object's history.
        if ctx.merge_candidates && !history_changed && ctx.restore_cut.is_none() && main.is_some() {
            use contracts::branch_cow::pins::{self, HistoryPinKind, HistoryPinScope};
            let source = ctx.source_ref;
            let pin_scope = if matches!(scope, BranchScope::Bucket(_)) {
                HistoryPinScope::Dataset(dataset_id)
            } else {
                HistoryPinScope::Global
            };
            let pin = pins::key(
                source.base_generation,
                pin_scope,
                HistoryPinKind::Branch,
                &source.branch_id,
            );
            if snap.get(&pin)?.is_none() {
                return Err(Error::conflict("object merge lost its fork history pin"));
            }
        }
        let target = match target_view {
            Some(view) => view.get_key(ctx.snap, user_key)?,
            None => None,
        };
        return classify_s3_change(
            scope,
            ctx,
            (dataset_id, obj_key),
            src_val,
            base.as_deref(),
            target.as_deref(),
            main,
        )
        .map(|change| change.map(|typed| (typed, history_changed)));
    }
    if user_key.starts_with(TABLE_KEY_PREFIX) {
        return classify_table_change(
            ctx,
            user_key,
            src_val,
            dst_val,
            inherited,
            target_view,
            emit && ctx.decode_payload,
        )
        .map(|change| change.map(|typed| (typed, false)));
    }
    Err(Error::InvalidArgument(
        "untyped raw branch key cannot be diffed or merged; only typed service keys are supported"
            .into(),
    ))
}

fn classify_s3_change(
    scope: &BranchScope,
    ctx: &ScanCtx,
    (dataset_id, obj_key): (model::DatasetId, &str),
    src_val: OverlayHead<'_>,
    base: Option<&[u8]>,
    target: Option<&[u8]>,
    main_info: Option<model::ObjectInfo>,
) -> Result<Option<TypedChange>> {
    let merge_candidates = ctx.merge_candidates;
    let bucket = match scope {
        BranchScope::Bucket(b) => b.clone(),
        _ => dataset_id.0.to_string(),
    };
    let main_etag = main_info.as_ref().map(object_info_etag);
    let main_version = main_info.as_ref().map(|info| info.version);
    let main_metadata = main_info
        .as_ref()
        .map(|info| info.application_metadata.as_slice());

    let resolved = src_val.or_else(|| base.map(Some));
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
    let branch_metadata = match resolved {
        Some(_) => receipt.as_ref().map(|_| app_meta.as_slice()),
        None => main_metadata,
    };

    let dst_entry = target.map(decode_branch_entry).transpose()?;
    let (target_etag, target_metadata, _) =
        summarize_s3_entry(dst_entry.as_ref(), &main_etag, main_metadata, &main_info);
    let base_entry = base.map(decode_branch_entry).transpose()?;
    let (base_etag, _, base_image) =
        summarize_s3_entry(base_entry.as_ref(), &main_etag, main_metadata, &main_info);
    let detail = ctx.detail.then(|| {
        let main = main_info
            .as_ref()
            .map_or(DiffImage::Absent, |info| DiffImage::S3Bytes(info.size));
        let branch = if resolved.is_none() {
            main.clone()
        } else {
            receipt
                .as_ref()
                .map_or(DiffImage::Absent, |r| DiffImage::S3Bytes(r.logical_bytes))
        };
        DiffImages {
            main,
            base: base_image,
            branch,
        }
    });
    let change = match diff_kind(branch_etag.as_deref(), target_etag.as_deref()) {
        Some(kind) => kind,
        None if branch_metadata != target_metadata => BranchDiffKind::Modified,
        None if merge_candidates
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
        detail,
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

fn summarize_s3_entry<'a>(
    entry: Option<&'a BranchObjectEntry>,
    main_etag: &Option<String>,
    main_metadata: Option<&'a [u8]>,
    main_info: &Option<model::ObjectInfo>,
) -> (Option<String>, Option<&'a [u8]>, DiffImage) {
    match entry {
        Some(BranchObjectEntry::LiveReceipt {
            receipt,
            application_metadata,
            ..
        }) => (
            Some(model::hex::encode(&receipt.content_hash.0)),
            Some(application_metadata.as_slice()),
            DiffImage::S3Bytes(receipt.logical_bytes),
        ),
        Some(BranchObjectEntry::Deleted) => (None, None, DiffImage::Absent),
        None => (
            main_etag.clone(),
            main_metadata,
            main_info
                .as_ref()
                .map_or(DiffImage::Absent, |info| DiffImage::S3Bytes(info.size)),
        ),
    }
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
    ctx: &ScanCtx<'_>,
    user_key: &[u8],
    src_val: OverlayHead<'_>,
    dst_val: OverlayHead<'_>,
    inherited: &View,
    target_view: Option<&View>,
    decode_payload: bool,
) -> Result<Option<TypedChange>> {
    let decoder = table_decoder(ctx)?;
    let Some(mut decoded) = decoder.decode_row(ctx.snap, user_key, None)? else {
        return Ok(None); // Derived keys are maintained by the service transition.
    };
    let source_main = ctx.source_ref.branch_id.is_main();
    let base = if source_main {
        ctx.snap.get(user_key)?.map(Bytes::from_owner)
    } else {
        inherited.get_key(ctx.snap, user_key)?
    };
    let base = base.as_deref();
    let branch = src_val.unwrap_or(base);
    let base_etag = base.map(branch::codec::row_etag);
    let branch_etag = if branch == base {
        base_etag.clone()
    } else {
        branch.map(branch::codec::row_etag)
    };
    // A historical base may have fallen through to the current image.
    // Resolve main once and share its digest with a main target.
    let digest = |row: &[u8]| {
        [(base, &base_etag), (branch, &branch_etag)]
            .into_iter()
            .find_map(|(known, tag)| tag.as_ref().filter(|_| known == Some(row)))
            .cloned()
            .unwrap_or_else(|| branch::codec::row_etag(row))
    };
    let main_etag = if target_view.is_none() || ctx.merge_candidates {
        ctx.snap.get_with(user_key, |row| Ok(digest(row)))?
    } else {
        None
    };
    let main_changed = ctx.merge_candidates && main_etag != base_etag;
    let target_etag = match (target_view, dst_val) {
        (None, _) => main_etag,
        (Some(_), Some(overlay)) => overlay.map(digest),
        (Some(view), None) => view.get_key(ctx.snap, user_key)?.as_deref().map(digest),
    };

    let change = match diff_kind(branch_etag.as_deref(), target_etag.as_deref()) {
        Some(kind) => kind,
        // An explicit source edit converging with main is still a three-way conflict,
        // even though it is not a display difference.
        None if src_val.is_some() && main_changed => {
            if branch_etag.is_some() {
                BranchDiffKind::Modified
            } else {
                BranchDiffKind::Deleted
            }
        }
        None => return Ok(None),
    };
    let detail = if ctx.detail {
        let image = |raw: Option<&[u8]>| -> Result<DiffImage> {
            let Some(raw) = raw else {
                return Ok(DiffImage::Absent);
            };
            Ok(decoder
                .decode_row(ctx.snap, user_key, Some(raw))?
                .and_then(|row| row.item)
                .map_or(DiffImage::Unavailable, |item| {
                    DiffImage::Table(item).bounded()
                }))
        };
        Some(DiffImages {
            main: ctx
                .snap
                .get_with(user_key, |raw| image(Some(raw)))?
                .unwrap_or(DiffImage::Absent),
            base: image(base)?,
            branch: image(branch)?,
        })
    } else {
        None
    };
    if decode_payload && branch.is_some() {
        decoded = decoder
            .decode_row(ctx.snap, user_key, branch)?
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
        main_etag: target_etag,
    };
    Ok(Some(TypedChange {
        detail,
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
