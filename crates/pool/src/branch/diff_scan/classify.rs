#![forbid(unsafe_code)]
//! Typed change classification for branch diff/merge scanning (S3 objects and table rows).

use crate::branch::{
    BranchStore,
    appliers::{head_main_object, object_info_etag},
    registry::{MergeApplierRegistry, TableBranchDecoder},
};
use branch::view::View;
use bytes::Bytes;
use contracts::{
    branch::{
        BranchDiffEntry, BranchDiffKind, BranchRef, BranchScope, DiffImage, DiffImages, DiffKey,
        MemberService, TypedChange, TypedChangePayload,
    },
    table::TABLE_KEY_PREFIX,
};
use filesystem::objects::{BranchObjectEntry, decode_branch_entry, parse_dataset_obj_key};
use model::{Error, Result};
use volume::Snapshot;

// Outer None means absent, Some(None) is an explicit tombstone.
pub(super) type OverlayHead<'a> = Option<Option<&'a [u8]>>;

pub(in crate::branch) struct ScanCtx<'a> {
    pub(in crate::branch) history_index_visits: u64,
    pub(in crate::branch) peak_history_keys: usize,
    pub(in crate::branch) catalog: &'a BranchStore,
    pub(in crate::branch) snap: &'a Snapshot,
    pub(in crate::branch) registry: &'a MergeApplierRegistry,
    pub(in crate::branch) source_ref: &'a BranchRef,
    pub(in crate::branch) detail: bool,
    pub(in crate::branch) read_only: bool,
    pub(in crate::branch) decode_payload: bool,
    pub(in crate::branch) merge_candidates: bool,
    pub(in crate::branch) restore_cut: Option<u64>,
}

impl<'a> ScanCtx<'a> {
    pub(in crate::branch) fn new(
        catalog: &'a BranchStore,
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

pub(super) fn classify_typed_change(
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
    ctx: &ScanCtx<'_>,
    (dataset_id, obj_key): (model::DatasetId, &str),
    src_val: OverlayHead<'_>,
    base: Option<&[u8]>,
    target: Option<&[u8]>,
    main_info: Option<model::ObjectInfo>,
) -> Result<Option<TypedChange>> {
    let main_etag = main_info.as_ref().map(object_info_etag);
    let main_info = main_info.as_ref();
    let main_etag_ref = main_etag.as_deref();
    let branch_entry = match src_val.or_else(|| base.map(Some)) {
        Some(Some(raw)) => Some(decode_branch_entry(raw)?),
        Some(None) => Some(BranchObjectEntry::Deleted),
        None => None,
    };
    let dst_entry = target.map(decode_branch_entry).transpose()?;
    let base_entry = base.map(decode_branch_entry).transpose()?;
    let (branch_etag, branch_metadata, branch_image) =
        summarize_s3_entry(branch_entry.as_ref(), main_etag_ref, main_info);
    let (target_etag, target_metadata, _) =
        summarize_s3_entry(dst_entry.as_ref(), main_etag_ref, main_info);
    let (base_etag, _, base_image) =
        summarize_s3_entry(base_entry.as_ref(), main_etag_ref, main_info);
    let convergent =
        ctx.merge_candidates && src_val.is_some() && (main_etag != base_etag || base.is_some());
    let Some(change) = diff_kind(
        branch_etag.as_deref(),
        target_etag.as_deref(),
        branch_metadata != target_metadata,
        convergent,
    ) else {
        return Ok(None);
    };
    let bucket = match scope {
        BranchScope::Bucket(b) => b.clone(),
        _ => dataset_id.0.to_string(),
    };
    let main_version = main_info.map(|info| info.version);
    let detail = ctx.detail.then(|| DiffImages {
        main: main_info.map_or(DiffImage::Absent, |i| DiffImage::S3Bytes(i.size)),
        base: base_image,
        branch: branch_image,
    });
    let (receipt, application_metadata) = match branch_entry {
        Some(BranchObjectEntry::LiveReceipt {
            receipt,
            application_metadata,
            ..
        }) => (Some(receipt), application_metadata),
        _ => (None, Vec::new()),
    };
    let entry = BranchDiffEntry {
        service: MemberService::S3,
        key: DiffKey::S3 {
            bucket: bucket.clone(),
            key: obj_key.to_owned(),
            version_id: main_version.map(|v| v.to_string()),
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
            application_metadata,
            main_version,
        },
    }))
}

fn summarize_s3_entry<'a>(
    entry: Option<&'a BranchObjectEntry>,
    main_etag: Option<&str>,
    main_info: Option<&'a model::ObjectInfo>,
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
            main_etag.map(str::to_owned),
            main_info.map(|i| i.application_metadata.as_slice()),
            main_info.map_or(DiffImage::Absent, |i| DiffImage::S3Bytes(i.size)),
        ),
    }
}

pub(super) fn table_decoder<'a>(ctx: &ScanCtx<'a>) -> Result<&'a dyn TableBranchDecoder> {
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
    let base = if ctx.source_ref.branch_id.is_main() {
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
    // An explicit source edit converging with main is still a three-way conflict,
    // even though it is not a display difference.
    let Some(change) = diff_kind(
        branch_etag.as_deref(),
        target_etag.as_deref(),
        false,
        src_val.is_some() && main_changed,
    ) else {
        return Ok(None);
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

fn diff_kind(
    branch_etag: Option<&str>,
    target_etag: Option<&str>,
    metadata_changed: bool,
    convergent_edit: bool,
) -> Option<BranchDiffKind> {
    match (branch_etag, target_etag) {
        (Some(_), None) => Some(BranchDiffKind::Added),
        (None, Some(_)) => Some(BranchDiffKind::Deleted),
        (Some(b), Some(t)) if b != t => Some(BranchDiffKind::Modified),
        _ if metadata_changed => Some(BranchDiffKind::Modified),
        _ if convergent_edit => Some(if branch_etag.is_some() {
            BranchDiffKind::Modified
        } else {
            BranchDiffKind::Deleted
        }),
        _ => None,
    }
}
