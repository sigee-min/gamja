#![forbid(unsafe_code)]
//! Typed overlay scanning, key/value decoding, and 3-way base-etag resolution for branch diff/merge.

use super::{
    appliers::{object_info_etag, object_info_version_id},
    diff_merge::DiffReadStats,
    registry::MergeApplierRegistry,
};
use branch::{
    iter::{RangeScanner, ScanRange},
    keys::{self, OverlayEntry},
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
use std::{cmp::Ordering, ops::ControlFlow};
use volume::Snapshot;

pub(super) struct ScannedPage {
    pub(super) changes: Vec<TypedChange>,
    pub(super) last_raw_key: Option<Vec<u8>>,
    pub(super) has_more: bool,
}

pub(super) struct ScanCtx<'a> {
    pub(super) snap: &'a Snapshot,
    pub(super) registry: &'a MergeApplierRegistry,
    pub(super) source_ref: &'a BranchRef,
    pub(super) decode_payload: bool,
    pub(super) stats: &'a mut DiffReadStats,
}

pub(super) fn scan_typed_page(
    ctx: &mut ScanCtx<'_>,
    target_branch: &BranchId,
    after_exclusive: Option<&[u8]>,
    limit: usize,
) -> Result<ScannedPage> {
    let range = ScanRange {
        start_inclusive: &[],
        end_exclusive: None,
        after_exclusive,
        forward: true,
    };
    let mut src_iter = RangeScanner::new(ctx.snap, &ctx.source_ref.branch_id, range)?;
    let mut dst_iter = if target_branch.is_main() {
        None
    } else {
        Some(RangeScanner::new(ctx.snap, target_branch, range)?)
    };

    let mut changes = Vec::with_capacity(limit.min(256));
    let mut last_raw_key = None;
    let mut has_more = false;

    loop {
        src_iter.ensure_buffered()?;
        if let Some(di) = dst_iter.as_mut() {
            di.ensure_buffered()?;
        }
        let next = next_overlay_pair(&mut src_iter, dst_iter.as_mut())?;
        let Some((user_key, src_val, dst_val)) = next else {
            break;
        };
        ctx.stats.overlay_entries_scanned = ctx.stats.overlay_entries_scanned.saturating_add(1);

        let Some(typed) =
            classify_typed_change(ctx, &user_key, src_val.as_ref(), dst_val.as_ref())?
        else {
            continue;
        };

        if changes.len() >= limit {
            has_more = true;
            break;
        }
        last_raw_key = Some(user_key);
        changes.push(typed);
    }

    Ok(ScannedPage {
        changes,
        last_raw_key,
        has_more,
    })
}

type OverlayVal = Option<Vec<u8>>;
type OverlayPair = (Vec<u8>, Option<OverlayVal>, Option<OverlayVal>);

fn next_overlay_pair(
    src_iter: &mut RangeScanner<'_>,
    mut dst_iter: Option<&mut RangeScanner<'_>>,
) -> Result<Option<OverlayPair>> {
    let Some(dst) = dst_iter.as_mut() else {
        let Some((k, v)) = src_iter.head_entry()? else {
            return Ok(None);
        };
        let row = (k.to_vec(), Some(v.map(<[u8]>::to_vec)), None);
        src_iter.discard_head();
        return Ok(Some(row));
    };

    enum Side {
        Src,
        Dst,
        Both,
    }
    let side = match (src_iter.head_key(), dst.head_key()) {
        (None, None) => return Ok(None),
        (Some(_), None) => Side::Src,
        (None, Some(_)) => Side::Dst,
        (Some(sk), Some(dk)) => match sk.cmp(dk) {
            Ordering::Less => Side::Src,
            Ordering::Greater => Side::Dst,
            Ordering::Equal => Side::Both,
        },
    };
    match side {
        Side::Src => {
            let Some((k, v)) = src_iter.head_entry()? else {
                return Ok(None);
            };
            let row = (k.to_vec(), Some(v.map(<[u8]>::to_vec)), None);
            src_iter.discard_head();
            Ok(Some(row))
        }
        Side::Dst => {
            let Some((k, v)) = dst.head_entry()? else {
                return Ok(None);
            };
            let row = (k.to_vec(), None, Some(v.map(<[u8]>::to_vec)));
            dst.discard_head();
            Ok(Some(row))
        }
        Side::Both => {
            let Some((k, sv)) = src_iter.head_entry()? else {
                return Ok(None);
            };
            let Some((_, dv)) = dst.head_entry()? else {
                return Ok(None);
            };
            let row = (
                k.to_vec(),
                Some(sv.map(<[u8]>::to_vec)),
                Some(dv.map(<[u8]>::to_vec)),
            );
            src_iter.discard_head();
            dst.discard_head();
            Ok(Some(row))
        }
    }
}

fn classify_typed_change(
    ctx: &mut ScanCtx<'_>,
    user_key: &[u8],
    src_val: Option<&OverlayVal>,
    dst_val: Option<&OverlayVal>,
) -> Result<Option<TypedChange>> {
    if let Some((dataset_id, obj_key)) = parse_dataset_obj_key(user_key) {
        return classify_s3_change(ctx, user_key, dataset_id, obj_key, src_val, dst_val);
    }
    if user_key.starts_with(TABLE_KEY_PREFIX) {
        return classify_table_change(ctx, user_key, src_val, dst_val);
    }
    Err(Error::InvalidArgument(
        "untyped raw branch key cannot be diffed or merged; only typed service keys are supported"
            .into(),
    ))
}

fn classify_s3_change(
    ctx: &mut ScanCtx<'_>,
    user_key: &[u8],
    dataset_id: model::DatasetId,
    obj_key: &str,
    src_val: Option<&OverlayVal>,
    dst_val: Option<&OverlayVal>,
) -> Result<Option<TypedChange>> {
    let bucket = match &ctx.source_ref.scope {
        BranchScope::Bucket(b) => b.clone(),
        _ => dataset_id.0.to_string(),
    };
    let main_info = match ctx.registry.s3_objects() {
        Some(objs) => {
            ctx.stats.main_point_reads = ctx.stats.main_point_reads.saturating_add(1);
            match objs.head_object(dataset_id, obj_key) {
                Ok(info) => Some(info),
                Err(Error::NotFound) => None,
                Err(err) => return Err(err),
            }
        }
        None => None,
    };
    let main_etag = main_info.as_ref().map(object_info_etag);
    let version_id = main_info.as_ref().map(object_info_version_id);

    let (branch_etag, receipt, app_meta) = match src_val {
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

    let target_etag = match dst_val {
        Some(Some(raw)) => match decode_branch_entry(raw)? {
            BranchObjectEntry::LiveReceipt { receipt, .. } => {
                Some(model::hex::encode(&receipt.content_hash.0))
            }
            BranchObjectEntry::Deleted => None,
        },
        Some(None) => None,
        None => main_etag.clone(),
    };

    let base_etag = read_base_etag_from_hist(
        ctx.snap,
        ctx.source_ref.base_generation,
        user_key,
        main_etag.as_ref(),
        |raw| Ok(String::from_utf8_lossy(raw).into_owned()),
        ctx.stats,
    )?;

    let Some(change) = diff_kind(branch_etag.as_deref(), target_etag.as_deref()) else {
        return Ok(None);
    };
    let entry = BranchDiffEntry {
        service: MemberService::S3,
        key: DiffKey::S3 {
            bucket: bucket.clone(),
            key: obj_key.to_owned(),
            version_id,
        },
        change,
        base_etag,
        branch_etag,
        main_etag,
    };
    Ok(Some(TypedChange {
        entry,
        payload: TypedChangePayload::S3Object {
            dataset_id,
            bucket,
            key: obj_key.to_owned(),
            receipt,
            application_metadata: app_meta,
        },
    }))
}

fn classify_table_change(
    ctx: &mut ScanCtx<'_>,
    user_key: &[u8],
    src_val: Option<&OverlayVal>,
    dst_val: Option<&OverlayVal>,
) -> Result<Option<TypedChange>> {
    let decoder = ctx.registry.table_decoder().ok_or_else(|| {
        Error::InvalidArgument(
            "no TableBranchDecoder registered for table branch diff/merge".into(),
        )
    })?;
    let src_live = src_val.and_then(|v| v.as_deref());
    let Some(decoded) = decoder.decode_row(
        ctx.snap,
        user_key,
        if ctx.decode_payload { src_live } else { None },
    )?
    else {
        // Derived non-row key (e.g. /lsi/) is maintained by TableEngine on merge.
        return Ok(None);
    };

    ctx.stats.main_point_reads = ctx.stats.main_point_reads.saturating_add(1);
    let main_val = ctx.snap.get(user_key)?;
    let main_etag = main_val.as_deref().map(blake3_hex);
    let branch_etag = match src_val {
        Some(Some(bytes)) => Some(blake3_hex(bytes)),
        Some(None) => None,
        None => main_etag.clone(),
    };
    let target_etag = match dst_val {
        Some(Some(bytes)) => Some(blake3_hex(bytes)),
        Some(None) => None,
        None => main_etag.clone(),
    };
    let base_etag = read_base_etag_from_hist(
        ctx.snap,
        ctx.source_ref.base_generation,
        user_key,
        main_etag.as_ref(),
        |raw| Ok(blake3_hex(raw)),
        ctx.stats,
    )?;

    let Some(change) = diff_kind(branch_etag.as_deref(), target_etag.as_deref()) else {
        return Ok(None);
    };
    let entry = BranchDiffEntry {
        service: MemberService::Table,
        key: DiffKey::Table {
            table: decoded.table_name,
            pk: decoded.pk,
        },
        change,
        base_etag,
        branch_etag,
        main_etag,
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

fn blake3_hex(bytes: &[u8]) -> String {
    model::hex::encode(blake3::hash(bytes).as_bytes())
}

fn read_base_etag_from_hist(
    snap: &Snapshot,
    base_gen: u64,
    user_key: &[u8],
    current_main_etag: Option<&String>,
    decode_live: impl Fn(&[u8]) -> Result<String>,
    stats: &mut DiffReadStats,
) -> Result<Option<String>> {
    let hist_prefix = keys::branch_hist_prefix(user_key)?;
    if !snap.may_contain_prefix(&hist_prefix) {
        return Ok(current_main_etag.cloned());
    }
    stats.hist_lookups = stats.hist_lookups.saturating_add(1);
    let initial_after = keys::branch_hist_key(user_key, base_gen)?;
    let found = volume::PageCursorIter::from_fetcher(
        &hist_prefix,
        8,
        |after: Option<&[u8]>, limit: usize| {
            snap.scan_prefix(&hist_prefix, after.or(Some(&initial_after)), limit)
        },
    )
    .visit_until(|hk, hv| {
        let (hk_user, write_gen) = keys::decode_branch_hist_key(hk)?;
        if hk_user == user_key && write_gen > base_gen {
            let etag = match keys::decode_overlay_value(hv)? {
                OverlayEntry::Live(bytes) => Some(decode_live(bytes)?),
                OverlayEntry::Tombstone => None,
            };
            return Ok(ControlFlow::Break(etag));
        }
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(match found {
        Some(base_opt) => base_opt,
        None => current_main_etag.cloned(),
    })
}
