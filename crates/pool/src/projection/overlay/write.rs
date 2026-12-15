#![forbid(unsafe_code)]
//! `CowBranchOverlay` mutation operations (`write`, `create`/`mkdir`, `unlink`, `rename`)
//! and zero-copy span splicing.
//!
//! Every mutation runs its lookups, ID allocation and span read-modify-write inside the branch's
//! canonical [`BranchOverlayView::begin_mutation`] section and publishes before leaving it, so
//! independent `ProjectionStore` handles of the same projection never act on stale decisions.

use super::{
    MAX_MERGED_SCAN, decode_inode_id,
    read::{join_child_path, resolve_inode},
};
use crate::{
    branch::{BranchOverlayView, OverlayMutation},
    projection::keys::{self, ProjectionCatalogRecord},
};
use contracts::{
    BlobPort, OperationAllocator,
    branch::BranchFrameFormatSource,
    files::FilesError,
    storage::KvDurabilityPort,
    unified_view::{
        ProjectedChunkSpan, ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode,
        ProjectionRef, encode_receipt_span_bytes, validate_entry_name,
    },
};
use model::{CommittedObject, Error, OperationDecision, PreparedReceipt, Result};
use std::{collections::HashSet, io::Cursor, sync::Arc};
use volume::{KvOp, Store};

/// Borrowed store and durability dependencies for projection overlay metadata mutations.
#[derive(Clone, Copy)]
pub(in crate::projection) struct OverlayStoreContext<'a> {
    pub(in crate::projection) store: &'a Arc<Store>,
    pub(in crate::projection) durability: &'a Arc<dyn KvDurabilityPort>,
    pub(in crate::projection) frame_format: &'a BranchFrameFormatSource,
}

/// Borrowed backend dependencies for writing bytes into a projection overlay.
#[derive(Clone, Copy)]
pub(in crate::projection) struct OverlayWriteContext<'a> {
    pub(in crate::projection) store: &'a Arc<Store>,
    pub(in crate::projection) durability: &'a Arc<dyn KvDurabilityPort>,
    pub(in crate::projection) blob: &'a dyn BlobPort,
    pub(in crate::projection) allocator: &'a dyn OperationAllocator,
    pub(in crate::projection) frame_format: &'a BranchFrameFormatSource,
}

fn open_overlay_view(
    store: &Arc<Store>,
    durability: &Arc<dyn KvDurabilityPort>,
    frame_format: &BranchFrameFormatSource,
    mode: &ProjectionMode,
) -> Result<BranchOverlayView> {
    let bid = require_cow_branch(mode)?;
    Ok(
        BranchOverlayView::open(Arc::clone(store), bid, None, frame_format.clone())?
            .with_bridge(Arc::clone(durability)),
    )
}

/// Source and destination directory/entry coordinates for an overlay rename.
#[derive(Clone, Copy)]
pub(in crate::projection) struct OverlayRename<'a> {
    pub(in crate::projection) src_parent: u64,
    pub(in crate::projection) src_name: &'a str,
    pub(in crate::projection) dst_parent: u64,
    pub(in crate::projection) dst_name: &'a str,
}

pub(in crate::projection) fn write_file_overlay(
    ctx: OverlayWriteContext<'_>,
    mounted: &ProjectionCatalogRecord,
    inode_id: u64,
    offset: u64,
    data: &[u8],
    now_secs: u64,
) -> Result<u64> {
    let record = &mounted.record;
    let inc = mounted.incarnation;
    let view = open_overlay_view(ctx.store, ctx.durability, ctx.frame_format, &record.mode)?;
    let mutation = view.begin_mutation();
    keys::check_mount(&ctx.store.snapshot()?, record)?;
    let ikey = keys::proj_inode_key(&record.projection_id, inc, inode_id);
    let raw = view.get(&ikey)?.ok_or(Error::NotFound)?;
    let mut inode = keys::decode_inode(&raw)?;
    if inode.kind != ProjectedInodeKind::File {
        return Err(FilesError::IsDirectory.into());
    }
    if data.is_empty() {
        return Ok(0);
    }
    let write_len = data.len() as u64;
    let write_end = offset.checked_add(write_len).ok_or(Error::InvalidArgument(
        "projected write offset overflow".into(),
    ))?;

    let receipt = prepare_and_commit_blob(ctx.blob, ctx.allocator, record, inode_id, data)?;
    let previous_live = live_receipt_operations(Some(&inode))?;
    let new_span = ProjectedChunkSpan::from_receipt(offset, write_len, &receipt);
    let new_spans = splice_spans(&inode.spans, new_span)?;
    inode.spans = new_spans;
    inode.size_bytes = inode.size_bytes.max(write_end);
    inode.mtime_secs = now_secs;

    let encoded_inode = keys::encode_inode(&inode)?;
    let rkey = keys::proj_overlay_receipt_key(
        &record.projection_id,
        inc,
        inode_id,
        receipt.operation_id.0,
    );
    let rpayload = crate::branch::keys::encode_receipt_payload(&receipt, &[])?;
    let live = live_receipt_operations(Some(&inode))?;
    let fixed = [
        KvOp::Put(&ikey, &encoded_inode),
        KvOp::Put(&rkey, &rpayload),
    ];
    if previous_live.is_subset(&live) {
        // Appends and partial writes that preserve every previous receipt require no
        // retirement scan or intent, even for an inode with many receipt pages.
        mutation.write_batch(&fixed)?;
    } else {
        publish_with_retirement(
            &view,
            &mutation,
            &record.projection_id,
            inc,
            inode_id,
            &live,
            &fixed,
        )?;
    }
    Ok(write_len)
}

pub(in crate::projection) fn create_entry_overlay(
    ctx: OverlayStoreContext<'_>,
    mounted: &ProjectionCatalogRecord,
    parent_inode: u64,
    name: &str,
    kind: ProjectedInodeKind,
    mode: u32,
    now_secs: u64,
) -> Result<ProjectedInode> {
    validate_entry_name(name)?;
    let record = &mounted.record;
    let inc = mounted.incarnation;
    let view = open_overlay_view(ctx.store, ctx.durability, ctx.frame_format, &record.mode)?;
    let mutation = view.begin_mutation();
    keys::check_mount(&ctx.store.snapshot()?, record)?;
    let parent = load_dir_inode(&view, &record.projection_id, inc, parent_inode, None)?;

    let dkey = keys::proj_dentry_key(&record.projection_id, inc, parent_inode, name)?;
    if view.get(&dkey)?.is_some() {
        return Err(FilesError::Exists.into());
    }

    let nkey = keys::proj_next_inode_key(&record.projection_id, inc);
    let next_raw = view
        .get(&nkey)?
        .ok_or_else(|| Error::Corruption("missing projection next_inode counter".into()))?;
    let new_inode_id = decode_inode_id(&next_raw)?;
    let next_after = new_inode_id
        .checked_add(1)
        .ok_or_else(|| Error::ResourceExhausted("projected inode space exhausted".into()))?;

    let full_path = join_child_path(parent.full_path, name);
    let inode = ProjectedInode {
        inode: new_inode_id,
        parent_inode,
        name: name.to_owned(),
        full_path,
        kind,
        size_bytes: 0,
        mode,
        mtime_secs: now_secs,
        spans: Vec::new(),
    };

    let encoded_inode = keys::encode_inode(&inode)?;
    let id_bytes = new_inode_id.to_be_bytes();
    let next_bytes = next_after.to_be_bytes();
    let ikey = keys::proj_inode_key(&record.projection_id, inc, new_inode_id);
    mutation.write_batch(&[
        KvOp::Put(&ikey, &encoded_inode),
        KvOp::Put(&dkey, &id_bytes),
        KvOp::Put(&nkey, &next_bytes),
    ])?;
    Ok(inode)
}

pub(in crate::projection) fn unlink_entry_overlay(
    ctx: OverlayStoreContext<'_>,
    mounted: &ProjectionCatalogRecord,
    parent_inode: u64,
    name: &str,
) -> Result<()> {
    validate_entry_name(name)?;
    let record = &mounted.record;
    let inc = mounted.incarnation;
    let view = open_overlay_view(ctx.store, ctx.durability, ctx.frame_format, &record.mode)?;
    let mutation = view.begin_mutation();
    keys::check_mount(&ctx.store.snapshot()?, record)?;
    load_dir_inode(&view, &record.projection_id, inc, parent_inode, None)?;

    let dkey = keys::proj_dentry_key(&record.projection_id, inc, parent_inode, name)?;
    let child_raw = view.get(&dkey)?.ok_or(Error::NotFound)?;
    let child_id = decode_inode_id(&child_raw)?;
    if child_id == 1 {
        return Err(Error::InvalidArgument("cannot unlink root inode".into()));
    }
    let ikey = keys::proj_inode_key(&record.projection_id, inc, child_id);
    let child = keys::decode_inode(&view.get(&ikey)?.ok_or(Error::NotFound)?)?;
    if child.kind == ProjectedInodeKind::Directory {
        let dir_prefix = keys::proj_dentry_prefix(&record.projection_id, inc, child_id);
        if !view.scan_merged(&dir_prefix, None, 1)?.is_empty() {
            return Err(FilesError::NotEmpty.into());
        }
    }

    publish_with_retirement(
        &view,
        &mutation,
        &record.projection_id,
        inc,
        child_id,
        &HashSet::new(),
        &[KvOp::Delete(&dkey), KvOp::Delete(&ikey)],
    )?;
    Ok(())
}

pub(in crate::projection) fn rename_entry_overlay(
    ctx: OverlayStoreContext<'_>,
    mounted: &ProjectionCatalogRecord,
    rename: OverlayRename<'_>,
    now_secs: u64,
) -> Result<()> {
    let OverlayRename {
        src_parent,
        src_name,
        dst_parent,
        dst_name,
    } = rename;
    validate_entry_name(src_name)?;
    validate_entry_name(dst_name)?;
    let record = &mounted.record;
    let inc = mounted.incarnation;
    let view = open_overlay_view(ctx.store, ctx.durability, ctx.frame_format, &record.mode)?;
    let mutation = view.begin_mutation();
    keys::check_mount(&ctx.store.snapshot()?, record)?;

    load_dir_inode(&view, &record.projection_id, inc, src_parent, None)?;

    let src_dkey = keys::proj_dentry_key(&record.projection_id, inc, src_parent, src_name)?;
    let src_id = decode_inode_id(&view.get(&src_dkey)?.ok_or(Error::NotFound)?)?;
    let src_ikey = keys::proj_inode_key(&record.projection_id, inc, src_id);
    let mut src_inode = keys::decode_inode(&view.get(&src_ikey)?.ok_or(Error::NotFound)?)?;

    let dst_parent_inode = load_dir_inode(
        &view,
        &record.projection_id,
        inc,
        dst_parent,
        (src_inode.kind == ProjectedInodeKind::Directory).then_some(src_id),
    )?;
    if src_parent == dst_parent && src_name == dst_name {
        return Ok(());
    }

    let dst_dkey = keys::proj_dentry_key(&record.projection_id, inc, dst_parent, dst_name)?;
    let mut replaced_ikey: Option<Vec<u8>> = None;
    let mut replaced_id = None;
    if let Some(existing_raw) = view.get(&dst_dkey)? {
        let existing_id = decode_inode_id(&existing_raw)?;
        let existing_ikey = keys::proj_inode_key(&record.projection_id, inc, existing_id);
        let existing = keys::decode_inode(&view.get(&existing_ikey)?.ok_or(Error::NotFound)?)?;
        match (src_inode.kind, existing.kind) {
            // rename(2): a non-directory cannot replace a directory (EISDIR) and a
            // directory cannot replace a non-directory (ENOTDIR).
            (ProjectedInodeKind::File, ProjectedInodeKind::Directory) => {
                return Err(FilesError::IsDirectory.into());
            }
            (ProjectedInodeKind::Directory, ProjectedInodeKind::File) => {
                return Err(FilesError::NotDirectory.into());
            }
            _ => {}
        }
        if existing.kind == ProjectedInodeKind::Directory {
            let dir_prefix = keys::proj_dentry_prefix(&record.projection_id, inc, existing_id);
            if !view.scan_merged(&dir_prefix, None, 1)?.is_empty() {
                return Err(FilesError::NotEmpty.into());
            }
        }
        replaced_id = Some(existing_id);
        replaced_ikey = Some(existing_ikey);
    }

    src_inode.parent_inode = dst_parent;
    src_inode.name = dst_name.to_owned();
    src_inode.full_path = join_child_path(dst_parent_inode.full_path, dst_name);
    src_inode.mtime_secs = now_secs;

    let encoded_src = keys::encode_inode(&src_inode)?;
    let src_id_bytes = src_id.to_be_bytes();
    let mut ops = Vec::with_capacity(4);
    ops.push(KvOp::Delete(&src_dkey));
    ops.push(KvOp::Put(&dst_dkey, &src_id_bytes));
    ops.push(KvOp::Put(&src_ikey, &encoded_src));
    if let Some(ref rip) = replaced_ikey {
        ops.push(KvOp::Delete(rip.as_slice()));
    }
    if let Some(inode_id) = replaced_id {
        publish_with_retirement(
            &view,
            &mutation,
            &record.projection_id,
            inc,
            inode_id,
            &HashSet::new(),
            &ops,
        )?;
    } else {
        mutation.write_batch(&ops)?;
    }
    Ok(())
}

fn require_cow_branch(mode: &ProjectionMode) -> Result<&contracts::BranchId> {
    match mode {
        ProjectionMode::ReadOnly => Err(Error::Unauthorized),
        ProjectionMode::CowBranchOverlay { branch_id } => Ok(branch_id),
    }
}

fn load_dir_inode(
    view: &BranchOverlayView,
    projection_id: &ProjectionId,
    incarnation: u128,
    inode_id: u64,
    forbidden_ancestor: Option<u64>,
) -> Result<ProjectedInode> {
    let snapshot = view.snapshot()?;
    let inode = resolve_inode(
        projection_id,
        incarnation,
        inode_id,
        forbidden_ancestor,
        |key| snapshot.get(key),
    )?;
    if inode.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    Ok(inode)
}

fn prepare_and_commit_blob(
    blob: &dyn BlobPort,
    allocator: &dyn OperationAllocator,
    record: &ProjectionRef,
    inode_id: u64,
    data: &[u8],
) -> Result<PreparedReceipt> {
    let op_id = allocator.allocate_operation(model::DatasetId::SYSTEM)?;
    let mut cursor = Cursor::new(data);
    let receipt = blob.prepare(model::DatasetId::SYSTEM, op_id, &mut cursor)?;
    blob.apply_decision(&OperationDecision::Committed(CommittedObject {
        dataset_id: model::DatasetId::SYSTEM,
        key: format!("proj/{}/inode/{}", record.projection_id, inode_id),
        generation: 1,
        receipt: receipt.clone(),
    }))?;
    Ok(receipt)
}

/// Splice `new_span` into sorted non-overlapping `existing` spans, preserving untouched
/// prefix/suffix spans zero-copy via sub-receipt offsets.
pub(super) fn splice_spans(
    existing: &[ProjectedChunkSpan],
    new_span: ProjectedChunkSpan,
) -> Result<Vec<ProjectedChunkSpan>> {
    let w_start = new_span.logical_offset;
    let w_end = w_start
        .checked_add(new_span.length)
        .ok_or(Error::InvalidArgument(
            "projected span offset overflow".into(),
        ))?;
    let mut out = Vec::with_capacity(existing.len() + 2);
    let mut inserted = false;

    for span in existing {
        let s_start = span.logical_offset;
        let s_end = s_start
            .checked_add(span.length)
            .ok_or_else(|| Error::Corruption("existing projected span overflow".into()))?;
        if s_end <= w_start {
            out.push(span.clone());
            continue;
        }
        if s_start >= w_end {
            if !inserted {
                out.push(new_span.clone());
                inserted = true;
            }
            out.push(span.clone());
            continue;
        }
        if s_start < w_start {
            let (receipt, receipt_off) = span.decode_receipt()?;
            out.push(ProjectedChunkSpan {
                logical_offset: s_start,
                length: w_start - s_start,
                chunk_id: span.chunk_id,
                receipt_bytes: encode_receipt_span_bytes(&receipt, receipt_off),
            });
        }
        if !inserted {
            out.push(new_span.clone());
            inserted = true;
        }
        if s_end > w_end {
            let (receipt, receipt_off) = span.decode_receipt()?;
            let trim = w_end - s_start;
            out.push(ProjectedChunkSpan {
                logical_offset: w_end,
                length: s_end - w_end,
                chunk_id: span.chunk_id,
                receipt_bytes: encode_receipt_span_bytes(&receipt, receipt_off + trim),
            });
        }
    }
    if !inserted {
        out.push(new_span);
    }
    Ok(out)
}

/// Inode reachability is also the GC authority, so every committed namespace mutation
/// retires roots immediately, even if physical index cleanup is interrupted.
fn live_receipt_operations(inode: Option<&ProjectedInode>) -> Result<HashSet<u128>> {
    let mut live = HashSet::new();
    if let Some(inode) = inode {
        for receipt in keys::inode_receipts(inode) {
            let receipt = receipt?;
            if receipt.dataset_id == model::DatasetId::SYSTEM {
                live.insert(receipt.operation_id.0);
            }
        }
    }
    Ok(live)
}

struct RetirementPage {
    retired: Vec<Vec<u8>>,
    next: Option<Vec<u8>>,
}

fn retirement_page(
    view: &BranchOverlayView,
    prefix: &[u8],
    live: &HashSet<u128>,
    after: Option<&[u8]>,
) -> Result<RetirementPage> {
    let limit = crate::SCAN_PAGE.min(MAX_MERGED_SCAN);
    let rows = view.scan_merged(prefix, after, limit)?;
    let next = (rows.len() == limit)
        .then(|| rows.last().map(|(key, _)| key.clone()))
        .flatten();
    let mut retired = Vec::new();
    for (key, _) in rows {
        if !live.contains(&keys::decode_overlay_receipt_operation(&key, prefix)?) {
            retired.push(key);
        }
    }
    Ok(RetirementPage { retired, next })
}

/// Publish the namespace and inline receipt retirement atomically. If cleanup remains, a
/// durable per-inode intent is included in that batch when budget allows, or committed first
/// in its own batch so a full namespace batch never loses restart-safe discoverability.
fn publish_with_retirement(
    view: &BranchOverlayView,
    mutation: &OverlayMutation<'_>,
    projection_id: &ProjectionId,
    incarnation: u128,
    inode_id: u64,
    live: &HashSet<u128>,
    fixed: &[KvOp<'_>],
) -> Result<()> {
    let prefix = keys::proj_overlay_receipt_prefix(projection_id, incarnation, inode_id);
    let page = retirement_page(view, &prefix, live, None)?;
    let intent = keys::proj_retirement_key(projection_id, incarnation, inode_id);
    let mut ops = fixed.to_vec();
    ops.extend(page.retired.iter().map(|key| KvOp::Delete(key.as_slice())));
    let deferred = mutation.write_batch_with_deferred(
        &ops,
        fixed.len(),
        KvOp::Put(&intent, &[]),
        page.next.is_some(),
    )?;
    if deferred {
        // Namespace publication already succeeded. Never turn a cleanup failure into a
        // failed write/unlink/rename: the persisted intent owns the remaining work.
        report_retirement_result(
            projection_id,
            drain_retirement(view, mutation, projection_id, incarnation, inode_id),
        );
    }
    Ok(())
}

fn drain_retirement(
    view: &BranchOverlayView,
    mutation: &OverlayMutation<'_>,
    projection_id: &ProjectionId,
    incarnation: u128,
    inode_id: u64,
) -> Result<()> {
    let inode = view
        .get(&keys::proj_inode_key(projection_id, incarnation, inode_id))?
        .map(|raw| keys::decode_inode(&raw))
        .transpose()?;
    let live = live_receipt_operations(inode.as_ref())?;
    let prefix = keys::proj_overlay_receipt_prefix(projection_id, incarnation, inode_id);
    let mut after = None;
    loop {
        let page = retirement_page(view, &prefix, &live, after.as_deref())?;
        let ops: Vec<KvOp<'_>> = page
            .retired
            .iter()
            .map(|key| KvOp::Delete(key.as_slice()))
            .collect();
        let mut remaining = ops.as_slice();
        while !remaining.is_empty() {
            let accepted = mutation.write_batch_prefix(remaining)?;
            remaining = &remaining[accepted..];
        }
        let Some(next) = page.next else { break };
        after = Some(next);
    }
    let intent = keys::proj_retirement_key(projection_id, incarnation, inode_id);
    mutation.write_batch_prefix(&[KvOp::Delete(&intent)])?;
    Ok(())
}

/// Reopen recovery of pending retirement intents. Also used by normal projection lookup:
/// a follower unable to perform maintenance can still read the committed namespace.
pub(in crate::projection) fn resume_receipt_retirements(
    ctx: OverlayStoreContext<'_>,
    mounted: &ProjectionCatalogRecord,
) {
    let record = &mounted.record;
    let inc = mounted.incarnation;
    let ProjectionMode::CowBranchOverlay { branch_id } = &record.mode else {
        return;
    };
    let result = (|| {
        let prefix = keys::proj_retirement_prefix(&record.projection_id, inc);
        // Retirement intents belong to the writing branch. Avoid resolving its overlay
        // and ancestry on ordinary lookups when no local intent key has ever existed.
        let local_prefix = branch::keys::branch_overlay_key(branch_id, &prefix)?;
        if !ctx.store.snapshot()?.may_contain_prefix(&local_prefix) {
            return Ok(());
        }
        let view = BranchOverlayView::open(
            Arc::clone(ctx.store),
            branch_id,
            None,
            ctx.frame_format.clone(),
        )?
        .with_bridge(Arc::clone(ctx.durability));
        if view.scan_merged(&prefix, None, 1)?.is_empty() {
            return Ok(());
        }
        let mutation = view.begin_mutation();
        keys::check_mount(&ctx.store.snapshot()?, record)?;
        let mut after = None;
        loop {
            let rows = view.scan_merged(
                &prefix,
                after.as_deref(),
                crate::SCAN_PAGE.min(MAX_MERGED_SCAN),
            )?;
            if rows.is_empty() {
                break;
            }
            for (key, value) in rows {
                if !value.is_empty() {
                    return Err(Error::Corruption(
                        "nonempty projection retirement intent".into(),
                    ));
                }
                let inode = keys::decode_retirement_inode(&key, &prefix)?;
                drain_retirement(&view, &mutation, &record.projection_id, inc, inode)?;
                after = Some(key);
            }
        }
        Ok(())
    })();
    report_retirement_result(&record.projection_id, result);
}

fn report_retirement_result(projection_id: &ProjectionId, result: Result<()>) {
    if let Err(error) = result {
        model::log::warn(
            "gamja-pool",
            "projection receipt retirement deferred",
            &[
                model::log::Field::display("projection_id", projection_id),
                model::log::Field::display("error", &error),
            ],
        );
    }
}

#[cfg(test)]
#[path = "write_tests.rs"]
mod tests;
