//! Unified `contracts::slab::ExtentRootVisitor` implementations for pool-owned storage domains
//! (`Objects`, `Files`, `Block`, `Branch`, `Worm`) and snapshot-wide live `ExtentPtr` auditing.

use super::super::*;
use crate::{
    roots::{PinBounds, RootReason, RootReference, visit_pinned_committed_stages},
    scan_prefix_paged,
};
use branch::keys::{self as bkeys, OverlayEntry, OverlayHistoryEntry};
use contracts::slab::{ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, TracedExtentRoot};
use model::{DatasetId, OperationId, Result};
use std::sync::Arc;
use volume::{Snapshot, Store};

/// Emit every `ExtentPtr` stored inside the `NativeBlob` manifest blocks of `root`.
fn emit_receipt_extents(
    source: &Snapshot,
    domain: ExtentRootDomain,
    root: RootReference,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    let Some((dataset, id, stage)) = resolve_live_root_stage(source, root)? else {
        return Ok(());
    };
    emit_stage_extents(source, domain, dataset, id, &stage, sink)
}

fn emit_stage_extents(
    source: &Snapshot,
    domain: ExtentRootDomain,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    let body = stage.manifest_id(id);
    let prefix = native::manifest_prefix(dataset, body);
    if !source.may_contain_prefix(&prefix) {
        return Ok(());
    }
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        let block = native::Block::decode(row.value())?;
        for &ptr in &block.ptrs {
            ptr.validate()?;
            sink.visit_extent(TracedExtentRoot { domain, ptr })?;
        }
    }
    Ok(())
}

/// Trace all live `ExtentPtr`s owned by `Objects` (`metadata`, `system_metadata`, projections,
/// and in-flight Pending/Prepared `NativeBlob` stages).
pub fn visit_objects_extent_roots(source: &Snapshot, sink: &mut dyn ExtentRootSink) -> Result<()> {
    crate::projection::visit_projection_live_receipts(source, &mut |root| {
        emit_receipt_extents(source, ExtentRootDomain::Objects, root, sink)
    })?;
    for ns in [b"metadata".as_slice(), b"system_metadata".as_slice()] {
        let tx = kv::Database::read_from_snapshot(source.try_clone()?, ns)?;
        metadata::visit_snapshot_receipts(&tx, &mut |receipt| {
            emit_receipt_extents(
                source,
                ExtentRootDomain::Objects,
                RootReference {
                    receipt,
                    reason: RootReason::Live,
                },
                sink,
            )
        })?;
        metadata::visit_snapshot_outbox_receipts(&tx, &mut |receipt| {
            emit_receipt_extents(
                source,
                ExtentRootDomain::Objects,
                RootReference {
                    receipt,
                    reason: RootReason::DecisionReplay,
                },
                sink,
            )
        })?;
    }
    // Retain in-flight Pending & Prepared blob stages.
    let stage_prefix = native::kind_prefix(native::STAGE);
    if source.may_contain_prefix(&stage_prefix) {
        let mut stages = source.try_clone()?.export(Some(&stage_prefix))?;
        while let Some(row) = stages.next_row()? {
            if !row.key().starts_with(&stage_prefix) {
                break;
            }
            let (dataset, id) = native::decode_stage(row.key())?;
            let stage = native::Stage::decode(row.value())?;
            if matches!(
                stage.kind,
                native::StageKind::Pending | native::StageKind::Prepared
            ) {
                emit_stage_extents(source, ExtentRootDomain::Objects, dataset, id, &stage, sink)?;
            }
        }
    }
    Ok(())
}

/// Trace all live `ExtentPtr`s owned by POSIX/WebDAV `Files` datasets.
pub fn visit_files_extent_roots(source: &Snapshot, sink: &mut dyn ExtentRootSink) -> Result<()> {
    crate::roots::visit_filesystem_live_receipts(source, &mut |root| {
        emit_receipt_extents(source, ExtentRootDomain::Files, root, sink)
    })
}

/// Trace all live cold-tier `ExtentPtr`s owned by `Block` volumes.
pub fn visit_block_extent_roots(source: &Snapshot, sink: &mut dyn ExtentRootSink) -> Result<()> {
    let prefix = crate::block::approval::ROOT_PREFIX;
    if !source.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut rows = source.try_clone()?.export(Some(prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(prefix) {
            break;
        }
        if let Some(ptr) = crate::block::tier::decode_cold_frame_ptr(row.key(), row.value())? {
            ptr.validate()?;
            sink.visit_extent(TracedExtentRoot {
                domain: ExtentRootDomain::Block,
                ptr,
            })?;
        }
    }
    Ok(())
}

/// Trace all live `ExtentPtr`s retained by COW `Branch` overlays, history, cold block overlays,
/// and committed base stages pinned by active branch pins.
pub fn visit_branch_extent_roots(source: &Snapshot, sink: &mut dyn ExtentRootSink) -> Result<()> {
    let pins = PinBounds::branch(source)?;
    visit_branch_owned_extent_roots(source, pins.branch.is_some(), sink)?;
    visit_pinned_stage_extent_roots(source, pins, sink)
}

/// Trace all live `ExtentPtr`s retained by `Worm` snapshot/retention locks and pinned base stages.
pub fn visit_worm_extent_roots(source: &Snapshot, sink: &mut dyn ExtentRootSink) -> Result<()> {
    visit_worm_lock_extent_roots(source, sink)?;
    visit_pinned_stage_extent_roots(source, PinBounds::worm(source)?, sink)
}

/// Trace branch-owned overlay/history receipts and cold block frames (no pinned base stages).
fn visit_branch_owned_extent_roots(
    source: &Snapshot,
    pinned: bool,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    crate::branch::visit_branch_owned_receipts(source, pinned, &mut |root| {
        emit_receipt_extents(source, ExtentRootDomain::Branch, root, sink)
    })?;
    // Also trace cold block frame ExtentPtrs residing inside `\x82br/`, `\x82branch_hi2/`, `\x82branch_oh2/`.
    scan_prefix_paged(source, bkeys::OVERLAY).visit(|key, val| {
        if let Ok((_, uk)) = bkeys::decode_branch_overlay_key(key)
            && let OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
            && let Some(ptr) = crate::block::tier::decode_cold_frame_ptr(uk, raw)?
        {
            ptr.validate()?;
            sink.visit_extent(TracedExtentRoot {
                domain: ExtentRootDomain::Branch,
                ptr,
            })?;
        }
        Ok(())
    })?;
    scan_prefix_paged(source, bkeys::HIST).visit(|key, val| {
        if let Ok((uk, _)) = bkeys::decode_branch_hist_key(key)
            && let OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
            && let Some(ptr) = crate::block::tier::decode_cold_frame_ptr(&uk, raw)?
        {
            ptr.validate()?;
            sink.visit_extent(TracedExtentRoot {
                domain: ExtentRootDomain::Branch,
                ptr,
            })?;
        }
        Ok(())
    })?;
    scan_prefix_paged(source, bkeys::OHIST).visit(|key, val| {
        if let Ok((_, uk, _)) = bkeys::decode_branch_ohist_key(key)
            && let OverlayHistoryEntry::Live(raw) = bkeys::decode_overlay_history_value(val)?
            && let Some(ptr) = crate::block::tier::decode_cold_frame_ptr(&uk, raw)?
        {
            ptr.validate()?;
            sink.visit_extent(TracedExtentRoot {
                domain: ExtentRootDomain::Branch,
                ptr,
            })?;
        }
        Ok(())
    })?;
    Ok(())
}

fn visit_worm_lock_extent_roots(source: &Snapshot, sink: &mut dyn ExtentRootSink) -> Result<()> {
    crate::backup::worm::roots::visit_worm_lock_receipts(source, &mut |root| {
        emit_receipt_extents(source, ExtentRootDomain::Worm, root, sink)
    })
}

/// Trace pinned committed base stages in one stage scan, attributing each stage's extents to every
/// pin domain (`Branch`, `Worm`) whose bound retains it.
fn visit_pinned_stage_extent_roots(
    source: &Snapshot,
    pins: PinBounds,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    visit_pinned_committed_stages(source, pins, &mut |pinned| {
        for (retained, domain) in [
            (pinned.domains.branch, ExtentRootDomain::Branch),
            (pinned.domains.worm, ExtentRootDomain::Worm),
        ] {
            if retained {
                emit_stage_extents(
                    source,
                    domain,
                    pinned.dataset,
                    pinned.operation,
                    &pinned.stage,
                    sink,
                )?;
            }
        }
        Ok(())
    })
}

macro_rules! pool_domain_visitor {
    ($name:ident, $domain:expr, $func:path) => {
        /// Store-scoped [`ExtentRootVisitor`] for this pool-owned domain.
        pub struct $name {
            store: Arc<Store>,
        }

        impl $name {
            pub fn new(store: Arc<Store>) -> Self {
                Self { store }
            }
        }

        impl ExtentRootVisitor for $name {
            fn domain(&self) -> ExtentRootDomain {
                $domain
            }

            fn visit_extent_roots(
                &self,
                store_id: Option<[u8; 16]>,
                sink: &mut dyn ExtentRootSink,
            ) -> Result<()> {
                if store_id.is_some_and(|wanted| self.store.id() != wanted) {
                    return Ok(());
                }
                let snap = self.store.snapshot()?;
                $func(&snap, sink)
            }
        }
    };
}

pool_domain_visitor!(
    ObjectsExtentRootVisitor,
    ExtentRootDomain::Objects,
    visit_objects_extent_roots
);
pool_domain_visitor!(
    FilesExtentRootVisitor,
    ExtentRootDomain::Files,
    visit_files_extent_roots
);
pool_domain_visitor!(
    BlockExtentRootVisitor,
    ExtentRootDomain::Block,
    visit_block_extent_roots
);
pool_domain_visitor!(
    BranchExtentRootVisitor,
    ExtentRootDomain::Branch,
    visit_branch_extent_roots
);
pool_domain_visitor!(
    WormExtentRootVisitor,
    ExtentRootDomain::Worm,
    visit_worm_extent_roots
);

/// Construct the 5 canonical pool-owned [`ExtentRootVisitor`]s (`Objects`, `Files`, `Block`,
/// `Branch`, `Worm`) for `store`.
pub fn default_pool_extent_visitors(store: Arc<Store>) -> Vec<Arc<dyn ExtentRootVisitor>> {
    vec![
        Arc::new(ObjectsExtentRootVisitor::new(Arc::clone(&store))),
        Arc::new(FilesExtentRootVisitor::new(Arc::clone(&store))),
        Arc::new(BlockExtentRootVisitor::new(Arc::clone(&store))),
        Arc::new(BranchExtentRootVisitor::new(Arc::clone(&store))),
        Arc::new(WormExtentRootVisitor::new(store)),
    ]
}

/// Trace **100%** of live [`ExtentPtr`] roots on `source`: all 5 built-in pool domains
/// (`Objects`, `Files`, `Block`, `Branch`, `Worm`) plus every registered external domain
/// visitor (`Table`, `Rdb`, `Sqs`) scoped to `Some(source.id())`.
pub fn trace_snapshot_extent_roots(
    source: &Snapshot,
    extra_visitors: &[Arc<dyn ExtentRootVisitor>],
    check: &dyn Fn() -> Result<()>,
    sink: &mut dyn ExtentRootSink,
) -> Result<u64> {
    let mut total = 0u64;
    let mut checked_sink = |root: TracedExtentRoot| -> Result<()> {
        check()?;
        root.ptr.validate()?;
        total = total.saturating_add(1);
        sink.visit_extent(root)
    };
    visit_objects_extent_roots(source, &mut checked_sink)?;
    visit_files_extent_roots(source, &mut checked_sink)?;
    visit_block_extent_roots(source, &mut checked_sink)?;
    let pins = PinBounds::read(source)?;
    visit_branch_owned_extent_roots(source, pins.branch.is_some(), &mut checked_sink)?;
    visit_worm_lock_extent_roots(source, &mut checked_sink)?;
    visit_pinned_stage_extent_roots(source, pins, &mut checked_sink)?;

    let store_id = Some(source.id());
    for visitor in extra_visitors {
        visitor.visit_extent_roots(store_id, &mut checked_sink)?;
    }
    Ok(total)
}
