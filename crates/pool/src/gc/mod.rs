//! Non-blocking online epoch-guarded GC (sole GC authority) and conservative indexed sweeps.
mod mark;
pub mod online;
pub use online::{AdaptiveThresholdTier, OnlineGcConfig, OnlineGcEngine, OnlineGcSnapshot};
pub use trace::{
    BlockExtentRootVisitor, BranchExtentRootVisitor, FilesExtentRootVisitor,
    ObjectsExtentRootVisitor, WormExtentRootVisitor, trace_snapshot_extent_roots,
};
pub(crate) use volume::drain_slab_release_intents;
mod trace;
pub(crate) use trace::{manifest_row_extents, visit_block_owners};

use crate::blob::gc as native;
use model::{Error, Result};
use volume::Snapshot;

/// Checked online GC mark/prune counters.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Stats {
    pub(crate) marked_operations: u64,
    pub(crate) marked_shared_manifests: u64,
    pub(crate) traced_extent_roots: u64,
    pub(crate) pruned_manifest_blocks: u64,
    pub(crate) pruned_shared_manifests: u64,
    pub(crate) released_slab_extents: u64,
    pub(crate) retired_operations: u64,
}

impl Stats {
    pub(super) fn record_marked_operation(&mut self) -> Result<()> {
        add(&mut self.marked_operations, 1)
    }

    pub(super) fn record_marked_shared_manifest(&mut self) -> Result<()> {
        add(&mut self.marked_shared_manifests, 1)
    }

    pub(super) fn record_retired_operation(&mut self) -> Result<()> {
        add(&mut self.retired_operations, 1)
    }

    pub(super) fn record_pruned_shared_manifest(&mut self) -> Result<()> {
        add(&mut self.pruned_shared_manifests, 1)
    }

    pub(super) fn record_pruned_manifest_block(&mut self) -> Result<()> {
        add(&mut self.pruned_manifest_blocks, 1)
    }

    pub(super) fn record_released_slab_extents(&mut self, count: u64) -> Result<()> {
        add(&mut self.released_slab_extents, count)
    }
}

pub(super) fn add(target: &mut u64, value: u64) -> Result<()> {
    *target = target
        .checked_add(value)
        .ok_or(Error::InvalidArgument("GC counter overflow".into()))?;
    Ok(())
}

/// Verify the root against the immutable stage before retaining its extents.
pub(super) fn resolve_live_root_stage(
    source: &Snapshot,
    root: crate::roots::RootReference,
) -> Result<(model::DatasetId, model::OperationId, native::Stage)> {
    let receipt = root.receipt;
    let dataset = receipt.dataset_id;
    let id = receipt.operation_id;
    if native::retired(source, dataset, id)?.is_some() {
        return Err(Error::corruption("live root references collected body"));
    }
    let stage = source
        .get_with(&native::stage(dataset, id), native::Stage::decode)?
        .ok_or_else(|| Error::corruption("missing live root stage"))?;
    if !matches!(
        stage.kind,
        native::StageKind::Prepared | native::StageKind::Committed
    ) || stage.receipt(dataset, id)? != receipt
    {
        return Err(Error::corruption(
            "root receipt differs from native prepared identity",
        ));
    }
    Ok((dataset, id, stage))
}

pub fn try_sweep_indexed(
    store: &volume::Store,
    mark_time: std::time::Duration,
) -> Result<Option<volume::device::CollectionStats>> {
    store.try_collect_segments(mark_time, |source, emit, check| {
        visit_group_payloads_checked(source, source.root(), check, emit)
    })
}

pub(crate) fn visit_group_payloads_checked(
    reader: &impl volume::page::PageRead,
    root: Option<volume::Address>,
    check: &dyn Fn() -> Result<()>,
    emit: &mut dyn FnMut(volume::Address, usize) -> Result<()>,
) -> Result<()> {
    crate::blob::references::visit_checked(reader, root, check, &mut |address, bytes| {
        if !volume::journal::is_segment_address(address) {
            emit(address, bytes)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
