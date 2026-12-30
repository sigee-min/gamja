//! Non-blocking online epoch-guarded GC (sole GC authority) and conservative indexed sweeps.
mod mark;
pub mod online;
pub use online::{AdaptiveThresholdTier, OnlineGcConfig, OnlineGcEngine, OnlineGcSnapshot};
pub use trace::{
    BlockExtentRootVisitor, BranchExtentRootVisitor, FilesExtentRootVisitor,
    ObjectsExtentRootVisitor, WormExtentRootVisitor, trace_snapshot_extent_roots,
};
mod trace;
pub(crate) use trace::{manifest_row_extents, visit_block_owners};

use crate::blob::gc as native;
use model::{Error, Result};
use volume::Snapshot;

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
