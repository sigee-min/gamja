//! Non-blocking online epoch-guarded GC (sole GC authority) and conservative indexed sweeps.
mod mark;
pub mod online;
pub use online::{AdaptiveThresholdTier, OnlineGcConfig, OnlineGcEngine, OnlineGcSnapshot};
pub use trace::{
    BlockExtentRootVisitor, BranchExtentRootVisitor, FilesExtentRootVisitor,
    ObjectsExtentRootVisitor, WormExtentRootVisitor, default_pool_extent_visitors,
    trace_snapshot_extent_roots,
};
pub(crate) use volume::drain_slab_release_intents;
mod trace;

use crate::{Pool, blob::gc as native};
use model::{Error, Result};
use volume::{PAGE_BYTES, Snapshot};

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

/// Validate a root receipt against native blob stage/retired state and classify whether it retains
/// its operation body (`Some`) or is a non-retaining [`crate::roots::RootReason::DecisionReplay`]
/// entry (`None`).
pub(super) fn resolve_live_root_stage(
    source: &Snapshot,
    root: crate::roots::RootReference,
) -> Result<Option<(model::DatasetId, model::OperationId, native::Stage)>> {
    let receipt = root.receipt;
    let dataset = receipt.dataset_id;
    let id = receipt.operation_id;
    if let Some(retired) = native::retired(source, dataset, id)? {
        if retired != receipt {
            return Err(Error::corruption("retired replay receipt differs"));
        }
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(Error::corruption("live root references collected body"))
        };
    }
    let Some(stage) = source.get_with(&native::stage(dataset, id), native::Stage::decode)? else {
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(Error::corruption(
                "live root references missing native operation",
            ))
        };
    };
    if stage.kind == native::StageKind::Aborted {
        return if root.reason == crate::roots::RootReason::DecisionReplay {
            Ok(None)
        } else {
            Err(Error::corruption("live root references aborted operation"))
        };
    }
    if stage.kind == native::StageKind::Pending || stage.receipt(dataset, id)? != receipt {
        return Err(Error::corruption(
            "root receipt differs from native prepared identity",
        ));
    }
    // Replay notifications alone never extend body retention. Pending/Prepared stages below do.
    if root.reason == crate::roots::RootReason::DecisionReplay {
        return Ok(None);
    }
    Ok(Some((dataset, id, stage)))
}

/// Allocation-free conservative sweep for low-space recovery. Keeps every currently indexed
/// payload and current raw KV root; it only reclaims obsolete COW/unindexed physical extents.
pub fn sweep_indexed(pool: &Pool) -> Result<volume::device::CollectionStats> {
    pool.raw_store().collect_segments(|source, emit| {
        visit_group_payloads_checked(source, source.root(), &|| Ok(()), emit)
    })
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
