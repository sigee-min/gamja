//! Single committed-stage classifier for base bodies retained by generation pins.
//!
//! Active COW branch pins (`\x82branch_pin/`) and WORM pins (`\x82worm_pin/`) both retain every
//! committed native blob stage whose lowest remaining manifest block was written at or before the
//! pinned generation. This module is the only owner of that rule: callers aggregate the applicable
//! pin bounds into one [`PinBounds`] and walk the stage keyspace exactly once, while each visited
//! stage still carries per-domain [`PinDomains`] attribution for extent auditing.

use super::{RootReason, RootReference};
use crate::blob::{format as blob_format, gc as blob_gc, keys as blob_keys};
use model::{DatasetId, OperationId, Result};
use volume::Snapshot;

/// Highest generation pinned by each pin domain that retains committed base stages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PinBounds {
    /// Highest `base_generation` of any active COW branch pin.
    pub branch: Option<u64>,
    /// Highest `base_generation` of any active WORM pin.
    pub worm: Option<u64>,
}

impl PinBounds {
    /// Read both pin domains from `source`.
    pub fn read(source: &Snapshot) -> Result<Self> {
        Ok(Self {
            branch: crate::branch::max_active_pin_generation(source)?,
            worm: crate::backup::max_worm_pin_generation(source)?,
        })
    }

    /// Read only the COW branch pin domain from `source`.
    pub fn branch(source: &Snapshot) -> Result<Self> {
        Ok(Self {
            branch: crate::branch::max_active_pin_generation(source)?,
            worm: None,
        })
    }

    /// Read only the WORM pin domain from `source`.
    pub fn worm(source: &Snapshot) -> Result<Self> {
        Ok(Self {
            branch: None,
            worm: crate::backup::max_worm_pin_generation(source)?,
        })
    }

    /// Highest generation pinned by any domain in these bounds.
    pub fn max_generation(self) -> Option<u64> {
        match (self.branch, self.worm) {
            (Some(branch), Some(worm)) => Some(branch.max(worm)),
            (branch, worm) => branch.or(worm),
        }
    }

    /// Attribute a body written at `generation` to every domain whose pin retains it.
    pub fn attribute(self, generation: u64) -> PinDomains {
        let retains =
            |pin: Option<u64>| generation != 0 && pin.is_some_and(|pin| generation <= pin);
        PinDomains {
            branch: retains(self.branch),
            worm: retains(self.worm),
        }
    }
}

/// Pin domains that retain one committed stage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PinDomains {
    pub branch: bool,
    pub worm: bool,
}

impl PinDomains {
    pub fn any(self) -> bool {
        self.branch || self.worm
    }
}

/// One committed stage retained by at least one pin domain.
pub(crate) struct PinnedStage {
    pub dataset: DatasetId,
    pub operation: OperationId,
    pub stage: blob_format::Stage,
    pub domains: PinDomains,
}

/// Visit every non-retired committed stage retained by `bounds` in one bounded stage-keyspace scan.
///
/// Pending/Prepared stages are never classified here; in-flight retention stays with the GC
/// in-flight stage pass. A malformed stage key, stage value, or lowest remaining manifest block
/// fails closed.
pub(crate) fn visit_pinned_committed_stages(
    source: &Snapshot,
    bounds: PinBounds,
    visit: &mut dyn FnMut(PinnedStage) -> Result<()>,
) -> Result<()> {
    let Some(max_pin) = bounds.max_generation() else {
        return Ok(());
    };
    let stage_prefix = blob_keys::kind_prefix(blob_keys::STAGE);
    if !source.may_contain_prefix(&stage_prefix) {
        return Ok(());
    }
    let mut rows = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, operation) = blob_keys::decode_stage(row.key())?;
        let stage = blob_format::Stage::decode(row.value())?;
        let Some(generation) = committed_body_generation(source, dataset, operation, &stage)?
        else {
            continue;
        };
        if generation > max_pin {
            continue;
        }
        let domains = bounds.attribute(generation);
        if domains.any() {
            visit(PinnedStage {
                dataset,
                operation,
                stage,
                domains,
            })?;
        }
    }
    Ok(())
}

/// Emit the receipt of every committed stage retained by `bounds` as a [`RootReason::Live`] root.
pub fn visit_pinned_stage_receipts(
    source: &Snapshot,
    bounds: PinBounds,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    visit_pinned_committed_stages(source, bounds, &mut |pinned| {
        emit(RootReference {
            receipt: pinned.stage.receipt(pinned.dataset, pinned.operation)?,
            reason: RootReason::Live,
        })
    })
}

/// Store generation of the lowest remaining manifest block of a live committed, non-empty body.
///
/// Online GC pruning deletes a manifest prefix in bounded batches and writes the retired record
/// only with the final batch, so a committed, non-retired stage may legitimately have lost block 0
/// while later blocks remain. The lowest remaining block keeps such a partially pruned body pinned
/// until pruning completes; a body with no remaining block carries no pinned extents. The lowest
/// remaining block must decode: corruption fails closed instead of dropping the pin.
fn committed_body_generation(
    source: &Snapshot,
    dataset: DatasetId,
    operation: OperationId,
    stage: &blob_format::Stage,
) -> Result<Option<u64>> {
    if stage.kind != blob_format::StageKind::Committed || stage.logical == 0 {
        return Ok(None);
    }
    if blob_gc::retired(source, dataset, operation)?.is_some() {
        return Ok(None);
    }
    let prefix = blob_keys::manifest_prefix(dataset, stage.manifest_id(operation));
    let mut blocks = source.try_clone()?.export(Some(&prefix))?;
    match blocks.next_row()? {
        Some(row) if row.key().starts_with(&prefix) => Ok(Some(
            blob_format::Block::decode(row.value())?.store_generation,
        )),
        _ => Ok(None),
    }
}

