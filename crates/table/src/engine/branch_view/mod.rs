//! Table-specific branch row decoding, `TableBranchContext` helpers, and transactional overlay writes.

mod tx;

pub(crate) use tx::{BranchTransition, apply_branch_transition, require_writable_branch};

use crate::engine::codec::decode_row_from_snapshot;
use branch::View;
use contracts::{
    branch::{BranchSelector, MAIN_BRANCH},
    slab::SlabPort,
    table::{Item, TableBranchContext},
};
use model::Result;
use volume::Snapshot;

/// Convert a [`TableBranchContext`] into a [`BranchSelector`].
pub fn selector_from_context(ctx: &TableBranchContext) -> BranchSelector {
    BranchSelector {
        branch_name: ctx.branch_name.clone(),
        as_of_ms: ctx.as_of_ms,
    }
}

/// Returns `true` when `ctx` targets the live `"main"` trunk (`0ns` fast path).
#[inline]
pub fn is_main_latest_context(ctx: Option<&TableBranchContext>) -> bool {
    ctx.is_none_or(|c| {
        c.as_of_ms.is_none()
            && c.branch_name
                .as_deref()
                .is_none_or(|name| name == MAIN_BRANCH)
    })
}

/// Table-specific row decoding extension for [`branch::View`].
pub(crate) trait TableBranchViewExt {
    fn decode_row(&self, snap: &Snapshot, slab: &dyn SlabPort, raw: &[u8]) -> Result<Item>;
}

impl TableBranchViewExt for View {
    fn decode_row(&self, snap: &Snapshot, slab: &dyn SlabPort, raw: &[u8]) -> Result<Item> {
        decode_row_from_snapshot(snap, slab, raw)
    }
}

#[cfg(test)]
mod tests;
