//! Table-specific branch row decoding, `TableBranchContext` helpers, and transactional overlay writes.

mod tx;

pub(crate) use tx::{BranchTransition, apply_branch_transition, require_writable_branch};

use crate::engine::{codec::row_is_expired, store_io::scan_snapshot_range};
use branch::View;
use contracts::{
    branch::{BranchSelector, MAIN_BRANCH},
    table::TableBranchContext,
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

#[inline]
pub(in crate::engine) fn non_main_selector(
    ctx: Option<&TableBranchContext>,
) -> Option<BranchSelector> {
    (!is_main_latest_context(ctx)).then(|| ctx.map(selector_from_context).unwrap_or_default())
}

/// Unified snapshot reader for live `main` (`0ns` direct snapshot) and branch/historical `View`.
pub(in crate::engine) enum ReadView {
    Main,
    Branch(View),
}

impl ReadView {
    pub(in crate::engine) fn open(
        snap: &Snapshot,
        selector: Option<&BranchSelector>,
    ) -> Result<Self> {
        match selector {
            Some(sel) => Ok(Self::Branch(View::open(snap, sel)?)),
            None => Ok(Self::Main),
        }
    }

    pub(in crate::engine) fn with_live_row<R>(
        &self,
        snap: &Snapshot,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        match self {
            Self::Main => snap
                .get_with(key, |raw| {
                    if row_is_expired(raw) {
                        Ok(None)
                    } else {
                        f(raw).map(Some)
                    }
                })
                .map(Option::flatten),
            Self::Branch(view) => match view.get_key(snap, key)? {
                Some(raw) if !row_is_expired(&raw) => f(&raw).map(Some),
                _ => Ok(None),
            },
        }
    }

    pub(in crate::engine) fn scan_range(
        &self,
        snap: &Snapshot,
        start: &[u8],
        end: Option<&[u8]>,
        after: Option<&[u8]>,
        forward: bool,
        f: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        match self {
            Self::Main => scan_snapshot_range(snap, start, end, after, forward, f),
            Self::Branch(view) => view.scan_merged_range(snap, start, end, after, forward, f),
        }
    }
}
