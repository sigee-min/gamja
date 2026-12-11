mod admit;
mod batch;
mod cached;
mod delta;
mod scan;
mod snapshot;

use std::sync::Arc;

use super::{Inner, Permit, delta_overlay::OverlaySnapshot, pins::SnapshotPinRef};
use crate::{
    Error, Result,
    budget::{Class, Lease},
    device::SnapshotReader,
    tree::{self, Tree, filter::PrefixFilter},
};

pub use batch::PhysicalRangeBatch;
#[cfg(test)]
pub(super) use batch::{BATCH_QUEUE_ENTRY_BYTES, MAX_BATCH_CHUNK_REQUESTS};
#[cfg(any(test, feature = "test-fast-sync"))]
pub use scan::overlay_row_materializations;
pub(super) use scan::{
    ALLOCATION_OVERHEAD, bounded_overlay_bounds, collect_scan, collect_scan_prefix, get_value,
    get_value_with, is_bounded_range_empty, materialize_candidate, read_payload,
    reserve_raw_scan_row, retain_row, retain_value,
};
pub use scan::{Scan, Value};

pub(super) fn pin_expired() -> Error {
    Error::Conflict("snapshot pin expired; retry on a fresh snapshot".into())
}

pub(super) fn reserve_cursor(inner: &Inner) -> Result<Lease> {
    inner.reserve(
        tree::CURSOR_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
        Class::General,
    )
}

/// One immutable root and its committed device bounds. It never holds the writer mutex.
pub struct Snapshot {
    pub(super) reader: SnapshotReader,
    pub(super) tree: Tree,
    pub(super) filter: Arc<PrefixFilter>,
    pub(super) overlay: Arc<OverlaySnapshot>,
    pub(super) inner: Arc<Inner>,
    pub(super) pin: SnapshotPinRef,
    pub(super) _view_memory: Lease,
    pub(super) _permit: Permit,
}
