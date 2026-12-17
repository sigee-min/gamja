#![forbid(unsafe_code)]
//! Pool-owned mutable overlay view backed by [`branch::OverlayView`] and [`KvDurabilityPort`].

mod write;

pub(crate) use write::OverlayMutation;

use crate::approval::Runtime;
use contracts::{
    branch::{AsOfPoint, BranchId},
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::Result;
use std::{ops::Deref, sync::Arc};
use volume::Store;

/// Isolated COW branch & time-travel overlay view over `volume::Store` with pool-owned mutations.
///
/// All read/resolution operations dereference directly to [`branch::OverlayView`].
#[derive(Clone)]
pub struct BranchOverlayView {
    inner: branch::OverlayView,
    bridge: Arc<dyn KvDurabilityPort>,
}

impl Deref for BranchOverlayView {
    type Target = branch::OverlayView;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl BranchOverlayView {
    /// Open a view for `branch_id` (optionally pinned to `as_of`).
    pub fn open(store: Arc<Store>, branch_id: &BranchId, as_of: Option<AsOfPoint>) -> Result<Self> {
        Ok(Self {
            inner: branch::OverlayView::open(store, branch_id, as_of)?,
            bridge: Arc::new(NoopKvDurabilityPort),
        })
    }

    /// Attach a [`KvDurabilityPort`] (builder-style).
    pub fn with_bridge(mut self, bridge: Arc<dyn KvDurabilityPort>) -> Self {
        self.bridge = bridge;
        self
    }

    /// Attach a `pool::approval::Runtime` for Tier-1 fencing and replication (builder-style).
    pub fn with_approval_runtime(self, runtime: Arc<Runtime>) -> Self {
        self.with_bridge(runtime)
    }
}
