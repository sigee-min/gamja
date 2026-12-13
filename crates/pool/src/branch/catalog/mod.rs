#![forbid(unsafe_code)]
//! O(1) COW Branch Catalog backed by `volume::Store`.

mod anchor;
mod history_index;
mod history_pins;
pub(super) use history_pins::matching_history_pin_keys;
mod main_history;
mod merge;
mod mutate;
mod pin_cache;
mod query;

pub use anchor::{AnchorPhase, ShardSnapshotAnchor, StackCutSample};
pub(crate) use main_history::{
    allocate_main_generation, record_main_preimage, record_main_preimage_ops,
};
pub(crate) use pin_cache::{
    BranchPinPresenceCache, for_store as pin_cache_for_store,
    has_any_pins_cached_tx as has_any_branch_pins_cached_tx,
};
#[cfg(test)]
pub(crate) use pin_cache::{STATE_ABSENT, STATE_PRESENT, STATE_UNKNOWN};
pub(super) use query::read_internal_state_snap;
pub(crate) use query::{has_scoped_branch_snap, read_main_last_write_gen_snap};

use super::overlay::BranchOverlayView;
use super::registry::MergeApplierRegistry;
use crate::{
    approval::Runtime,
    branch::commit::{OwnedKvOp, commit_branch_ops, lock_catalog, lock_overlay},
};
use branch::{codec::encode_branch_rewrite, keys, view::stored_branch_from_snapshot};
use contracts::{
    branch::{
        AsOfPoint, BranchFrameFormat, BranchFrameFormatSource, BranchId, BranchOwner, BranchPort,
        BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq, DiffPage,
        MergeBranchReq, MergeReport,
    },
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::{Error, Result, time::now_ms};
use std::sync::Arc;
use volume::Store;

/// Embedded O(1) COW branch catalog and transaction coordinator.
#[derive(Clone)]
pub struct BranchStore {
    store: Arc<Store>,
    pin_cache: Arc<BranchPinPresenceCache>,
    bridge: Arc<dyn KvDurabilityPort>,
    runtime: Option<Arc<Runtime>>,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    frame_format: BranchFrameFormatSource,
    registry: Arc<MergeApplierRegistry>,
}

impl BranchStore {
    /// Open a branch store over an existing `volume::Store` using system wall-clock milliseconds.
    pub fn new(store: Arc<Store>, frame_format: BranchFrameFormatSource) -> Self {
        Self::with_bridge(store, Arc::new(NoopKvDurabilityPort), frame_format)
    }

    /// Open a branch store wired to `pool::approval::Runtime` for Tier-1 fencing, replication,
    /// and pre-snapshot approval-journal settlement.
    pub fn with_runtime(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        frame_format: BranchFrameFormatSource,
    ) -> Self {
        let pin_cache = pin_cache::for_store(store.id());
        let bridge: Arc<dyn KvDurabilityPort> = Arc::clone(&runtime) as Arc<dyn KvDurabilityPort>;
        Self {
            store,
            pin_cache,
            bridge,
            runtime: Some(runtime),
            registry: Arc::new(MergeApplierRegistry::new()),
            clock_ms: Arc::new(now_ms),
            frame_format,
        }
    }

    /// Open a branch store with an explicit [`KvDurabilityPort`].
    pub fn with_bridge(
        store: Arc<Store>,
        bridge: Arc<dyn KvDurabilityPort>,
        frame_format: BranchFrameFormatSource,
    ) -> Self {
        let pin_cache = pin_cache::for_store(store.id());
        let this = Self {
            store,
            pin_cache,
            bridge,
            runtime: None,
            clock_ms: Arc::new(now_ms),
            frame_format,
            registry: Arc::new(MergeApplierRegistry::new()),
        };
        let _ = this.backfill_history_index_if_needed();
        this
    }

    /// Open a branch store with an explicit deterministic millisecond clock (useful for tests).
    pub fn with_clock(
        store: Arc<Store>,
        clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
        frame_format: BranchFrameFormatSource,
    ) -> Self {
        let pin_cache = pin_cache::for_store(store.id());
        let this = Self {
            store,
            pin_cache,
            bridge: Arc::new(NoopKvDurabilityPort),
            runtime: None,
            clock_ms,
            frame_format,
            registry: Arc::new(MergeApplierRegistry::new()),
        };
        let _ = this.backfill_history_index_if_needed();
        this
    }

    /// Attach a [`KvDurabilityPort`] (builder-style).
    pub fn with_durability(mut self, bridge: Arc<dyn KvDurabilityPort>) -> Self {
        self.bridge = bridge;
        self
    }

    /// Attach a `pool::approval::Runtime` for Tier-1 fencing, replication, and journal settlement.
    pub fn with_approval_runtime(mut self, runtime: Arc<Runtime>) -> Self {
        self.bridge = Arc::clone(&runtime) as Arc<dyn KvDurabilityPort>;
        self.runtime = Some(runtime);
        self
    }

    /// Materialize any pending approval-journal objects into `MetadataStore` before taking a
    /// branch or stack snapshot cut.
    pub(super) fn settle_pending_before_snapshot(&self) -> Result<()> {
        if let Some(runtime) = &self.runtime {
            runtime.settle_all_pending_objects()?;
        }
        Ok(())
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Borrow the configured [`KvDurabilityPort`].
    pub(crate) fn bridge(&self) -> &dyn KvDurabilityPort {
        self.bridge.as_ref()
    }

    /// Borrow the store-scoped atomic branch-pin presence cache.
    pub(crate) fn pin_cache(&self) -> &Arc<BranchPinPresenceCache> {
        &self.pin_cache
    }

    /// Current timestamp in milliseconds from this store's clock.
    pub(super) fn now_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    /// Borrow the process-wide [`BranchFrameFormatSource`] handle.
    pub fn frame_format_source(&self) -> &BranchFrameFormatSource {
        &self.frame_format
    }

    /// Report the active [`BranchFrameFormat`] for this store.
    pub fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        Ok(self.frame_format.current())
    }

    /// CAS set-if-absent adoption of a legacy owner onto an existing branch record.
    ///
    /// - Requires `GJBR02` active; otherwise fails closed with [`Error::FeatureNotActive`].
    /// - Re-adopting the same owner is an idempotent no-op.
    /// - Adopting a different owner returns [`Error::Conflict`] without modifying the record.
    pub fn adopt_legacy_owner(&self, branch_id: &BranchId, owner: &BranchOwner) -> Result<()> {
        if branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot adopt owner on reserved 'main' branch".into(),
            ));
        }
        let frame_format = self.frame_format.current();
        if frame_format != BranchFrameFormat::Gjbr02 {
            return Err(Error::FeatureNotActive);
        }
        let _catalog_guard = lock_catalog();
        let _overlay_guard = lock_overlay(branch_id);
        let snap = self.store.snapshot()?;
        let (mut meta, stored) = stored_branch_from_snapshot(&snap, branch_id)?;
        drop(snap);
        match meta.owner.as_ref() {
            Some(existing) if existing == owner => return Ok(()),
            Some(_) => {
                return Err(Error::Conflict(
                    format!("branch '{branch_id}' already has a different owner").into(),
                ));
            }
            None if stored == BranchFrameFormat::Gjbr02 => {
                return Err(Error::Conflict(
                    format!("branch '{branch_id}' is not a legacy branch").into(),
                ));
            }
            None => {}
        }
        meta.owner = Some(owner.clone());
        let encoded = encode_branch_rewrite(&meta, stored, frame_format)?;
        let ops = [OwnedKvOp::Put(keys::branch_meta_key(branch_id), encoded)];
        commit_branch_ops(&self.store, self.bridge(), &ops, true)
    }
    /// Attach a [`MergeApplierRegistry`] for typed diff decoding and per-service write-path merge.
    pub fn with_merge_registry(mut self, registry: Arc<MergeApplierRegistry>) -> Self {
        self.registry = registry;
        self
    }

    /// Borrow the configured [`MergeApplierRegistry`].
    pub fn merge_registry(&self) -> &Arc<MergeApplierRegistry> {
        &self.registry
    }

    /// Open a [`BranchOverlayView`] for a branch and optional `as_of` target.
    pub fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BranchOverlayView> {
        Ok(BranchOverlayView::open(
            Arc::clone(&self.store),
            branch_id,
            as_of,
            self.frame_format.clone(),
        )?
        .with_bridge(Arc::clone(&self.bridge)))
    }
}

impl BranchPort for BranchStore {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        Self::create_branch(self, req)
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        Self::get_branch(self, branch_id)
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        Self::list_branches(self, scope)
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        Self::delete_branch(self, req)
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        Self::diff_branches(self, req)
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        Self::merge_branch(self, req)
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        Self::resolve_as_of(self, as_of)
    }

    fn adopt_legacy_owner(&self, branch_id: &BranchId, owner: &BranchOwner) -> Result<()> {
        Self::adopt_legacy_owner(self, branch_id, owner)
    }

    fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        Self::branch_frame_format(self)
    }
}
