#![forbid(unsafe_code)]
//! O(1) COW Branch Catalog backed by `volume::Store`.

mod anchor;
mod history_pins;
pub(super) use history_pins::matching_history_pin_keys;
mod mutate;

pub use anchor::{AnchorPhase, ShardSnapshotAnchor, StackCutSample};
pub(crate) use branch::pin_cache::{
    BranchPinPresenceCache, for_store as pin_cache_for_store,
    has_any_pins_cached_tx as has_any_branch_pins_cached_tx,
};
pub(crate) use branch::view::main_last_write_gen as read_main_last_write_gen_snap;
pub(crate) use mutate::{allocate_main_generation, record_main_preimage, record_main_preimage_ops};

use super::overlay::BranchOverlayView;
use super::registry::MergeApplierRegistry;
use crate::approval::Runtime;
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchPort, BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq,
        DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
    },
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::{Result, time::now_ms};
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
    writer: crate::microstore::BranchWriter,
    registry: Arc<MergeApplierRegistry>,
}

impl BranchStore {
    pub(crate) fn with_writer(mut self, writer: crate::microstore::BranchWriter) -> Self {
        self.writer = writer;
        self
    }

    pub fn mounted_writer(
        &self,
    ) -> Result<Option<Arc<dyn contracts::table::decision::BranchWriterPort>>> {
        self.writer
            .get()
            .map(|port| {
                port.upgrade()
                    .ok_or_else(|| model::Error::conflict("branch authority stopped"))
            })
            .transpose()
    }

    fn check_admission(
        &self,
        hold: Option<&contracts::table::decision::BranchReservation>,
    ) -> Result<()> {
        if hold.is_none() && self.writer.get().is_some() {
            return Err(model::Error::conflict("branch reservation required"));
        }
        Ok(())
    }

    /// Open a branch store over an existing `volume::Store` using system wall-clock milliseconds.
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_bridge(store, Arc::new(NoopKvDurabilityPort))
    }

    /// Open a branch store wired to `pool::approval::Runtime` for Tier-1 fencing, replication,
    /// and pre-snapshot approval-journal settlement.
    pub fn with_runtime(store: Arc<Store>, runtime: Arc<Runtime>) -> Self {
        let pin_cache = pin_cache_for_store(store.id());
        let bridge: Arc<dyn KvDurabilityPort> = Arc::clone(&runtime) as Arc<dyn KvDurabilityPort>;
        Self {
            store,
            pin_cache,
            bridge,
            runtime: Some(runtime.clone()),
            registry: Arc::new(MergeApplierRegistry::new()),
            clock_ms: Arc::new(now_ms),
            writer: runtime.branch_writer.clone(),
        }
    }

    /// Open a branch store with an explicit [`KvDurabilityPort`].
    pub fn with_bridge(store: Arc<Store>, bridge: Arc<dyn KvDurabilityPort>) -> Self {
        let pin_cache = pin_cache_for_store(store.id());
        Self {
            store,
            pin_cache,
            bridge,
            runtime: None,
            clock_ms: Arc::new(now_ms),
            writer: Arc::default(),
            registry: Arc::new(MergeApplierRegistry::new()),
        }
    }

    /// Open a branch store with an explicit deterministic millisecond clock (useful for tests).
    pub fn with_clock(store: Arc<Store>, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        let pin_cache = pin_cache_for_store(store.id());
        Self {
            store,
            pin_cache,
            bridge: Arc::new(NoopKvDurabilityPort),
            runtime: None,
            clock_ms,
            writer: Arc::default(),
            registry: Arc::new(MergeApplierRegistry::new()),
        }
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
    pub(in crate::branch) fn now_ms(&self) -> u64 {
        (self.clock_ms)()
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
        Ok(
            BranchOverlayView::open(Arc::clone(&self.store), branch_id, as_of)?
                .with_bridge(Arc::clone(&self.bridge)),
        )
    }

    pub(in crate::branch) fn merge_snapshot(
        &self,
        dataset: model::DatasetId,
        key: &str,
        read_only: bool,
    ) -> Result<volume::Snapshot> {
        if let Some(runtime) = &self.runtime {
            return runtime.settled_object_snapshot(dataset, key, read_only);
        }
        self.store.snapshot()
    }

    /// Fetch branch metadata (`"main"` synthesizes a live trunk descriptor).
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        branch::view::get_branch_from_snapshot(&self.store.snapshot()?, branch_id)
    }

    /// Read placement evidence and the origin from a single pinned generation.
    pub fn stamped_branch(
        &self,
        id: &BranchId,
    ) -> Result<(BranchRef, contracts::table::decision::BranchReservation)> {
        use contracts::table::decision::BranchReservation;
        let snap = self.store.snapshot()?;
        let stamp = snap
            .get_with(&BranchReservation::stamp_key(id), BranchReservation::decode)?
            .ok_or(model::Error::NotFound)?;
        Ok((branch::view::get_branch_from_snapshot(&snap, id)?, stamp))
    }

    /// List all branches in the catalog, optionally filtered by [`BranchScope`].
    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        branch::view::list_branches_from_snapshot(&self.store.snapshot()?, scope)
    }

    /// Resolve an [`AsOfPoint`] into an exact store generation.
    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        branch::view::resolve_as_of_snapshot(&self.store.snapshot()?, as_of)
    }

    /// Enumerate main-trunk keys changed strictly after `base_generation` via `\x82branch_hgen/`.
    pub fn changed_since(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<branch::ChangePage> {
        branch::changed_since(
            &self.store.snapshot()?,
            key_prefix,
            base_generation,
            cursor,
            limit,
        )
    }

    /// Identical to [`Self::changed_since`], also returning seek and index-key read counters.
    pub fn changed_since_counted(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(branch::ChangePage, branch::ChangeScanStats)> {
        branch::changed_since_counted(
            &self.store.snapshot()?,
            key_prefix,
            base_generation,
            cursor,
            limit,
        )
    }
}

/// Return `true` when `snap` holds at least one branch whose [`BranchScope`] satisfies `matches`.
pub(crate) fn has_scoped_branch_snap(
    snap: &volume::Snapshot,
    matches: impl Fn(&BranchScope) -> bool,
) -> Result<bool> {
    if !snap.may_contain_prefix(branch::keys::META) {
        return Ok(false);
    }
    let mut found = false;
    crate::scan_prefix_paged(snap, branch::keys::META).visit(|_, value| {
        if !found && matches(&branch::codec::decode_ref(value)?.scope) {
            found = true;
        }
        Ok(())
    })?;
    Ok(found)
}

/// Enforce the canonical typed branchability contract before publishing any table fork or pin.
pub(super) fn check_table_scope_branchable(
    snap: &volume::Snapshot,
    scope: &BranchScope,
) -> Result<()> {
    use contracts::table::{
        TableId, decode_table_schema, global_table_name_meta_key, table_schema_meta_key,
    };
    let BranchScope::Table(target) = scope else {
        return Ok(());
    };
    let name_key = global_table_name_meta_key(target);
    let table_id = if name_key.len() <= volume::tree::MAX_KEY_BYTES {
        snap.get_with(&name_key, |raw| {
            if raw.len() != 8 {
                return Err(model::Error::corruption("invalid table_name id pointer"));
            }
            let id = TableId(model::binary::read_u64_be(raw)?);
            id.validate()?;
            Ok(id)
        })?
    } else {
        None
    }
    .or_else(|| {
        target
            .parse::<u64>()
            .ok()
            .map(TableId)
            .filter(|id| id.validate().is_ok())
    });
    let schema = match table_id {
        Some(id) => snap.get_with(&table_schema_meta_key(id)?, decode_table_schema)?,
        None => None,
    };
    contracts::table::require_branchable_table_target(schema.as_ref(), target)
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
}
