//! Embedded `volume::Store` table + hybrid vector storage engine.

mod batch;
pub mod branch;
pub mod branch_search;
pub(crate) mod branch_view;
pub mod bridge;
pub mod cdc_gate;
pub mod codec;
mod cold_runtime;
mod ddl;
mod ddl_generation;
pub mod gc_roots;
mod hot_cache;
pub mod hybrid;
pub mod hybrid_search;
pub(crate) mod kv_retirement;
mod lire;
mod metrics;
pub mod pipeline;
mod platform;
pub mod projection;
mod registry;
pub mod scanner;
mod schema_cache;
pub(crate) use schema_cache::{global_table_generation_key, global_table_name_key};
pub mod sparse;
pub mod split;
mod split_codec;
pub(crate) mod split_reconcile;
pub mod store_io;
pub(crate) mod stream_gen;
pub mod tx_2pc;
pub mod vector_search;
pub mod vector_tiering;
pub mod write_tx;

use crate::{
    engine::{
        cold_runtime::ColdTierRuntime, registry::VectorIndexRegistry, schema_cache::SchemaCatalog,
        vector_tiering::AtomicVectorPerfMetrics,
    },
    workers::{GsiApplier, SpfreshMaintainer},
};
use contracts::slab::SlabPort;
use contracts::table::{
    AbortTransactReq, ApplyGsiBatchReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionId, PollCdcReq, PollCdcResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp,
    StreamConsumerPort, TableId, TableMetricsSnapshot, TablePort, TableScanPort, TransactWriteReq,
    TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
    VectorSearchPort,
};
use model::Result;
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use volume::Store;

pub(crate) use bridge::BridgeSlot;
pub use bridge::{WriteContext, WriteOpKind};
pub use contracts::storage::KvDurabilityPort;
pub use gc_roots::{TableExtentRootVisitor, visit_table_snapshot_extents};
pub(crate) use metrics::AtomicTableOps;
pub(crate) use registry::CowMap;

/// Embedded DynamoDB-compatible ordered NoSQL + SPFresh vector engine backed by `volume::Store`.
///
/// Acts as a cohesive Facade over three internal subsystems:
/// - `SchemaCatalog`: lock-free schema/name caches, DDL lock, and epoch validation
/// - `VectorIndexRegistry`: lock-free SPFresh/payload/sparse/multivec caches, generations, delta trackers, and maintenance lock
/// - `ColdTierRuntime`: Cold Tier 2 range-read port, S3-FIFO caches, and atomic vector perf counters
#[derive(Clone)]
pub struct TableEngine {
    pub(crate) store: Arc<Store>,
    pub(crate) bridge: BridgeSlot,
    pub(crate) default_partition_id: PartitionId,
    pub(crate) write_timeout: Duration,
    pub(crate) now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub(crate) decisions:
        Arc<std::sync::OnceLock<Arc<dyn contracts::table::decision::DecisionPort>>>,
    // Scheduling hint only. Restarting from the oldest entry is always safe.
    pub(crate) tx_gc_resume: Arc<Mutex<Option<tx_2pc::GcCursor>>>,
    pub(crate) tx_lock_ttl_ms: u64,
    pub(crate) cdc_retention_ms: u64,
    pub(crate) cdc_reclaim_cursors: Arc<model::cache::ShardedCache<TableId, (u64, u64, u64)>>,
    pub(crate) active_publications: crate::auto_rag::publication::ActivePublications,
    // One platform KVStore data table per engine. Shared across worker clones.
    pub(crate) kv_retirement_resume: Arc<Mutex<Option<Vec<u8>>>>,
    pub(crate) write_coordinator: Arc<write_tx::combiner::TableWriteCoordinator>,
    ops: Arc<CowMap<TableId, Arc<AtomicTableOps>>>,
    ensure_lock: Arc<Mutex<()>>,
    schema_catalog: SchemaCatalog,
    vector_registry: VectorIndexRegistry,
    cold_runtime: ColdTierRuntime,
    /// Shared `Arc` aliases of subsystem internals kept for crate-sibling consumers outside
    /// `engine/` (`workers::spfresh_maintainer` and crate-level tests).
    pub(crate) vector_maint_lock: Arc<Mutex<()>>,
    pub(crate) vector_perf: Arc<AtomicVectorPerfMetrics>,
    gsi_resolver: Arc<dyn projection::GsiResolver>,
    pub(crate) schema_fences: Arc<[(TableId, u64)]>,
}

impl TableEngine {
    pub fn with_gsi_resolver(mut self, resolver: Arc<dyn projection::GsiResolver>) -> Self {
        self.gsi_resolver = resolver;
        self
    }

    /// Opens a standalone local `TableEngine` atop `store` without a [`KvDurabilityPort`].
    pub fn new(store: Arc<Store>, slab_port: Arc<dyn SlabPort>) -> Self {
        Self::with_bridge_slot(store, BridgeSlot::none(), slab_port)
    }

    /// Opens a `TableEngine` atop `store` with a custom [`KvDurabilityPort`].
    pub fn with_bridge(
        store: Arc<Store>,
        bridge: Arc<dyn KvDurabilityPort>,
        slab_port: Arc<dyn SlabPort>,
    ) -> Self {
        Self::with_bridge_slot(store, BridgeSlot::some(bridge), slab_port)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(store: Arc<Store>) -> Self {
        let slab_port = cold_runtime::test_slab_port_for_store(&store);
        Self::new(store, slab_port)
    }

    #[cfg(test)]
    pub(crate) fn with_bridge_for_test(
        store: Arc<Store>,
        bridge: Arc<dyn KvDurabilityPort>,
    ) -> Self {
        let slab_port = cold_runtime::test_slab_port_for_store(&store);
        Self::with_bridge(store, bridge, slab_port)
    }

    fn with_bridge_slot(
        store: Arc<Store>,
        bridge: BridgeSlot,
        slab_port: Arc<dyn SlabPort>,
    ) -> Self {
        let schema_catalog = SchemaCatalog::new();
        let vector_registry = VectorIndexRegistry::new();
        let cold_runtime = ColdTierRuntime::new(&store, slab_port);
        let vector_maint_lock = Arc::clone(vector_registry.maint_lock_arc());
        let vector_perf = Arc::clone(cold_runtime.perf());
        Self {
            store,
            bridge,
            default_partition_id: PartitionId(1),
            write_timeout: Duration::from_secs(10),
            now_ms: Arc::new(model::time::now_ms),
            decisions: Arc::default(),
            tx_gc_resume: Arc::default(),
            tx_lock_ttl_ms: tx_2pc::DEFAULT_2PC_LOCK_TTL_MS,
            cdc_retention_ms: cdc_gate::CDC_STREAM_RETENTION_MS,
            cdc_reclaim_cursors: Arc::new(model::cache::ShardedCache::new(4096)),
            kv_retirement_resume: Arc::default(),
            active_publications: Default::default(),
            write_coordinator: Arc::new(write_tx::combiner::TableWriteCoordinator::new()),
            ops: Arc::new(CowMap::new()),
            ensure_lock: Arc::new(Mutex::new(())),
            schema_catalog,
            vector_registry,
            cold_runtime,
            vector_maint_lock,
            vector_perf,
            gsi_resolver: Arc::new(projection::LocalGsiResolver),
            schema_fences: Arc::from([]),
        }
    }

    /// Returns a cloned handle that enforces the given `(TableId, incarnation_fingerprint)`
    /// fences before reading or mutating any fenced table.
    pub fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Self {
        let mut cloned = self.clone();
        cloned.schema_fences = Arc::from(fences);
        cloned
    }

    /// Attaches the canonical [`SlabPort`] backend for table large extents (`>= 4 KiB`) and cold vector segments.
    pub fn with_slab_port(mut self, slab_port: Arc<dyn SlabPort>) -> Self {
        self.cold_runtime.set_slab_port(slab_port);
        self
    }

    /// Configures the byte budget for the bounded S3-FIFO Cold Tier 2 posting cache.
    #[cfg(test)]
    pub fn with_cold_cache_bytes(mut self, max_bytes: usize) -> Self {
        self.cold_runtime.set_cold_cache_bytes(max_bytes);
        self
    }

    /// Returns the attached [`SlabPort`] backend.
    pub fn slab_port(&self) -> &Arc<dyn SlabPort> {
        self.cold_runtime.slab_port()
    }

    /// Overrides the logical `PartitionId` stamped into emitted CDC events.
    pub fn with_partition_id(mut self, partition_id: PartitionId) -> Result<Self> {
        partition_id.validate()?;
        self.default_partition_id = partition_id;
        Ok(self)
    }

    /// Overrides the clock source (in epoch milliseconds) for deterministic tests.
    pub fn with_clock(mut self, now_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now_ms = now_ms;
        self
    }

    /// Configures the CDC retention window, preserving a nonzero time horizon.
    pub fn with_cdc_retention_ms(mut self, retention_ms: u64) -> Self {
        self.cdc_retention_ms = retention_ms.max(1);
        self
    }

    /// Overrides the 2PC prepare lock lease TTL in milliseconds (clamped to `[1, MAX_2PC_LOCK_TTL_MS]`).
    #[cfg(test)]
    pub fn with_2pc_lock_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.tx_lock_ttl_ms = ttl_ms.clamp(1, tx_2pc::MAX_2PC_LOCK_TTL_MS);
        self
    }

    /// Returns a handle to the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Runs `f` under `model::io::Class::Control` whenever `schema` is `PlatformManaged`.
    #[inline]
    pub(crate) fn with_table_io_class<T>(
        &self,
        schema: &contracts::table::TableSchema,
        f: impl FnOnce() -> T,
    ) -> T {
        if schema.is_platform_managed() {
            model::io::with_class(model::io::Class::Control, f)
        } else {
            f()
        }
    }

    pub(crate) fn lock_write_shard(
        &self,
        table_id: TableId,
    ) -> write_tx::combiner::ShardExclusiveGuard<'_> {
        self.write_coordinator.lock_shard(table_id)
    }

    pub(crate) fn lock_write_shards(
        &self,
        table_ids: &[TableId],
    ) -> Vec<write_tx::combiner::ShardExclusiveGuard<'_>> {
        self.write_coordinator.lock_shards(table_ids)
    }

    pub(crate) fn spfresh_gen_state(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::SpfreshIndexGeneration> {
        self.vector_registry.spfresh_gen_state(table_id, vidx_id)
    }

    pub(crate) fn vec_delta_tracker(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::VecDeltaTracker> {
        self.vector_registry.vec_delta_tracker(table_id, vidx_id)
    }

    pub(crate) fn cdc_reclaim_cursor(
        &self,
        table_id: TableId,
        incarnation_fp: u64,
    ) -> Option<(u64, u64)> {
        self.cdc_reclaim_cursors
            .get(&table_id)
            .filter(|(fp, _, _)| *fp == incarnation_fp)
            .map(|(_, after, upper)| (after, upper))
    }

    pub(crate) fn set_cdc_reclaim_cursor(
        &self,
        table_id: TableId,
        incarnation_fp: u64,
        after: u64,
        upper: u64,
    ) {
        self.cdc_reclaim_cursors
            .insert(table_id, (incarnation_fp, after, upper));
    }

    pub(crate) fn clear_cdc_reclaim_cursor(&self, table_id: TableId) {
        self.cdc_reclaim_cursors.remove(&table_id);
    }

    pub(crate) fn invalidate_spfresh_index(&self, table_id: TableId, vidx_id: u32) {
        let store_gen = self.store.generation().unwrap_or(0);
        self.vector_registry
            .invalidate_spfresh(table_id, vidx_id, store_gen);
        self.cold_runtime
            .invalidate_spfresh_index(table_id, vidx_id);
    }
}

impl TablePort for TableEngine {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.help_locked_row(self.put_item_impl(req), req.table_id, || {
            let schema = self.get_table_schema(req.table_id)?;
            contracts::table::TableKey::from_item(&req.item, &schema.key_schema)
        })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.get_item_impl(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.help_locked_row(self.update_item_impl(req), req.table_id, || {
            Ok(req.key.clone())
        })
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.help_locked_row(self.delete_item_impl(req), req.table_id, || {
            Ok(req.key.clone())
        })
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.query_impl(req)
    }

    fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        TableEngine::get_settled_item(self, req)
    }

    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.read_query(req, true)
    }

    fn batch_get_snapshot(
        &self,
        entry: &contracts::table::BatchGetTableKeys,
    ) -> Result<BatchGetResp> {
        self.batch_get(&BatchGetReq {
            tables: vec![entry.clone()],
            page_bytes: None,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_get_impl(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.batch_write_impl(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_write_impl(req, None)
    }

    fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
        self.transact_write_impl(req, Some(before_ms)).map(drop)
    }

    fn put_decision_before(
        &self,
        req: &PutItemReq,
        deadline: model::KvCommitDeadline,
    ) -> Result<()> {
        self.put_decision_before_impl(req, deadline)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.prepare_transact_item_impl(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.commit_transact_impl(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.abort_transact_impl(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.table_metrics_impl(table_id)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(TableEngine::with_schema_fences(self, fences)))
    }
}

impl TableScanPort for TableEngine {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.scan_impl(req)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        Some(Arc::new(TableEngine::with_schema_fences(self, fences)))
    }
}

impl VectorSearchPort for TableEngine {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.vector_query_impl(req)
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        req.validate()?;
        SpfreshMaintainer::new(self).maintain_once(req.table_id, &req.index_name)
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.hybrid_query_impl(req)
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.multi_vector_query_impl(req)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        Some(Arc::new(TableEngine::with_schema_fences(self, fences)))
    }
}

impl StreamConsumerPort for TableEngine {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        GsiApplier::new(self).poll_cdc(req)
    }

    fn apply_gsi_batch(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        GsiApplier::new(self).apply_gsi_mutations(req)
    }
}

