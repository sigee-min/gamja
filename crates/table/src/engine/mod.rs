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
#[cfg(test)]
mod history_backfill_tests;
mod hot_cache;
pub mod hybrid;
pub mod hybrid_search;
pub(crate) mod kv_retirement;
mod lire;
mod metrics;
pub mod pipeline;
mod platform;
mod platform_migration;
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
mod vector_migration;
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
#[cfg(test)]
use registry::{SpfreshIndexCache, write_lock_shard_index};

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
    history_backfill_error: Arc<Mutex<Option<Arc<model::Error>>>>,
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
    pub(crate) branch_frame_format: contracts::branch::BranchFrameFormatSource,
    #[cfg(test)]
    pub(crate) spfresh_indexes: SpfreshIndexCache,
}

impl TableEngine {
    pub fn with_gsi_resolver(mut self, resolver: Arc<dyn projection::GsiResolver>) -> Self {
        self.gsi_resolver = resolver;
        self
    }

    /// Opens a standalone local `TableEngine` atop `store` without a [`KvDurabilityPort`].
    pub fn new(
        store: Arc<Store>,
        slab_port: Arc<dyn SlabPort>,
        branch_frame_format: contracts::branch::BranchFrameFormatSource,
    ) -> Self {
        Self::with_bridge_slot(store, BridgeSlot::none(), slab_port, branch_frame_format)
    }

    /// Opens a `TableEngine` atop `store` with a custom [`KvDurabilityPort`].
    pub fn with_bridge(
        store: Arc<Store>,
        bridge: Arc<dyn KvDurabilityPort>,
        slab_port: Arc<dyn SlabPort>,
        branch_frame_format: contracts::branch::BranchFrameFormatSource,
    ) -> Self {
        Self::with_bridge_slot(
            store,
            BridgeSlot::some(bridge),
            slab_port,
            branch_frame_format,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(store: Arc<Store>) -> Self {
        let slab_port = cold_runtime::test_slab_port_for_store(&store);
        Self::new(
            store,
            slab_port,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_bridge_for_test(
        store: Arc<Store>,
        bridge: Arc<dyn KvDurabilityPort>,
    ) -> Self {
        let slab_port = cold_runtime::test_slab_port_for_store(&store);
        Self::with_bridge(
            store,
            bridge,
            slab_port,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
    }

    fn with_bridge_slot(
        store: Arc<Store>,
        bridge: BridgeSlot,
        slab_port: Arc<dyn SlabPort>,
        branch_frame_format: contracts::branch::BranchFrameFormatSource,
    ) -> Self {
        let schema_catalog = SchemaCatalog::new();
        let vector_registry = VectorIndexRegistry::new();
        let cold_runtime = ColdTierRuntime::new(&store, slab_port);
        let vector_maint_lock = Arc::clone(vector_registry.maint_lock_arc());
        let vector_perf = Arc::clone(cold_runtime.perf());
        #[cfg(test)]
        let spfresh_indexes = Arc::clone(vector_registry.spfresh_indexes());
        let engine = Self {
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
            history_backfill_error: Arc::default(),
            ensure_lock: Arc::new(Mutex::new(())),
            schema_catalog,
            vector_registry,
            cold_runtime,
            vector_maint_lock,
            vector_perf,
            gsi_resolver: Arc::new(projection::LocalGsiResolver),
            schema_fences: Arc::from([]),
            branch_frame_format,
            #[cfg(test)]
            spfresh_indexes,
        };
        if let Err(error) = engine.backfill_branch_history_index_if_needed() {
            *engine.history_backfill_error.lock() = Some(Arc::new(error));
        }
        engine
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

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::test_support::{get, put, simple_schema, temp_engine, tkey};
    use contracts::table::{AttributeValue, ReturnValues, UpdateExpr, UpdateItemReq};
    use model::{CachePadded, Error};
    use std::{
        collections::BTreeMap,
        sync::{
            Barrier, Condvar, Mutex as StdMutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    #[test]
    fn schema_cache_skips_btree_on_live_epoch_and_falls_back_on_historical() -> Result<()> {
        let (_dir, store, engine) = temp_engine("schema-cache.img")?;
        let tid = TableId(77);
        let snap_before = store.snapshot()?;
        engine.create_table(&simple_schema(tid, "orders-v1", "pk_v1", false))?;
        let snap_v1 = store.snapshot()?;
        let s1 = engine.get_table_schema_from_snap(&snap_v1, tid)?;
        assert_eq!(
            (s1.name.as_str(), engine.schema_catalog.snap_lookups()),
            ("orders-v1", 0)
        );

        put(
            &engine,
            tid,
            BTreeMap::from([("pk_v1".into(), AttributeValue::S("k1".into()))]),
        )?;
        let snap_put = store.snapshot()?;
        let reads = store.logical_key_reads();
        assert!(
            Arc::ptr_eq(&s1, &engine.get_table_schema_from_snap(&snap_put, tid)?)
                && engine.schema_catalog.snap_lookups() == 0
        );
        assert_eq!(store.logical_key_reads(), reads);
        assert!(matches!(
            engine.get_table_schema_from_snap(&snap_before, tid),
            Err(Error::NotFound)
        ));
        assert!(
            Arc::ptr_eq(&s1, &engine.get_table_schema_from_snap(&snap_put, tid)?)
                && engine.schema_catalog.snap_lookups() == 1
        );

        engine.delete_table(tid)?;
        assert!(matches!(
            engine.get_table_schema_from_snap(&store.snapshot()?, tid),
            Err(Error::NotFound)
        ));
        engine.create_table(&simple_schema(tid, "orders-v2", "pk_v2", false))?;
        let snap_v2 = store.snapshot()?;
        let live_v2 = engine.get_table_schema_from_snap(&snap_v2, tid)?;
        assert_eq!(
            (
                live_v2.name.as_str(),
                live_v2.key_schema.partition_key.name.as_str()
            ),
            ("orders-v2", "pk_v2")
        );
        assert_eq!(
            engine.get_table_schema_from_snap(&snap_v1, tid)?.name,
            "orders-v1"
        );
        assert!(Arc::ptr_eq(
            &live_v2,
            &engine.get_table_schema_from_snap(&snap_v2, tid)?
        ));

        let reopened = TableEngine::new_for_test(Arc::clone(&store));
        let (re1, re2) = (
            reopened.get_table_schema_from_snap(&snap_v2, tid)?,
            reopened.get_table_schema_from_snap(&snap_v2, tid)?,
        );
        assert!(Arc::ptr_eq(&re1, &re2) && reopened.schema_catalog.snap_lookups() == 1);
        assert!(Arc::ptr_eq(
            &engine.vector_maint_lock,
            engine.vector_registry.maint_lock_arc()
        ));
        assert!(Arc::ptr_eq(
            &engine.spfresh_indexes,
            engine.vector_registry.spfresh_indexes()
        ));
        assert!(Arc::ptr_eq(&engine.vector_perf, engine.cold_runtime.perf()));
        engine.delete_table(tid)?;
        assert!(matches!(
            reopened.get_table_schema(tid),
            Err(Error::NotFound)
        ));
        Ok(())
    }

    struct RendezvousBridge(usize, AtomicBool, StdMutex<(usize, usize)>, Condvar);
    impl KvDurabilityPort for RendezvousBridge {
        fn commit_kv_ops(&self, _: u64, _: &[u8]) -> Result<bool> {
            if self.1.load(Ordering::Acquire) {
                let mut g = self.2.lock().unwrap();
                g.0 += 1;
                g.1 = g.1.max(g.0);
                if g.0 >= self.0 {
                    self.3.notify_all();
                } else {
                    let (ng, res) = self
                        .3
                        .wait_timeout_while(g, Duration::from_secs(2), |(_, p)| *p < self.0)
                        .unwrap();
                    g = ng;
                    if res.timed_out() && g.1 < self.0 {
                        g.0 -= 1;
                        return Err(Error::Conflict("timeout".into()));
                    }
                }
                g.0 -= 1;
            }
            Ok(false)
        }
    }

    #[test]
    fn write_lock_shards_ddl_serialization_and_sharded_ops_counters() -> Result<()> {
        assert_eq!(
            std::mem::align_of::<CachePadded<write_tx::combiner::ShardCombiner>>(),
            model::CACHE_LINE_ALIGN
        );
        assert_eq!(
            (
                write_lock_shard_index(TableId(1)),
                write_lock_shard_index(TableId(64)),
                write_lock_shard_index(TableId(65))
            ),
            (1, 0, 1)
        );

        let (_dir, store, _) = temp_engine("shards.img")?;
        let bridge = Arc::new(RendezvousBridge(
            4,
            AtomicBool::new(false),
            StdMutex::new((0, 0)),
            Condvar::new(),
        ));
        let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone());
        for i in 0..4u64 {
            engine.create_table(&simple_schema(
                TableId(100 + i),
                &format!("tbl-{i}"),
                "pk",
                false,
            ))?;
        }
        bridge.1.store(true, Ordering::Release);
        std::thread::scope(|s| -> Result<()> {
            let hs: Vec<_> = (0..4u64)
                .map(|i| {
                    let eng = engine.clone();
                    s.spawn(move || {
                        put(
                            &eng,
                            TableId(100 + i),
                            BTreeMap::from([("pk".into(), AttributeValue::S(format!("r-{i}")))]),
                        )
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        assert_eq!(bridge.2.lock().unwrap().1, 4);
        bridge.1.store(false, Ordering::Release);

        // Same-table RMW serialization + DDL race + sorted lock_write_shards + concurrent ops/COW registries.
        let tid = TableId(7);
        engine.create_table(&simple_schema(tid, "counters", "pk", false))?;
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S("k".into())),
                ("cnt".into(), AttributeValue::N("0".into())),
            ]),
        )?;
        std::thread::scope(|s| -> Result<()> {
            let hs: Vec<_> = (0..4)
                .map(|_| {
                    let eng = engine.clone();
                    s.spawn(move || -> Result<()> {
                        for _ in 0..10 {
                            eng.update_item(&UpdateItemReq {
                                table_id: tid,
                                key: tkey("k", None),
                                update: UpdateExpr {
                                    expression: "SET #c = #c + :o".into(),
                                    expr_attr_names: BTreeMap::from([("#c".into(), "cnt".into())]),
                                    expr_attr_values: BTreeMap::from([(
                                        ":o".into(),
                                        AttributeValue::N("1".into()),
                                    )]),
                                },
                                condition: None,
                                return_values: ReturnValues::None,
                            })?;
                        }
                        Ok(())
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        assert_eq!(
            get(&engine, tid, tkey("k", None), true)?
                .unwrap()
                .get("cnt"),
            Some(&AttributeValue::N("40".into()))
        );

        let (ok, cf, bar) = (AtomicUsize::new(0), AtomicUsize::new(0), Barrier::new(2));
        std::thread::scope(|s| {
            for off in 0..2u64 {
                let (eng, ok_r, cf_r, b) = (engine.clone(), &ok, &cf, &bar);
                s.spawn(move || {
                    b.wait();
                    match eng.create_table(&simple_schema(
                        TableId(200 + off),
                        "shared-name",
                        "pk",
                        false,
                    )) {
                        Ok(()) => {
                            ok_r.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(Error::Conflict(_)) => {
                            cf_r.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("{e:?}"),
                    }
                });
            }
        });
        assert_eq!(
            (
                ok.load(Ordering::Relaxed),
                cf.load(Ordering::Relaxed),
                engine
                    .lock_write_shards(&[TableId(65), TableId(10), TableId(1), TableId(10)])
                    .len()
            ),
            (1, 1, 2)
        );

        let ops_bar = Barrier::new(4);
        std::thread::scope(|s| -> Result<()> {
            let hs: Vec<_> = (0..4usize)
                .map(|t| {
                    let (eng, b) = (engine.clone(), &ops_bar);
                    s.spawn(move || -> Result<()> {
                        b.wait();
                        for step in 0..100u64 {
                            eng.record_read(tid);
                            if (t as u64 + step).is_multiple_of(2) {
                                eng.record_write(tid);
                            }
                            if step.is_multiple_of(5) {
                                eng.record_vector_query(tid);
                            }
                        }
                        let dt = TableId(300 + t as u64);
                        eng.create_table(&simple_schema(dt, &format!("dyn-{t}"), "pk", false))?;
                        assert_eq!(eng.get_table_schema(dt)?.id, dt);
                        eng.delete_table(dt)
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        let snap = engine.table_metrics(tid)?;
        assert_eq!(
            (
                snap.read_ops_total,
                snap.write_ops_total,
                snap.vector_queries_total
            ),
            (401, 241, 80)
        );
        Ok(())
    }

    #[test]
    fn platform_table_spills_items_over_400kib_to_slab_multi_and_rejects_oversize_user_items()
    -> Result<()> {
        let (_dir, store) = crate::test_support::temp_store("plat-slab", 64 << 20)?;
        let slab = crate::engine::cold_runtime::test_slab_port_for_store(&store);
        let engine = TableEngine::new(
            store.clone(),
            slab,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );

        let user_tid = TableId(501);
        let user_schema = simple_schema(user_tid, "tenant_orders", "pk", false);
        engine.create_table(&user_schema)?;

        let plat_tid = TableId(502);
        let mut plat_schema = simple_schema(plat_tid, "_gamja.idp.sessions", "pk", false);
        plat_schema.ownership = contracts::table::TableOwnership::PlatformManaged {
            service: contracts::table::PlatformService::Idp,
        };
        engine.create_table(&plat_schema)?;

        // User table rejects > 400 KiB items.
        let oversize_user = BTreeMap::from([
            ("pk".into(), AttributeValue::S("u1".into())),
            ("blob".into(), AttributeValue::B(vec![0x11; 410 * 1024])),
        ]);
        assert!(matches!(
            put(&engine, user_tid, oversize_user),
            Err(Error::InvalidArgument(_))
        ));

        // PlatformManaged table accepts > 400 KiB items up to 16 MiB, spilling via ROW_TAG_SLAB_MULTI.
        let large_bytes = vec![0x5a; 1_200 * 1024];
        let plat_item = BTreeMap::from([
            ("pk".into(), AttributeValue::S("sess-large".into())),
            ("payload".into(), AttributeValue::B(large_bytes)),
        ]);
        put(&engine, plat_tid, plat_item.clone())?;

        let row_k = crate::keys::row_key(plat_tid, &tkey("sess-large", None))?;
        let raw_row = store
            .snapshot()?
            .get(&row_k)?
            .expect("persisted platform row");
        assert_eq!(raw_row[0], crate::engine::codec::ROW_TAG_SLAB_MULTI);

        let loaded = get(&engine, plat_tid, tkey("sess-large", None), true)?;
        assert_eq!(loaded.as_ref(), Some(&plat_item));

        // PlatformManaged near-16 MiB item also succeeds and > 16 MiB fails closed.
        let near_16m = BTreeMap::from([
            ("pk".into(), AttributeValue::S("sess-15m".into())),
            (
                "payload".into(),
                AttributeValue::B(vec![0x7c; 15 * 1024 * 1024]),
            ),
        ]);
        put(&engine, plat_tid, near_16m.clone())?;
        assert_eq!(
            get(&engine, plat_tid, tkey("sess-15m", None), true)?.as_ref(),
            Some(&near_16m)
        );

        let over_16m = BTreeMap::from([
            ("pk".into(), AttributeValue::S("sess-over16m".into())),
            (
                "payload".into(),
                AttributeValue::B(vec![0x99; contracts::table::MAX_PLATFORM_ITEM_BYTES + 1024]),
            ),
        ]);
        assert!(matches!(
            put(&engine, plat_tid, over_16m),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }
}
