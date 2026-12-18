//! Agent-hosted Table & Vector runtime atop `volume::Store`, Tier 1 `pool::approval::Runtime`,
//! and Phase 7C `TaskSupervisor` background workers.

mod auto_rag;
mod branch_ops;
pub(crate) use branch_ops::BranchRows;
mod bridge;
mod embedder;
mod gsi_router;
mod metrics;
mod partition_directory;
mod workers;

pub(crate) use auto_rag::BranchGeneration;
pub use auto_rag::{
    AgentAutoRagRpc, AutoRagBranchReader, AutoRagListedObject, AutoRagObjectReader,
    AutoRagQueueStats, AutoRagRuntime, CatalogAutoRagObjectReader, DEFAULT_AUTO_RAG_BATCH_LIMIT,
    DEFAULT_AUTO_RAG_QUEUE_CAPACITY, DEFAULT_BACKFILL_PAGE_LIMIT, PolicyKeyFilter,
};
pub use bridge::PoolDurabilityBridge;
pub(crate) use embedder::EmbeddingSecrets;

pub use gsi_router::{
    ClusterGsiPartitionRouter, DynamicGsiPartitionRouter, GsiPartitionRouter, GsiPartitionTarget,
    GsiPeer, LocalPartitionRouter, RoutedGsiRecordSink,
};
pub use metrics::{TableRuntimeMetrics, TableRuntimeMetricsSnapshot};
pub use workers::GsiRecordSink;
#[cfg(test)]
pub use workers::NoopGsiRecordSink;

use crate::runtime::ActiveMaintenanceTracker;
use contracts::{
    replication::ReplicaGroupId,
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
        MultiVectorQueryResp, PartitionId, PrepareTransactReq, PrepareTransactResp, PutItemReq,
        PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TableName, TablePort,
        TableSchema, TableTelemetrySummary, TransactWriteReq, TransactWriteResp, UpdateItemReq,
        UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchPort,
    },
};
use model::Result;
use pool::approval::{Runtime, TableKvProjectObserver};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use table::engine::TableEngine;
use volume::Store;

/// Scheduling and batching parameters for agent-hosted table background workers.
#[derive(Clone)]
pub struct TableRuntimeConfig {
    pub platform_authority: Option<(
        transport::ControllerClient,
        contracts::replication::ReplicaId,
    )>,
    pub partition_id: PartitionId,
    pub group_id: ReplicaGroupId,
    pub ttl_reap_interval: Duration,
    pub ttl_batch_limit: usize,
    pub vector_compact_interval: Duration,
    pub gsi_apply_interval: Duration,
    pub gsi_batch_limit: usize,
    pub cdc_retention_ms: u64,
    pub auto_rag_poll_interval: Duration,
    pub auto_rag_queue_capacity: usize,
    pub auto_rag_batch_limit: usize,
    pub enrolled: bool,
}

impl Default for TableRuntimeConfig {
    fn default() -> Self {
        Self {
            platform_authority: None,
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([1; 16]),
            ttl_reap_interval: Duration::from_secs(5),
            ttl_batch_limit: 64,
            vector_compact_interval: Duration::from_secs(10),
            gsi_apply_interval: Duration::from_secs(1),
            gsi_batch_limit: 64,
            cdc_retention_ms: table::engine::cdc_gate::CDC_STREAM_RETENTION_MS,
            auto_rag_poll_interval: Duration::from_millis(50),
            auto_rag_queue_capacity: DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
            auto_rag_batch_limit: DEFAULT_AUTO_RAG_BATCH_LIMIT,
            enrolled: false,
        }
    }
}

/// Hosts `TableEngine` with Tier 1 `Runtime` durability bridging and Prometheus telemetry.
pub struct TableRuntime {
    pub(crate) store: Arc<Store>,
    pub(crate) engine: TableEngine,
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) bridge: Arc<PoolDurabilityBridge>,
    pub(crate) metrics: Arc<TableRuntimeMetrics>,
    pub(crate) config: TableRuntimeConfig,
    pub(crate) gsi_sink: Arc<dyn GsiRecordSink>,
    pub(crate) maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    pub(crate) auto_rag: Arc<AutoRagRuntime>,

    index_recovery_term: Arc<parking_lot::Mutex<Option<u64>>>,
}

impl TableRuntime {
    /// Opens a `TableRuntime` backed by `store` and Tier 1 `runtime`, wired with a
    /// partition-aware [`RoutedGsiRecordSink`] for async GSI materialization.
    pub fn open(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
    ) -> Result<Arc<Self>> {
        let pid = config.partition_id;
        let gid = config.group_id;
        Self::open_with_maintenance(
            store,
            runtime,
            config,
            move |engine| Arc::new(RoutedGsiRecordSink::local(engine, pid, gid)),
            None,
        )
    }

    pub fn open_with_maintenance<F>(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        make_gsi_sink: F,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Result<Arc<Self>>
    where
        F: FnOnce(TableEngine) -> Arc<dyn GsiRecordSink>,
    {
        let slab_port: Arc<dyn contracts::slab::SlabPort> =
            Arc::clone(runtime.pool().blob().slab());
        Self::open_with_slab_and_maintenance(
            store,
            runtime,
            config,
            slab_port,
            make_gsi_sink,
            maintenance,
        )
    }

    pub fn open_with_slab_and_maintenance<F>(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        slab_port: Arc<dyn contracts::slab::SlabPort>,
        make_gsi_sink: F,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Result<Arc<Self>>
    where
        F: FnOnce(TableEngine) -> Arc<dyn GsiRecordSink>,
    {
        let table_runtime = Self::prepare(
            store,
            runtime,
            config,
            slab_port,
            make_gsi_sink,
            maintenance,
        )?;
        table_runtime.recover_owner_indexes()?;
        Ok(table_runtime)
    }

    /// Compose the runtime for startup checks before activating the owner's vector format.
    pub(crate) fn prepare<F>(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        slab_port: Arc<dyn contracts::slab::SlabPort>,
        make_gsi_sink: F,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Result<Arc<Self>>
    where
        F: FnOnce(TableEngine) -> Arc<dyn GsiRecordSink>,
    {
        config.partition_id.validate()?;
        config.group_id.validate()?;
        let bridge = Arc::new(PoolDurabilityBridge::new(runtime.clone()));
        let engine = TableEngine::with_bridge(Arc::clone(&store), bridge.clone(), slab_port)
            .with_partition_id(config.partition_id)?
            .with_cdc_retention_ms(config.cdc_retention_ms);
        let gsi_sink = make_gsi_sink(engine.clone());
        let engine = engine.with_gsi_resolver(gsi_sink.resolver());
        let auto_rag = Arc::new(
            AutoRagRuntime::new(engine.clone(), config.auto_rag_queue_capacity)
                .with_enrollment(config.enrolled),
        );
        let view = Arc::new(Self {
            store,
            engine,
            runtime,
            bridge,
            metrics: Arc::new(TableRuntimeMetrics::default()),
            config,
            gsi_sink,
            maintenance,
            auto_rag,

            index_recovery_term: Arc::new(parking_lot::Mutex::new(None)),
        });
        let view_ref = Arc::downgrade(&view);
        let observer: TableKvProjectObserver = Arc::new(move |ops| {
            if let Some(view) = view_ref.upgrade()
                && let Err(err) = view.engine.refresh_projected_cold_index_bytes(ops)
            {
                model::log::warn(
                    "table",
                    "could not refresh replicated cold index accounting",
                    &[model::log::Field::display("error", &err)],
                );
            }
        });
        view.runtime
            .install_table_kv_project_observer(observer, || view.engine.reload_cold_index_bytes());
        view.metrics.refresh_inventory(&view.engine);
        Ok(view)
    }

    pub(crate) fn recover_owner_indexes(&self) -> Result<()> {
        if self.runtime.is_follower() {
            return Ok(());
        }
        let term = self.runtime.last_term();
        let mut recovered = self.index_recovery_term.lock();
        if *recovered != Some(term) {
            self.engine.recover_index_publications()?;
            *recovered = Some(term);
        }
        Ok(())
    }

    pub fn auto_rag(&self) -> &Arc<AutoRagRuntime> {
        &self.auto_rag
    }

    pub fn engine(&self) -> &TableEngine {
        &self.engine
    }

    pub fn pool_runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn bridge(&self) -> &Arc<PoolDurabilityBridge> {
        &self.bridge
    }

    pub fn metrics(&self) -> &Arc<TableRuntimeMetrics> {
        &self.metrics
    }

    pub fn metrics_snapshot(&self) -> TableRuntimeMetricsSnapshot {
        self.metrics.sync_vector_perf(&self.engine);
        self.metrics.snapshot()
    }

    /// Builds a `:9090` [`TableTelemetrySummary`] snapshot combining `:7000` RPC counters,
    /// background worker counters, and lock-free MVCC snapshot inventory.
    pub fn telemetry_snapshot(&self, rpc_table: TableTelemetrySummary) -> TableTelemetrySummary {
        self.metrics.build_telemetry(&self.engine, rpc_table)
    }

    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        let res = self.timed_write(|e| e.create_table(schema));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        let res = self.timed_write(|e| e.delete_table(table_id));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    pub fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine.get_table_schema(table_id).map(|s| (*s).clone())
    }

    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.engine
            .get_table_schema_by_name(name)
            .map(|s| (*s).clone())
    }

    /// Durable `TableId` watermark of this shard's engine (#889).
    pub fn table_id_watermark(&self) -> Result<u64> {
        self.engine.table_id_watermark()
    }

    pub(crate) fn with_fences(&self, fences: &[(TableId, u64)]) -> Self {
        Self {
            store: Arc::clone(&self.store),
            engine: self.engine.with_schema_fences(fences),
            runtime: Arc::clone(&self.runtime),
            bridge: Arc::clone(&self.bridge),
            metrics: Arc::clone(&self.metrics),
            config: self.config.clone(),
            gsi_sink: Arc::clone(&self.gsi_sink),
            maintenance: self.maintenance.clone(),
            auto_rag: Arc::clone(&self.auto_rag),
            index_recovery_term: Arc::clone(&self.index_recovery_term),
        }
    }

    pub(crate) fn timed_read<T>(&self, f: impl FnOnce(&TableEngine) -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let res = f(&self.engine);
        self.metrics
            .record_read(started.elapsed().as_nanos() as u64, res.is_ok());
        res
    }

    pub(crate) fn timed_write<T>(&self, f: impl FnOnce(&TableEngine) -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let res = f(&self.engine);
        self.metrics
            .record_write(started.elapsed().as_nanos() as u64, res.is_ok());
        res
    }

    fn timed_vector_query<T>(
        &self,
        oversample: Option<usize>,
        nprobe: Option<usize>,
        f: impl FnOnce(&TableEngine) -> Result<T>,
    ) -> Result<T> {
        let started = Instant::now();
        let res = f(&self.engine);
        self.metrics.record_vector_query(
            started.elapsed().as_nanos() as u64,
            oversample,
            nprobe,
            res.is_ok(),
        );
        self.metrics.sync_vector_perf(&self.engine);
        res
    }
}

impl TablePort for TableRuntime {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.timed_write(|e| e.put_item(req))
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.timed_read(|e| e.get_item(req))
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.timed_write(|e| e.update_item(req))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.timed_write(|e| e.delete_item(req))
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.timed_read(|e| e.query(req))
    }

    fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.timed_read(|e| e.get_settled_item(req))
    }

    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.timed_read(|e| e.query_settled(req))
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.timed_read(|e| e.batch_get(req))
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.timed_write(|e| e.batch_write(req))
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.timed_write(|e| e.transact_write(req))
    }

    fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
        self.timed_write(|e| e.transact_write_before(req, before_ms))
    }

    fn put_decision_before(
        &self,
        req: &PutItemReq,
        deadline: model::KvCommitDeadline,
    ) -> Result<()> {
        self.timed_write(|e| e.put_decision_before(req, deadline))
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.timed_write(|e| e.prepare_transact_item(req))
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.timed_write(|e| e.commit_transact(req))
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.timed_write(|e| e.abort_transact(req))
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.timed_read(|e| e.table_metrics(table_id))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl VectorSearchPort for TableRuntime {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.timed_vector_query(req.oversample, req.nprobe, |e| e.vector_query(req))
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        let started = Instant::now();
        let res = self.engine.compact_vectors(req);
        let compacted = res.as_ref().map_or(0, |r| r.compacted_vectors);
        self.metrics.record_vector_compaction(
            compacted,
            started.elapsed().as_nanos() as u64,
            res.is_ok(),
            false,
        );
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.timed_vector_query(None, req.nprobe, |e| e.hybrid_query(req))
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.timed_vector_query(None, None, |e| e.multi_vector_query(req))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}
