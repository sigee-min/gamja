//! Multi-disk table router implementing `TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, `TableSplitPort`, `PlatformTableEnsurePort`, and cross-shard DDL.
#![forbid(unsafe_code)]

use crate::{
    runtime::ActiveMaintenanceTracker,
    table_runtime::{
        AutoRagObjectReader, DynamicGsiPartitionRouter, GsiPartitionRouter, GsiPartitionTarget,
        RoutedGsiRecordSink, TableRuntime, TableRuntimeConfig,
    },
};
use arc_swap::ArcSwapOption;
use contracts::{slab::SlabPort, table::*};
use gateway_kit::ShutdownSignal;
use model::{Error, Result, cache::ShardedCache};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const TABLE_NAME_CACHE_CAP: usize = 4096;

/// Routes `:7000` table data, vector, CDC, directory, split, and platform-table DDL calls
/// deterministically across healthy [`MicroStoreShard`]s by [`TableId`] with zero primary fallback.
#[derive(Clone)]
pub struct MicroStoreTableRouter {
    pub(super) router: Arc<MicroStoreRouter>,
    pub(crate) kv_branches:
        Arc<std::sync::OnceLock<std::sync::Weak<crate::catalog::StackBranchService>>>,
    pub(super) publication_client: Arc<std::sync::OnceLock<transport::ControllerClient>>,
    pub(super) decision_routes: Arc<super::table_batch::DecisionRoutes>,
    pub(crate) decision_clock: Arc<dyn model::time::Clock>,
    pub(super) config: TableRuntimeConfig,
    pub(super) slab: Arc<dyn SlabPort>,
    pub(super) maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    pub(super) engines: Arc<Mutex<HashMap<u32, Arc<TableRuntime>>>>,
    pub(super) ddl_lock: Arc<Mutex<()>>,
    pub(super) name_index: Arc<ShardedCache<String, TableId>>,
    pub(super) gsi_router: Arc<ArcSwapOption<Arc<dyn GsiPartitionRouter>>>,
    pub(super) auto_rag_reader: Arc<ArcSwapOption<Arc<dyn AutoRagObjectReader>>>,
    pub(super) secrets: Arc<ArcSwapOption<crate::table_runtime::EmbeddingSecrets>>,
    pub(super) auto_rag_tokio: Arc<ArcSwapOption<tokio::runtime::Handle>>,
    pub(super) auto_rag_wake: ShutdownSignal,
    pub(super) schema_fences: Arc<[(TableId, u64)]>,
    /// The only source of table ids this router installs (#889).
    pub(super) table_ids: Arc<dyn TableIdAuthorityPort>,
    pub(super) schema_authority: Arc<dyn TableSchemaAuthority>,
    pub(super) s3_notifications_hook: Arc<ArcSwapOption<Arc<dyn Fn() + Send + Sync>>>,
    pub(super) s3_notifications_table_id: Arc<AtomicU64>,
}

/// A cold or expanded mount needs a complete discovery. After a miss,
/// check the shared DDL name index and one rotating shard per sweep so
/// externally replicated installs are also discovered without an idle scan.
#[derive(Default)]
pub(crate) struct PlatformDiscovery {
    mounted: usize,
    next: usize,
}

impl MicroStoreTableRouter {
    pub(crate) fn discover_platform(
        &self,
        name: &TableName,
        cursor: &mut PlatformDiscovery,
    ) -> Result<Option<TableId>> {
        let shards = self.router.shards();
        let mounted = shards.len();
        if mounted == 0 {
            return Err(Error::backend_message("no mounted table shards"));
        }
        let check = if cursor.mounted != mounted {
            &shards[..]
        } else {
            &shards[cursor.next..cursor.next + 1]
        };
        match self.lookup_local_on(name, check) {
            Ok(schema) => Ok(Some(schema.id)),
            Err(Error::NotFound) => {
                cursor.next = if cursor.mounted == mounted {
                    (cursor.next + 1) % mounted
                } else {
                    0
                };
                cursor.mounted = mounted;
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    pub fn new(
        router: Arc<MicroStoreRouter>,
        config: TableRuntimeConfig,
        slab: Arc<dyn SlabPort>,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Self {
        Self {
            decision_clock: router.config().runtime_profile.decision_clock.clone(),
            router,
            kv_branches: Arc::default(),
            publication_client: Arc::default(),
            decision_routes: Arc::default(),
            config,
            slab,
            maintenance,
            engines: Arc::new(Mutex::new(HashMap::new())),
            ddl_lock: Arc::new(Mutex::new(())),
            name_index: Arc::new(ShardedCache::new(TABLE_NAME_CACHE_CAP)),
            gsi_router: Arc::new(ArcSwapOption::empty()),
            auto_rag_reader: Arc::new(ArcSwapOption::empty()),
            secrets: Arc::new(ArcSwapOption::empty()),
            auto_rag_tokio: Arc::new(ArcSwapOption::empty()),
            auto_rag_wake: ShutdownSignal::new(),
            schema_fences: Arc::from([]),
            table_ids: Arc::new(EmbeddedTableIdCatalog),
            schema_authority: Arc::new(EmbeddedTableIdCatalog),
            s3_notifications_hook: Arc::new(ArcSwapOption::empty()),
            s3_notifications_table_id: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Attach a callback invoked immediately whenever `_gamja.s3.notifications` is mutated.
    pub fn attach_s3_notifications_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.s3_notifications_hook.store(Some(Arc::new(hook)));
    }

    pub(crate) fn refresh_notifications(&self) {
        if let Some(hook) = self.s3_notifications_hook.load_full() {
            hook();
        }
    }

    fn maybe_notify_s3_notifications(&self, table_id: TableId) {
        let Some(hook) = self.s3_notifications_hook.load_full() else {
            return;
        };
        let cached = self.s3_notifications_table_id.load(Ordering::Acquire);
        if cached == table_id.get() {
            hook();
            return;
        }
        if let Some(id) = self
            .name_index
            .get(contracts::table::platform_specs::S3_NOTIFICATIONS_TABLE)
        {
            self.s3_notifications_table_id
                .store(id.get(), Ordering::Release);
            if id == table_id {
                hook();
            }
            return;
        }
        if let Ok(schema) = self.get_table_schema(table_id)
            && schema.name == contracts::table::platform_specs::S3_NOTIFICATIONS_TABLE
        {
            self.s3_notifications_table_id
                .store(table_id.get(), Ordering::Release);
            self.name_index.insert(schema.name, table_id);
            hook();
        }
    }

    pub(in crate::runtime) fn open_checked_tables(self) -> Result<Arc<Self>> {
        self.all_shard_engines()?;
        Ok(Arc::new(self))
    }

    /// Attaches a partition-aware [`GsiPartitionRouter`] to all current and future shard
    /// [`TableRuntime`]s for hash-partitioned cross-node GSI projection routing.
    pub fn attach_gsi_router(&self, router: Arc<dyn GsiPartitionRouter>) {
        self.gsi_router.store(Some(Arc::new(router)));
    }

    pub(crate) fn partition_router(&self) -> Option<Arc<dyn GsiPartitionRouter>> {
        self.gsi_router.load_full().map(|r| Arc::clone(r.as_ref()))
    }

    pub(super) fn resolve_shard_engine(
        &self,
        shard: &MicroStoreShard,
    ) -> Result<Arc<TableRuntime>> {
        let runtime = self.prepare_shard_engine(shard)?;
        runtime.recover_owner_indexes()?;
        Ok(runtime)
    }

    fn prepare_shard_engine(&self, shard: &MicroStoreShard) -> Result<Arc<TableRuntime>> {
        let mut guard = self.engines.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let dyn_gsi_router: Arc<dyn GsiPartitionRouter> = Arc::new(DynamicGsiPartitionRouter::new(
            Arc::clone(&self.gsi_router),
            self.config.partition_id,
            self.config.group_id,
        ));
        let runtime = TableRuntime::prepare(
            shard.engine_composition_store().0,
            Arc::clone(shard.runtime()),
            self.config.clone(),
            Arc::clone(&self.slab),
            move |e| Arc::new(RoutedGsiRecordSink::new(e, dyn_gsi_router)),
            self.maintenance.clone(),
        )?;
        runtime
            .engine()
            .attach_decisions(self.participant_authority())?;
        if let Some(reader) = self.auto_rag_reader.load_full() {
            runtime
                .auto_rag()
                .attach_object_reader(Arc::clone(reader.as_ref()));
        }
        runtime.auto_rag().secrets.store(self.secrets.load_full());
        if let Some(handle) = self.auto_rag_tokio.load_full() {
            runtime.auto_rag().attach_tokio_handle((*handle).clone());
        }
        guard.insert(shard.shard_id, Arc::clone(&runtime));
        Ok(runtime)
    }

    pub(super) fn shard_for_table(&self, table_id: TableId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_key_healthy(&table_id.0.to_be_bytes())
    }

    pub fn engine_for_table(&self, table_id: TableId) -> Result<Arc<TableRuntime>> {
        let shard = self.shard_for_table(table_id)?;
        self.resolve_shard_engine(&shard)
    }

    /// Replaces the embedded (direct-mode) id catalog with the cluster's controller catalog.
    #[must_use]
    pub fn with_table_id_authority(mut self, table_ids: Arc<dyn TableIdAuthorityPort>) -> Self {
        // Enrolled agents require a controller for user schema lifecycle decisions.
        if !table_ids.owns_local_ddl() {
            self.schema_authority = Arc::new(UnreachableTableIdAuthority);
        }
        self.table_ids = table_ids;
        self
    }

    #[must_use]
    pub fn with_schema_authority(mut self, authority: Arc<dyn TableSchemaAuthority>) -> Self {
        self.schema_authority = authority;
        self
    }

    pub(crate) fn owns_local_ddl(&self) -> bool {
        self.table_ids.owns_local_ddl()
    }

    pub(super) fn with_fences(&self, fences: &[(TableId, u64)]) -> Self {
        let mut cloned = self.clone();
        cloned.schema_fences = Arc::from(fences);
        cloned
    }

    pub(super) fn apply_fences(&self, rt: Arc<TableRuntime>) -> Arc<TableRuntime> {
        if self.schema_fences.is_empty() {
            rt
        } else {
            Arc::new(rt.with_fences(&self.schema_fences))
        }
    }

    fn runtime_for_table(&self, table_id: TableId) -> Result<Arc<TableRuntime>> {
        Ok(self.apply_fences(self.engine_for_table(table_id)?))
    }

    fn routed_table_op<T>(
        &self,
        table_id: TableId,
        notify: bool,
        op: impl FnOnce(&TableRuntime) -> Result<T>,
    ) -> Result<T> {
        self.platform_range(table_id, None)?;
        let resp = op(self.runtime_for_table(table_id)?.as_ref())?;
        if notify {
            self.maybe_notify_s3_notifications(table_id);
        }
        Ok(resp)
    }

    pub(super) fn allocate_user_schema(&self, spec: &TableSpec) -> Result<TableSchema> {
        spec.validate()?;
        let mut schema = spec
            .clone()
            .into_schema(self.table_ids.user_table_id(self)?);
        if schema.incarnation == 0 {
            schema.incarnation = allocate_table_incarnation();
        }
        Ok(schema)
    }

    /// Creates a user table from an id-less `spec`; the id comes from the router's
    /// [`TableIdAuthorityPort`] (#889). Enrolled agents fail closed: user DDL goes to the controller.
    pub fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        let create = || {
            let _ddl = self.ddl_lock.lock();
            let schema = self.allocate_user_schema(spec)?;
            self.install_table_with_generation(&schema, None)?;
            Ok(schema)
        };
        if spec.embeddings().next().is_none() {
            return create();
        }
        self.metadata_authority_engine()?
            .auto_rag()
            .with_user_indexes(spec, create)
    }

    pub(super) fn install_table_with_generation(
        &self,
        schema: &TableSchema,
        generation: Option<(&TableGeneration, &dyn Fn() -> u64)>,
    ) -> Result<()> {
        schema.validate()?;
        let name = TableName::parse(&schema.name)?;
        match self.lookup_local_schema_by_name(&name) {
            Ok(existing) => {
                if existing.id == schema.id {
                    return Err(Error::Conflict(
                        format!("table id {} already exists", schema.id.get()).into(),
                    ));
                }
                return Err(Error::Conflict(
                    format!("table '{}' already exists", schema.name).into(),
                ));
            }
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        self.install_table_on_shard_with_generation(schema, generation)
    }

    fn install_table_on_shard_with_generation(
        &self,
        schema: &TableSchema,
        generation: Option<(&TableGeneration, &dyn Fn() -> u64)>,
    ) -> Result<()> {
        let shard = self.router.pin_key_healthy(&schema.id.0.to_be_bytes())?;
        let eng = self.resolve_shard_engine(&shard)?;
        if let Some((generation, clock)) = generation {
            eng.engine()
                .create_table_with_generation(schema, generation, clock)?;
        } else {
            eng.create_table(schema)?;
        }
        self.cache_local_name(schema);
        Ok(())
    }

    /// Delete `table_id` on its owning shard.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let _ddl = self.ddl_lock.lock();
        let eng = self.engine_for_table(table_id)?;
        match eng.get_table_schema(table_id) {
            Ok(schema) => self.delete_table_on_shard(&eng, &schema),
            Err(Error::NotFound) => {
                self.router.unpin_key(&table_id.0.to_be_bytes())?;
                Err(Error::NotFound)
            }
            Err(err) => Err(err),
        }
    }

    fn delete_table_on_shard(&self, eng: &TableRuntime, schema: &TableSchema) -> Result<()> {
        eng.delete_table(schema.id)?;
        if self.name_index.get(&schema.name) == Some(schema.id) {
            self.name_index.remove(&schema.name);
        }
        self.router.unpin_key(&schema.id.0.to_be_bytes())
    }

    /// Fan out `list_tables` across all healthy [`MicroStoreShard`]s in deterministic `TableId` order.
    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        let mut all = Vec::new();
        for shard in self.router.healthy_shards() {
            let eng = self.resolve_shard_engine(&shard)?;
            all.extend(eng.engine().list_tables()?);
        }
        all.sort_unstable_by_key(|s| s.id);
        Ok(all)
    }

    pub(in crate::runtime) fn writable_pinned_table_ids(&self) -> Vec<TableId> {
        // A delete revision must see any install already authorized before the delete.
        // The installer holds this lock from authorization through pin and descriptor writes.
        let _ddl = self.ddl_lock.lock();
        self.router.writable_pinned_table_ids()
    }

    pub(in crate::runtime) fn drop_deleted_user_table(&self, id: TableId) -> Result<()> {
        // IDs are never reused. Check under the DDL lock in case a platform table
        // finished installing after reconciliation observed a pin without a descriptor.
        let _ddl = self.ddl_lock.lock();
        if !self.router.is_key_pinned(&id.0.to_be_bytes()) {
            return Ok(());
        }
        let eng = self.engine_for_table(id)?;
        match eng.get_table_schema(id) {
            Ok(schema) if schema.is_platform_managed() => Ok(()),
            Ok(schema) => self.delete_table_on_shard(&eng, &schema),
            Err(Error::NotFound) => self.router.unpin_key(&id.0.to_be_bytes()),
            Err(err) => Err(err),
        }
    }

    pub fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine_for_table(table_id)?.get_table_schema(table_id)
    }

    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        if self.uses_local_name_catalog(name.as_str()) {
            return self.lookup_local_schema_by_name(name);
        }
        let live = self.schema_authority.resolve_user_schema_by_name(name)?;
        let local = self.get_table_schema(live.id)?;
        if local.name != name.as_str() || local.incarnation != live.incarnation {
            return Err(Error::NotFound);
        }
        Ok(local)
    }

    fn uses_local_name_catalog(&self, name: &str) -> bool {
        self.table_ids.owns_local_ddl() || is_platform_table_name(name)
    }

    pub(super) fn cache_local_name(&self, schema: &TableSchema) {
        if self.uses_local_name_catalog(&schema.name) {
            self.name_index.insert(schema.name.clone(), schema.id);
        }
    }

    pub(super) fn lookup_local_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.lookup_local_on(name, &self.router.shards())
    }

    fn lookup_local_on(
        &self,
        name: &TableName,
        shards: &[Arc<MicroStoreShard>],
    ) -> Result<TableSchema> {
        if let Some(cached_id) = self.name_index.get(name.as_str()) {
            match self
                .engine_for_table(cached_id)
                .and_then(|eng| eng.get_table_schema(cached_id))
            {
                Ok(schema) if schema.name == name.as_str() => return Ok(schema),
                Ok(_) | Err(Error::NotFound) => {
                    self.name_index.remove(name.as_str());
                }
                Err(err) => return Err(err),
            }
        }
        let mut best: Option<(u64, TableSchema)> = None;
        for shard in shards.iter().filter(|s| !s.is_fenced()) {
            let eng = self.resolve_shard_engine(shard)?;
            match eng.get_table_schema_by_name(name) {
                Ok(schema) => {
                    let gen_n = eng
                        .engine()
                        .get_table_generation(schema.id)?
                        .map_or(0, |g| g.n);
                    let replace = match &best {
                        None => true,
                        Some((best_gen, best_schema)) => {
                            (gen_n, schema.id.get()) > (*best_gen, best_schema.id.get())
                        }
                    };
                    if replace {
                        best = Some((gen_n, schema));
                    }
                }
                Err(Error::NotFound) => continue,
                Err(err) => return Err(err),
            }
        }
        if let Some((_, schema)) = best {
            self.name_index.insert(schema.name.clone(), schema.id);
            return Ok(schema);
        }
        Err(Error::NotFound)
    }
}

impl TablePort for MicroStoreTableRouter {
    contracts::for_each_table_port_op!(routed, table, runtime_for_table, routed_table_op);

    fn kv_branches(&self) -> Option<Arc<dyn kv_branch::KvBranchPort>> {
        Some(self.kv_branches.get()?.upgrade()?)
    }

    fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.runtime_for_table(req.table_id)?.get_settled_item(req)
    }

    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.runtime_for_table(req.table_id)?.query_settled(req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        for entry in &req.tables {
            self.platform_range(entry.table_id, None)?;
        }
        self.batch_get_sharded(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        for entry in &req.tables {
            if let Some(part) = self.platform_range(entry.table_id, None)? {
                let schema = self.get_table_schema(entry.table_id)?;
                for op in &entry.ops {
                    let pk = match op {
                        BatchWriteOp::Put(item) => {
                            TableKey::from_item(item, &schema.key_schema)?.encode_partition_key()?
                        }
                        BatchWriteOp::Delete(key) => key.encode_partition_key()?,
                    };
                    if !part.contains(&pk) {
                        return Err(partition_out_of_split_range(entry.table_id, part.epoch));
                    }
                }
            }
        }
        self.batch_write_sharded(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        transport::table_2pc::Table2pcCoordinator::execute_with_limit(
            self,
            req,
            MAX_PLATFORM_ITEM_BYTES,
        )
        .map_err(transport::table_2pc::Tx2pcError::into_model_error)
    }

    fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
        if self.config.enrolled
            && let Some(first) = req.items.first()
            && self
                .get_table_schema(first.table_id())?
                .is_platform_managed()
        {
            return self.coordinate_platform_before(req, before_ms);
        }
        transport::table_2pc::Table2pcCoordinator::execute_before(
            self,
            req,
            MAX_PLATFORM_ITEM_BYTES,
            before_ms,
        )
    }

    fn put_decision_before(
        &self,
        req: &PutItemReq,
        deadline: model::KvCommitDeadline,
    ) -> Result<()> {
        self.platform_range(req.table_id, None)?;
        self.runtime_for_table(req.table_id)?
            .put_decision_before(req, deadline)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        let table_id = req.action.table_id();
        self.platform_range(table_id, Some(req.partition_id))?;
        self.runtime_for_table(table_id)?.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.platform_range(req.table_id, Some(req.partition_id))?;
        req.validate()?;
        self.runtime_for_table(req.table_id)?.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.platform_range(req.table_id, Some(req.partition_id))?;
        req.validate()?;
        self.runtime_for_table(req.table_id)?.abort_transact(req)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl TableScanPort for MicroStoreTableRouter {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.runtime_for_table(req.table_id)?
            .timed_read(|e| e.scan(req))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl VectorSearchPort for MicroStoreTableRouter {
    contracts::for_each_table_port_op!(routed, vector, runtime_for_table);

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        let Some(id) = req.partition_id else {
            return self.runtime_for_table(req.table_id)?.compact_vectors(req);
        };
        req.validate()?;
        let table = req.table_id;
        let placement = if self.config.enrolled {
            let router = self
                .partition_router()
                .ok_or_else(|| Error::resource_exhausted("partition directory unavailable"))?;
            let directory = router.current_directory(table)?;
            directory.validate()?;
            let moved = || partition_out_of_split_range(table, directory.epoch);
            if directory.table_id != table {
                return Err(moved());
            }
            let part = directory
                .partitions
                .iter()
                .find(|p| p.id == id)
                .ok_or(Error::NotFound)?;
            // A local index covers the whole table on this primary. It cannot
            // isolate two ranges hosted by the same group.
            let mut local = directory
                .partitions
                .iter()
                .filter(|p| p.group_id == part.group_id);
            if self
                .decision_authority()?
                .is_none_or(|owner| owner.group != part.group_id)
                || local.nth(1).is_some()
                || !matches!(router.target_for_range(part)?, GsiPartitionTarget::Local(pid) if pid == id)
            {
                return Err(moved());
            }
            Some(part.clone())
        } else {
            None
        };
        let shard = self.shard_for_table(table)?;
        // Resolving the runtime normally can recover indexes before the split check.
        let rt = self.apply_fences(self.prepare_shard_engine(&shard)?);
        rt.compact_vectors_at(req, placement)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl transport::TableSplitPort for MicroStoreTableRouter {
    fn table_publication(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let request = serde_json::from_slice(bytes).map_err(Error::backend)?;
        serde_json::to_vec(&self.apply_partition_request(request)?).map_err(Error::backend)
    }

    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let rt = self.engine_for_table(table_id)?;
        rt.pool_runtime().require_healthy()?;
        rt.timed_read(|e| e.find_median_split_key(table_id, start_pk, end_pk))
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let rt = self.engine_for_table(table_id)?;
        rt.pool_runtime().require_healthy()?;
        rt.timed_read(|e| e.export_range_snapshot(table_id, start_pk, end_pk))
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let rt = self.engine_for_table(table_id)?;
        rt.pool_runtime().require_healthy()?;
        rt.timed_read(|e| {
            e.export_range_snapshot_page(table_id, start_pk, end_pk, after_key, max_page_bytes)
        })
    }

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        let header = table::engine::split::SplitSnapshotHeader::read(bytes)?;
        let table_id = header.table_id();
        // A split snapshot carries the fenced source schema and owns target
        // installation, including when that schema is no longer revision zero.
        let _ddl = self.ddl_lock.lock();
        let key = table_id.0.to_be_bytes();
        let shard = self.shard_for_table(table_id)?;
        let eng = self.resolve_shard_engine(&shard)?;
        let mut created = false;
        let res = eng.timed_write(|e| {
            e.import_routed_snapshot(header, op_id, || {
                let (pinned, new) = self.router.pin_key_healthy_with_status(&key)?;
                created = new;
                if pinned.shard_id != shard.shard_id {
                    if created {
                        self.router.unpin_key(&key)?;
                        created = false;
                    }
                    return Err(Error::Conflict("split target route changed".into()));
                }
                Ok(())
            })
        });
        if res.is_ok() {
            eng.metrics.refresh_inventory(eng.engine());
            self.cache_local_name(&eng.get_table_schema(table_id)?);
        } else if created
            && !matches!(res, Err(Error::OutcomeUnknown(_)))
            && matches!(eng.get_table_schema(table_id), Err(Error::NotFound))
        {
            // Retain pre-existing pins and pins with uncertain publication.
            self.router.unpin_key(&key)?;
        }
        res
    }

    fn split_gsi(&self, req: &SplitGsiRequest) -> Result<SplitGsiReply> {
        self.engine_for_table(req.table_id)?
            .timed_write(|e| e.split_gsi(req))
    }

    fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64> {
        let rt = self.engine_for_table(req.table_id)?;
        let res = rt.timed_write(|e| e.seal_split_range(req));
        if res.is_ok() {
            rt.metrics.record_split();
        }
        res
    }

    fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage> {
        let rt = self.engine_for_table(req.table_id)?;
        let res = rt.timed_write(|e| e.purge_fenced_out_split_range(req));
        if res.is_ok() {
            rt.metrics.refresh_inventory(rt.engine());
        }
        res
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let _ddl = self.ddl_lock.lock();
        let eng = self.engine_for_table(schema.id)?;
        match eng.get_table_schema(schema.id) {
            Ok(_) => {
                eng.pool_runtime().require_healthy()?;
                eng.timed_write(|e| e.sync_table_schema_revision(schema))?;
                self.cache_local_name(schema);
                Ok(())
            }
            Err(Error::NotFound) => {
                // A primary may have missed CreateTable, regardless of the
                // current revision. Only a still-live catalog incarnation may
                // install a missing schema. Check before allocating a pin,
                // under the same DDL lock as drop_table_schema.
                self.schema_authority.authorize_schema_install(schema)?;
                if self.table_ids.owns_local_ddl() {
                    return self.install_table_with_generation(schema, None);
                }
                // The controller owns name uniqueness across shards. A missed drop on
                // another shard must not block installation of a new catalog id.
                self.install_table_on_shard_with_generation(schema, None)
            }
            Err(err) => Err(err),
        }
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        match self.delete_table(table_id) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

impl TableDdlPort for MicroStoreTableRouter {
    fn update_table_schema(
        &self,
        table_id: TableId,
        expected: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        if !self.table_ids.owns_local_ddl() {
            return Err(Error::Unauthorized);
        }
        let _ddl = self.ddl_lock.lock();
        self.engine_for_table(table_id)?
            .timed_write(|e| e.update_table_schema(table_id, expected, update))
    }

    fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        MicroStoreTableRouter::create_table(self, spec)
    }

    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        MicroStoreTableRouter::list_tables(self)
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        MicroStoreTableRouter::delete_table(self, table_id)
    }
}

impl contracts::branch::TableMergePort for MicroStoreTableRouter {
    fn apply_merge_item(
        &self,
        table_id: TableId,
        key: &TableKey,
        item: Option<Item>,
        base_etag: Option<&str>,
        ctx: &contracts::branch::MergeCtx,
    ) -> Result<contracts::branch::ApplyOutcome> {
        let rt = self.engine_for_table(table_id)?;
        contracts::branch::TableMergePort::apply_merge_item(
            rt.engine(),
            table_id,
            key,
            item,
            base_etag,
            ctx,
        )
    }
}

impl StreamConsumerPort for MicroStoreTableRouter {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        self.engine_for_table(req.table_id)?
            .timed_read(|e| e.poll_cdc(req))
    }

    fn apply_gsi_batch(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        self.engine_for_table(req.table_id)?
            .timed_write(|e| e.apply_gsi_batch(req))
    }
}

impl PartitionDirectoryPort for MicroStoreTableRouter {
    fn decision_authority(&self) -> Result<Option<decision::DecisionAuthority>> {
        self.decision_routes.local(self.config.group_id)
    }

    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        match MicroStoreTableRouter::get_table_schema(self, table_id) {
            Err(Error::NotFound) if self.config.enrolled && self.decision_routes.has_peers() => {
                self.remote_platform_schema(table_id)
            }
            result => result,
        }
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        MicroStoreTableRouter::get_table_schema_by_name(self, name)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.engine_for_table(table_id)?.get_directory(table_id)
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.engine_for_table(table_id)?
            .route_key(table_id, pk_bytes)
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.engine_for_table(table_id)
            .ok()
            .and_then(|eng| eng.is_platform_managed_table(table_id))
    }
}
