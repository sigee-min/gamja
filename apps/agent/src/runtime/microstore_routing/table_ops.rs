//! Node-wide `MicroStoreTableRouter` orchestration: Auto-RAG reader/runtime propagation,
//! supervised multi-shard background workers, and aggregated table telemetry.
#![forbid(unsafe_code)]

use super::table::MicroStoreTableRouter;
use crate::{
    catalog::Catalog,
    table_runtime::{CatalogAutoRagObjectReader, TableRuntime},
};
use contracts::{
    ObjectService,
    branch::BranchSelector,
    table::{
        TableGeneration, TableId, TableName, TableSchema, TableSpec, TableTelemetrySummary,
        allocate_table_incarnation,
    },
};
use gateway_kit::{ShutdownSignal, SupervisedWorker, TaskSupervisor};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use transport::TableTelemetryMetrics;

const TABLE_WORKER_STATE_BYTES: usize = 4096;

impl MicroStoreTableRouter {
    /// Return the `TableRuntime` for the canonical Shard `0` metadata authority.
    ///
    /// Authority is pinned to Shard `0` by identity, never by current shard health: if
    /// Shard `0` is fenced or unavailable, this fails closed with a retryable
    /// [`model::Error::ResourceExhausted`] instead of falling back to a sibling shard.
    pub fn metadata_authority_engine(&self) -> Result<Arc<TableRuntime>> {
        let shard = self.router.primary_shard();
        if shard.is_fenced() {
            let reason = shard
                .fence_reason()
                .unwrap_or_else(|| "primary micro-store shard is fenced".into());
            return Err(model::Error::ResourceExhausted(
                format!(
                    "primary micro-store shard {} unavailable: {reason}",
                    shard.shard_id
                )
                .into(),
            ));
        }
        self.resolve_shard_engine(&shard)
    }

    pub(super) fn require_platform_leader(
        &self,
        id: TableId,
        group: &contracts::controller::ReplicaGroupRecord,
        replica: contracts::replication::ReplicaId,
    ) -> Result<()> {
        let unavailable = || Error::resource_exhausted("platform quorum unavailable");
        // The primary lane carries the logical group identity. Secondary lanes
        // may have distinct log group IDs, but must share its replica and term.
        let primary = self
            .metadata_authority_engine()?
            .pool_runtime()
            .quorum()
            .ok_or_else(unavailable)?;
        let shard = self.shard_for_table(id)?;
        let lane = shard.runtime().quorum().ok_or_else(unavailable)?;
        if group.leader_replica != replica
            || primary.group() != group.group_id
            || [&primary, &lane].iter().any(|q| {
                q.replica() != replica
                    || q.term() != group.term
                    || q.current_term() != group.term
                    || q.is_stepped_down()
            })
        {
            return Err(Error::resource_exhausted(
                "platform leader unavailable: stale primary term",
            ));
        }
        shard.runtime().require_writable()
    }

    /// Return `TableRuntime` handles for every currently healthy [`pool::MicroStoreShard`].
    pub fn all_shard_engines(&self) -> Result<Vec<Arc<TableRuntime>>> {
        let shards = self.router.healthy_shards();
        let mut out = Vec::with_capacity(shards.len());
        for shard in shards {
            out.push(self.resolve_shard_engine(&shard)?);
        }
        Ok(out)
    }

    /// Deterministically resolve the healthy shard engine for an arbitrary routing key.
    pub fn engine_for_key(&self, key: &[u8]) -> Result<Arc<TableRuntime>> {
        let shard = self.router.shard_for_key_healthy(key)?;
        self.resolve_shard_engine(&shard)
    }

    pub(crate) fn get_table_schema_on_shard(
        &self,
        shard: &pool::MicroStoreShard,
        name: &TableName,
        selector: &BranchSelector,
    ) -> Result<TableSchema> {
        self.resolve_shard_engine(shard)?
            .engine()
            .get_table_schema_by_name_selector(name, Some(selector))
            .map(|schema| (*schema).clone())
    }

    /// Project a linearizable controller read. The name is always resolved at
    /// the controller on enrolled agents, including during a partial projection.
    pub(crate) fn project_rag(
        &self,
        policy: &str,
        request: &transport::DescribeTableRequest,
    ) -> Result<transport::RagTableReply> {
        let _ddl = self.ddl_lock.lock();
        let reply = self.publication_client()?.describe_rag_table(request)?;
        let Some(row) = &reply.binding else {
            return Ok(reply);
        };
        if row.policy_id != policy {
            return Err(Error::conflict("generation belongs to a different policy"));
        }
        let schema = &reply.schema;
        let slot = row
            .slots()
            .find(|g| g.table_id == schema.id)
            .ok_or_else(|| Error::conflict("generation no longer bound"))?;
        if schema.name != row.table_name || schema.is_platform_managed() {
            return Err(Error::conflict("invalid generation schema"));
        }
        let name = TableName::parse(&schema.name)?;
        let shard = self.router.pin_key_healthy(&schema.id.0.to_be_bytes())?;
        let runtime = self.resolve_shard_engine(&shard)?;
        let engine = runtime.engine();
        match runtime.get_table_schema(schema.id) {
            Err(Error::NotFound) => {
                let mut meta = slot.metadata();
                meta.activated_at_ms = None;
                engine.create_hidden_generation_table(schema, &meta)?;
            }
            Ok(local) if local == *schema => {}
            Ok(_) => return Err(Error::conflict("generation schema changed")),
            Err(err) => return Err(err),
        }
        if row.active.table_id == schema.id {
            if engine
                .get_table_generation(schema.id)?
                .is_some_and(|meta| meta == slot.metadata() && meta.activated_at_ms.is_some())
            {
                return Ok(reply);
            }
            let timestamp = slot
                .activated_at_ms
                .ok_or_else(|| Error::corruption("missing generation activation"))?;
            if let Some(old) = &row.retiring {
                let source = self.shard_for_table(old.table_id)?;
                if source.shard_id == shard.shard_id {
                    match runtime.get_table_schema_by_name(&name) {
                        Ok(current) if current.id == old.table_id => {
                            engine.swap_table_name_binding(
                                &name,
                                old.table_id,
                                schema.id,
                                &|| timestamp,
                            )?;
                        }
                        Ok(_) | Err(Error::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                } else {
                    self.resolve_shard_engine(&source)?
                        .engine()
                        .unbind_table_name_if(&name, old.table_id)?;
                }
            }
            if engine
                .get_table_generation(schema.id)?
                .and_then(|g| g.activated_at_ms)
                .is_none()
            {
                engine.bind_table_name_for_generation(&name, schema.id, &|| timestamp)?;
            }
        }
        Ok(reply)
    }

    /// Creates a name-bound table from `spec` with initial catalog [`TableGeneration`] metadata.
    pub fn create_table_with_generation(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        spec.validate()?;
        generation.validate()?;
        let _ddl = self.ddl_lock.lock();
        let mut schema = spec
            .clone()
            .into_schema(self.table_ids.user_table_id(self)?);
        if schema.incarnation == 0 {
            schema.incarnation = allocate_table_incarnation();
        }
        self.install_table_with_generation(&schema, Some((generation, clock)))?;
        Ok(schema)
    }

    /// Creates a hidden generation table with its own [`TableId`] and schema without binding
    /// `TableName` (invisible to `list_tables()` until atomically swapped onto `TableName`).
    pub fn create_hidden_generation_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
    ) -> Result<TableSchema> {
        spec.validate()?;
        generation.validate()?;
        let _ddl = self.ddl_lock.lock();
        let mut schema = spec
            .clone()
            .into_schema(self.table_ids.user_table_id(self)?);
        if schema.incarnation == 0 {
            schema.incarnation = allocate_table_incarnation();
        }
        schema.validate()?;
        let shard = self.router.pin_key_healthy(&schema.id.0.to_be_bytes())?;
        let eng = self.resolve_shard_engine(&shard)?;
        eng.engine()
            .create_hidden_generation_table(&schema, generation)?;
        Ok(schema)
    }

    /// Read persisted generation metadata from its owning shard.
    pub(crate) fn get_table_generation(
        &self,
        table_id: TableId,
    ) -> Result<Option<TableGeneration>> {
        if self.config.enrolled {
            let reply = self
                .publication_client()?
                .describe_rag_table(&transport::DescribeTableRequest::by_id(table_id))?;
            return Ok(reply.binding.and_then(|row| {
                row.slots()
                    .find(|s| s.table_id == table_id)
                    .map(|s| s.metadata())
            }));
        }
        self.engine_for_table(table_id)?
            .engine()
            .get_table_generation(table_id)
    }

    /// Atomically CAS-swaps the active generation `TableId` bound to `name` on `main`
    /// and persists `activated_at_ms` in the same committed binding write.
    /// Cross-shard callers complete source cleanup with [`Self::finish_generation_swap`].
    pub fn swap_table_name_binding(
        &self,
        name: &TableName,
        expected_old_id: TableId,
        new_id: TableId,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        if self.config.enrolled {
            return Ok(self
                .publication_client()?
                .swap_table_generation(&transport::SwapTableGenerationRequest {
                    table_name: name.as_str().into(),
                    expected_old_table_id: expected_old_id,
                    new_table_id: new_id,
                })?
                .schema);
        }
        expected_old_id.validate()?;
        new_id.validate()?;
        let _ddl = self.ddl_lock.lock();
        let current = self.lookup_local_schema_by_name(name)?;
        if current.id != expected_old_id && current.id != new_id {
            return Err(Error::Conflict(
                format!(
                    "table '{}' generation swap CAS mismatch: expected {}, actual {}",
                    name.as_str(),
                    expected_old_id.get(),
                    current.id.get()
                )
                .into(),
            ));
        }
        let old_shard = self.shard_for_table(expected_old_id)?;
        let new_shard = self.shard_for_table(new_id)?;
        let swapped = if current.id == new_id {
            current
        } else if old_shard.shard_id == new_shard.shard_id {
            self.resolve_shard_engine(&new_shard)?
                .engine()
                .swap_table_name_binding(name, expected_old_id, new_id, clock)?
        } else {
            self.resolve_shard_engine(&new_shard)?
                .engine()
                .bind_table_name_for_generation(name, new_id, clock)?
        };
        self.cache_local_name(&swapped);
        Ok(swapped)
    }

    /// Recover the source-shard cleanup of a committed cross-shard binding.
    pub(crate) fn finish_generation_swap(
        &self,
        name: &TableName,
        old: TableId,
        new: TableId,
    ) -> Result<()> {
        let _ddl = self.ddl_lock.lock();
        let old_shard = self.shard_for_table(old)?;
        let new_shard = self.shard_for_table(new)?;
        let bound = self
            .resolve_shard_engine(&new_shard)?
            .get_table_schema_by_name(name)?;
        if bound.id != new {
            return Err(Error::conflict("generation destination binding changed"));
        }
        if old_shard.shard_id != new_shard.shard_id {
            self.resolve_shard_engine(&old_shard)?
                .engine()
                .unbind_table_name_if(name, old)?;
        }
        self.cache_local_name(&bound);
        Ok(())
    }

    /// Drops an unbound (staging or retired) hidden generation table without disturbing the
    /// active `TableName` binding.
    pub fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let _ddl = self.ddl_lock.lock();
        let eng = self.engine_for_table(table_id)?;
        if let Ok(schema) = eng.get_table_schema(table_id)
            && self.name_index.get(&schema.name) == Some(table_id)
        {
            return Err(Error::Conflict(
                format!(
                    "cannot drop active generation table {} for '{}'",
                    table_id.get(),
                    schema.name
                )
                .into(),
            ));
        }
        match eng.engine().delete_hidden_generation_table(table_id) {
            Ok(()) => {
                self.router.unpin_key(&table_id.0.to_be_bytes())?;
                Ok(())
            }
            Err(Error::NotFound) => {
                self.router.unpin_key(&table_id.0.to_be_bytes())?;
                Err(Error::NotFound)
            }
            Err(err) => Err(err),
        }
    }

    /// Attach `catalog` + sharded `user_objects` to every current and future shard `TableRuntime`.
    pub fn attach_auto_rag_objects(
        self: &Arc<Self>,
        catalog: Arc<Catalog>,
        objects: Arc<dyn ObjectService>,
    ) {
        let reader: Arc<dyn crate::table_runtime::AutoRagObjectReader> =
            Arc::new(CatalogAutoRagObjectReader::new(catalog, objects).with_tables(self));
        self.auto_rag_reader.store(Some(Arc::new(reader.clone())));
        let engines: Vec<Arc<TableRuntime>> = self.engines.lock().values().cloned().collect();
        for rt in engines {
            rt.auto_rag().attach_object_reader(Arc::clone(&reader));
        }
    }

    /// Attach the Tokio runtime handle to every current and future shard `TableRuntime`.
    pub fn attach_auto_rag_runtime(
        self: &Arc<Self>,
        handle: tokio::runtime::Handle,
        vault: Option<gateway_kit::http::IdVaultStsClient>,
    ) {
        let weak = Arc::downgrade(self);
        self.secrets.store(vault.map(|client| {
            Arc::new(crate::table_runtime::EmbeddingSecrets::new(
                client,
                handle.clone(),
                move |bucket, source| {
                    let router = weak.upgrade().ok_or(Error::Unauthorized)?;
                    let reader = router
                        .auto_rag_reader
                        .load_full()
                        .ok_or(Error::Unauthorized)?;
                    let (account, instance) =
                        reader.verified_owner(bucket)?.ok_or(Error::Unauthorized)?;
                    if contracts::auto_rag::SourceOwner::verified(account, instance)? != *source {
                        return Err(Error::Unauthorized);
                    }
                    Ok(())
                },
            ))
        }));
        self.auto_rag_tokio.store(Some(Arc::new(handle.clone())));
        let engines: Vec<Arc<TableRuntime>> = self.engines.lock().values().cloned().collect();
        for rt in engines {
            rt.auto_rag().secrets.store(self.secrets.load_full());
            rt.attach_auto_rag_runtime(handle.clone());
        }
    }

    /// Wake the background Auto-RAG worker loop immediately after enqueueing an event.
    pub fn wake_auto_rag(&self) {
        self.auto_rag_wake.wake();
    }

    /// Break runtime handle / `Catalog` reference cycles and drop cached shard engines on shutdown.
    pub fn shutdown(&self) {
        self.auto_rag_reader.store(None);
        self.auto_rag_tokio.store(None);
        self.secrets.store(None);
        self.auto_rag_wake.wake();
        let engines: Vec<Arc<TableRuntime>> =
            self.engines.lock().drain().map(|(_, rt)| rt).collect();
        for rt in engines {
            rt.auto_rag().detach_runtime_handles();
        }
    }

    /// Recover on startup and after promotion, independently of native TTL.
    pub(crate) fn spawn_retirement_worker(
        self: &Arc<Self>,
        supervisor: &TaskSupervisor,
        signal: ShutdownSignal,
    ) -> Result<()> {
        let shard = self
            .router
            .shards()
            .first()
            .cloned()
            .ok_or(model::Error::NotFound)?;
        let lease = shard.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
        let router = Arc::clone(self);
        signal.wake();
        supervisor.spawn_with_signal("gamja-kv-retire", signal, move |signal| {
            let wake = signal.clone();
            run_sharded_loop(signal, Duration::from_secs(1), lease, || {
                let count = router.step_all_shards(TableRuntime::kv_retirement_step)?;
                if count > 0 {
                    wake.wake();
                }
                Ok(count)
            })
        })?;
        Ok(())
    }

    /// Spawn bounded node-wide background workers (`TtlReaper`, `SpfreshMaintainer`,
    /// `GsiApplier`, `AutoRagWorker`) iterating all healthy [`pool::MicroStoreShard`]s.
    pub fn spawn_workers(self: &Arc<Self>, supervisor: &TaskSupervisor) -> Result<()> {
        let lease_shard = self.router.shards().first().cloned().ok_or_else(|| {
            model::Error::ResourceExhausted("no micro-store shard available".into())
        })?;

        let ttl_interval = self.config.ttl_reap_interval;
        {
            // Decision delivery and partition release must run with TTL disabled.
            let interval = if ttl_interval.is_zero() {
                Duration::from_secs(1)
            } else {
                ttl_interval
            };
            let lease = lease_shard.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let worker = SupervisedWorker::spawn("gamja-tbl-ttl", move |signal| {
                let mut ddl_cursor = (0, None);
                run_sharded_loop(signal, interval, lease, || {
                    let recovered = router.recover_decision_tick();
                    // Visit one shard page per tick even if ordinary decision
                    // delivery stalls. A promotion starts with the same durable index.
                    let projected = router.recover_table_publications(&mut ddl_cursor);
                    let swept = if ttl_interval.is_zero() {
                        0usize
                    } else {
                        router.step_all_shards(|rt| rt.ttl_reap_step())?
                    };
                    Ok(swept.saturating_add(recovered?).saturating_add(projected?))
                })
            })?;
            supervisor.register(worker);
        }

        let vec_interval = self.config.vector_compact_interval;
        if !vec_interval.is_zero() {
            let lease = lease_shard.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let worker = SupervisedWorker::spawn("gamja-tbl-vec", move |signal| {
                run_sharded_loop(signal, vec_interval, lease, || {
                    router.step_all_shards(|rt| rt.vector_compact_step().map(|n| n as usize))
                })
            })?;
            supervisor.register(worker);
        }

        let gsi_interval = self.config.gsi_apply_interval;
        if !gsi_interval.is_zero() {
            let lease = lease_shard.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let worker = SupervisedWorker::spawn("gamja-tbl-gsi", move |signal| {
                run_sharded_loop(signal, gsi_interval, lease, || {
                    router.step_all_shards(|rt| rt.gsi_apply_step())
                })
            })?;
            supervisor.register(worker);
        }

        let rag_interval = auto_rag_interval(self.config.auto_rag_poll_interval);
        if !rag_interval.is_zero() {
            let lease = lease_shard.reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let router = Arc::clone(self);
            let wake_signal = self.auto_rag_wake.clone();
            supervisor.spawn_with_signal("gamja-tbl-rag", wake_signal, move |signal| {
                run_sharded_loop(signal, rag_interval, lease, || router.step_auto_rag())
            })?;
        }
        Ok(())
    }

    /// Execute one bounded Auto-RAG background step against the Shard `0` metadata authority.
    ///
    /// Returns `Ok(0)` as "no progress, retry later" when Shard `0` is fenced or transiently
    /// unavailable (`Conflict` / `ResourceExhausted`), without consuming or acknowledging any
    /// queued item.
    pub fn step_auto_rag(&self) -> Result<usize> {
        self.step_primary_shard(|rt| rt.auto_rag_step())
    }

    fn step_primary_shard(
        &self,
        mut f: impl FnMut(&TableRuntime) -> Result<usize>,
    ) -> Result<usize> {
        let rt = match self.metadata_authority_engine() {
            Ok(rt) => rt,
            Err(model::Error::Conflict(_) | model::Error::ResourceExhausted(_)) => return Ok(0),
            Err(err) => return Err(err),
        };
        match f(&rt) {
            Ok(n) => Ok(n),
            Err(model::Error::Conflict(_) | model::Error::ResourceExhausted(_)) => Ok(0),
            Err(err) => Err(err),
        }
    }

    pub(super) fn recover_table_publications(
        self: &Arc<Self>,
        cursor: &mut (usize, Option<Vec<u8>>),
    ) -> Result<usize> {
        use contracts::table::{ddl_publication::DirectDdlStore, decision::MAX_DECISION_PAGE};
        use stack::publication::{
            PublicationParticipant,
            table::{DirectTables, decode_direct},
        };
        let shards = self.router.shards();
        let Some(shard) = shards.get(cursor.0) else {
            *cursor = (0, None);
            return Ok(0);
        };
        let after = cursor.1.take();
        let index = cursor.0;
        cursor.0 = (index + 1) % shards.len();
        if shard.is_fenced() {
            return Ok(0);
        }
        let runtime = self.resolve_shard_engine(shard)?;
        let store = runtime.engine();
        let page = store.pending_ddl(after.as_deref(), MAX_DECISION_PAGE)?;
        if page.next.is_some() {
            *cursor = (index, page.next);
        }
        let service = crate::StackPublicationService::new(Arc::clone(self));
        let mut count = 0;
        let mut failure = None;
        for raw in page.images {
            let result = (|| {
                if !self.owns_local_ddl() {
                    count += self.recover_partition(&raw)?;
                    return Ok(());
                }
                // The bucket reservation owns both generation and policy recovery.
                if let Ok(parent) = serde_json::from_slice::<stack::publication::Preparation>(&raw)
                    && parent.descriptor.intent.address.kind
                        == stack::engine::ResourceKind::AutoIndex
                {
                    return Ok(());
                }
                let image = decode_direct(&raw)?;
                if let Ok(outcome) = service.projection(&image.reference) {
                    let owner = self.embedded_publication(image.plan.schema.id)?;
                    DirectTables {
                        store: &owner,
                        plan: &image.plan,
                    }
                    .finalize(&image.reference, outcome)?;
                    count += 1;
                }
                Ok(())
            })();
            if let Err(err) = result {
                failure = Some(err);
            }
        }
        failure.map_or(Ok(count), Err)
    }

    fn step_all_shards(&self, mut f: impl FnMut(&TableRuntime) -> Result<usize>) -> Result<usize> {
        let mut total = 0usize;
        for rt in self.all_shard_engines()? {
            match f(&rt) {
                Ok(n) => total = total.saturating_add(n),
                Err(model::Error::Conflict(_) | model::Error::ResourceExhausted(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }

    /// Aggregate `:9090` / `/v1/agent/telemetry` [`TableTelemetryMetrics`] across all healthy shards.
    pub fn telemetry_snapshot(&self, rpc_table: TableTelemetryMetrics) -> TableTelemetryMetrics {
        let mut iter = self.all_shard_engines().unwrap_or_default().into_iter();
        let Some(first) = iter.next() else {
            let mut rpc_table = rpc_table;
            (rpc_table.vector_segments, rpc_table.vector_segment_bytes) =
                self.cached_vector_inventory();
            return rpc_table;
        };
        let mut combined = first.telemetry_snapshot(rpc_table);
        for rt in iter {
            let part = rt.telemetry_snapshot(TableTelemetrySummary::default());
            combined.merge_shard(part);
        }
        combined
    }

    fn cached_vector_inventory(&self) -> (u64, u64) {
        let engines = self.engines.lock();
        self.router
            .shards()
            .iter()
            .filter_map(|shard| engines.get(&shard.shard_id))
            .map(|rt| rt.metrics().vector_inventory_totals())
            .fold(
                (0u64, 0u64),
                |(segments, bytes), (shard_segments, shard_bytes)| {
                    (
                        segments.saturating_add(shard_segments),
                        bytes.saturating_add(shard_bytes),
                    )
                },
            )
    }
}

fn auto_rag_interval(configured: Duration) -> Duration {
    if configured.is_zero() {
        Duration::ZERO
    } else {
        configured.clamp(Duration::from_millis(10), Duration::from_secs(60))
    }
}

fn run_sharded_loop<F>(
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
    mut step: F,
) -> Result<()>
where
    F: FnMut() -> Result<usize>,
{
    while signal.wait_interval(interval) {
        if signal.is_stopped() {
            break;
        }
        if let Err(err) = step() {
            model::log::warn(
                "gamja-agent",
                "sharded table background worker step failed",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
    Ok(())
}
