use super::{
    catalog_port::AutoRagCatalogPort, generation::AutoRagBranchReader, reader::AutoRagObjectReader,
};
use crate::table_runtime::embedder::HttpChunkEmbedder;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    auto_rag::{
        AutoRagDlqPage, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagPolicyDlqPage,
        AutoRagStats, AutoRagStatusReply, BucketAutoIndexJobRecord, DEFAULT_BACKFILL_CONCURRENCY,
        DEFAULT_GENERATION_DRAIN_MS, DEFAULT_RECONCILE_INTERVAL_MS, EmbedEndpointConfig,
        PolicyBinding, PolicyOwner, bucket_auto_index_policy_id, is_bucket_auto_index_policy_id,
    },
    table::{TableId, TableSchema},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, Result, cdc::FastCdcParams, io};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// Optional embedder factory used by deterministic tests and local provider registries.
pub type AutoRagEmbedderFactory =
    Arc<dyn Fn(&AutoRagPolicy) -> Result<Arc<dyn ChunkEmbedder>> + Send + Sync>;
use table::{
    auto_rag::{
        AutoRagTableTarget, AutoRagWorker, ChunkEmbedder, PolicyRevisionSuperseded,
        ReplayDlqReport, ensure_rag_table,
    },
    engine::TableEngine,
};

/// Synthetic observations have no CloudEvent ID. Mint once before dispatch so
/// retries and DLQ replay carry the same immutable source identity.
pub(super) fn synthetic_event_id() -> Result<String> {
    contracts::Ulid::try_new()
        .map(|id| id.to_string())
        .map_err(|err| Error::backend_message(err.to_string()))
}

/// Maximum retries when a concurrent policy mutation supersedes an in-flight dispatch revision.
pub(super) const MAX_POLICY_REVISION_RETRIES: usize = 3;

/// Revision-fenced [`ChunkEmbedder`] wrapper that serializes outbound embedding dispatch
/// with policy mutations via [`AutoRagRuntime::policy_gate`].
///
/// Holding the read guard across the epoch check and `inner.embed_batch` establishes a
/// strict happens-before boundary: a concurrent `upsert_policy` / `delete_policy` either
/// waits for an already-authorized in-flight call to complete or commits first so this
/// call observes the new epoch and aborts with [`PolicyRevisionSuperseded`] before egress.
struct PolicyFencedEmbedder {
    inner: Arc<dyn ChunkEmbedder>,
    policy_gate: Arc<RwLock<u64>>,
    expected_epoch: u64,
}

impl ChunkEmbedder for PolicyFencedEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        let epoch_guard = self.policy_gate.read();
        if *epoch_guard != self.expected_epoch {
            return Err(PolicyRevisionSuperseded.into_error());
        }
        self.inner.embed_batch(texts)
    }
}

/// Snapshot of the agent-local P2 Auto-RAG queue and execution counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagQueueStats {
    pub enqueued_total: u64,
    pub dropped_full_total: u64,
    pub processed_events_total: u64,
    pub failed_events_total: u64,
    pub queue_len: usize,
}

pub(super) struct QueuedAutoRagItem {
    pub(super) event: AutoRagObjectEvent,
    pub(super) dataset_hint: Option<DatasetId>,
    pub(super) pending: Option<PendingPolicies>,
}

#[derive(Default)]
pub(super) struct PendingPolicies {
    pub(super) ids: VecDeque<String>,
    pub(super) max_object_bytes: u64,
}

pub(crate) enum UpsertPrecondition {
    Any,
    MustExist,
}

/// Agent-hosted P2 Auto-RAG coordinator wrapping `table::auto_rag::AutoRagWorker`.
pub struct AutoRagRuntime {
    engine: TableEngine,
    pub(super) queue_capacity: usize,
    pub(super) queue: Mutex<VecDeque<Arc<Mutex<QueuedAutoRagItem>>>>,
    pub(super) wake_signal: ShutdownSignal,
    pub(super) reader: ArcSwapOption<Arc<dyn AutoRagObjectReader>>,
    pub(super) branch_reader: ArcSwapOption<Weak<dyn AutoRagBranchReader>>,
    table_target: ArcSwapOption<Arc<dyn AutoRagTableTarget>>,
    catalog_port: ArcSwapOption<Arc<dyn AutoRagCatalogPort>>,
    embedder_factory: ArcSwapOption<AutoRagEmbedderFactory>,
    pub(super) enrolled: bool,
    pub(super) bucket_providers: Arc<BTreeMap<String, EmbedEndpointConfig>>,
    pub(crate) secrets: ArcSwapOption<crate::table_runtime::EmbeddingSecrets>,
    tokio_handle: ArcSwapOption<tokio::runtime::Handle>,
    pub(super) process_lock: Mutex<()>,
    fastcdc: ArcSwap<FastCdcParams>,
    pub(super) policy_gate: Arc<RwLock<u64>>,
    pub(super) policy_epoch: AtomicU64,
    backfill_concurrency: AtomicUsize,
    generation_drain_ms: AtomicU64,
    #[cfg(test)]
    pub(super) generation_clock_ms: AtomicU64,
    reconcile_interval_ms: AtomicU64,
    pub(super) enqueued_total: AtomicU64,
    pub(super) dropped_full_total: AtomicU64,
    pub(super) processed_events_total: AtomicU64,
    pub(super) failed_events_total: AtomicU64,
}

impl AutoRagRuntime {
    pub fn new(engine: TableEngine, queue_capacity: usize) -> Self {
        Self {
            engine,
            queue_capacity: queue_capacity.max(1),
            queue: Mutex::new(VecDeque::new()),
            wake_signal: ShutdownSignal::new(),
            reader: ArcSwapOption::empty(),
            branch_reader: ArcSwapOption::empty(),
            table_target: ArcSwapOption::empty(),
            catalog_port: ArcSwapOption::empty(),
            embedder_factory: ArcSwapOption::empty(),
            enrolled: false,
            bucket_providers: Arc::default(),
            secrets: ArcSwapOption::empty(),
            tokio_handle: ArcSwapOption::empty(),
            process_lock: Mutex::new(()),
            fastcdc: ArcSwap::from_pointee(FastCdcParams::default()),
            policy_gate: Arc::new(RwLock::new(1)),
            policy_epoch: AtomicU64::new(1),
            backfill_concurrency: AtomicUsize::new(DEFAULT_BACKFILL_CONCURRENCY),
            generation_drain_ms: AtomicU64::new(DEFAULT_GENERATION_DRAIN_MS),
            #[cfg(test)]
            generation_clock_ms: AtomicU64::new(0),
            reconcile_interval_ms: AtomicU64::new(DEFAULT_RECONCILE_INTERVAL_MS),
            enqueued_total: AtomicU64::new(0),
            dropped_full_total: AtomicU64::new(0),
            processed_events_total: AtomicU64::new(0),
            failed_events_total: AtomicU64::new(0),
        }
    }

    pub fn wake_signal(&self) -> ShutdownSignal {
        self.wake_signal.clone()
    }

    pub fn attach_branch_reader(&self, reader: Weak<dyn AutoRagBranchReader>) {
        self.branch_reader.store(Some(Arc::new(reader)));
    }

    pub fn attach_object_reader(&self, reader: Arc<dyn AutoRagObjectReader>) {
        self.reader.store(Some(Arc::new(reader)));
    }

    /// Attach a cross-shard [`AutoRagTableTarget`] (e.g. `MicroStoreTableRouter`) so indexing
    /// routes chunk writes to `policy.target_table`'s owning shard regardless of policy placement.
    pub fn attach_table_target(&self, target: Arc<dyn AutoRagTableTarget>) {
        self.table_target.store(Some(Arc::new(target)));
    }

    /// Returns `true` when a custom [`AutoRagTableTarget`] is already attached.
    pub fn has_table_target(&self) -> bool {
        self.table_target.load().is_some()
    }

    pub fn attach_catalog_port(&self, port: Arc<dyn AutoRagCatalogPort>) {
        self.catalog_port.store(Some(Arc::new(port)));
    }

    pub fn has_catalog_port(&self) -> bool {
        self.catalog_port.load().is_some()
    }

    pub(super) fn catalog_port(&self) -> Arc<dyn AutoRagCatalogPort> {
        match self.catalog_port.load_full() {
            Some(port) => Arc::clone(port.as_ref()),
            None => Arc::new(self.engine.clone()),
        }
    }

    pub(crate) fn with_enrollment(mut self, enrolled: bool) -> Self {
        self.enrolled = enrolled;
        self
    }

    pub(crate) fn with_bucket_providers(
        mut self,
        providers: Arc<BTreeMap<String, EmbedEndpointConfig>>,
    ) -> Self {
        self.bucket_providers = providers;
        self
    }

    pub fn attach_embedder_factory(&self, factory: AutoRagEmbedderFactory) {
        self.embedder_factory.store(Some(Arc::new(factory)));
    }

    pub fn set_backfill_concurrency(&self, concurrency: usize) {
        self.backfill_concurrency
            .store(concurrency.max(1), Ordering::Relaxed);
    }

    pub(super) fn backfill_concurrency(&self) -> usize {
        self.backfill_concurrency.load(Ordering::Relaxed)
    }

    pub fn set_generation_drain_ms(&self, drain_ms: u64) {
        self.generation_drain_ms.store(drain_ms, Ordering::Relaxed);
    }

    pub(super) fn generation_activation_time(&self) -> u64 {
        #[cfg(test)]
        {
            let timestamp = self.generation_clock_ms.load(Ordering::Relaxed);
            if timestamp != 0 {
                return timestamp;
            }
        }
        model::time::now_ms()
    }

    pub(super) fn generation_drain_ms(&self) -> u64 {
        self.generation_drain_ms.load(Ordering::Relaxed)
    }

    pub fn set_reconcile_interval_ms(&self, interval_ms: u64) {
        self.reconcile_interval_ms
            .store(interval_ms, Ordering::Relaxed);
    }

    pub(super) fn reconcile_interval_ms(&self) -> u64 {
        self.reconcile_interval_ms.load(Ordering::Relaxed)
    }

    /// Monotonic epoch bumped on every policy upsert or delete on this runtime.
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn policy_gate(&self) -> &Arc<RwLock<u64>> {
        &self.policy_gate
    }

    pub fn attach_tokio_handle(&self, handle: tokio::runtime::Handle) {
        self.tokio_handle.store(Some(Arc::new(handle)));
    }

    pub fn detach_runtime_handles(&self) {
        self.reader.store(None);
        self.table_target.store(None);
        self.catalog_port.store(None);
        self.embedder_factory.store(None);
        self.tokio_handle.store(None);
        self.secrets.store(None);
    }

    pub fn set_fastcdc_params(&self, params: FastCdcParams) {
        self.fastcdc.store(Arc::new(params));
    }

    fn attach_target_to_worker(&self, worker: AutoRagWorker) -> AutoRagWorker {
        let worker = match self
            .reader
            .load_full()
            .and_then(|reader| Arc::clone(reader.as_ref()).authority())
        {
            Some(source) => worker.with_source(source),
            None => worker,
        };
        match self.table_target.load_full() {
            Some(target) => worker.with_table_target(Arc::clone(target.as_ref())),
            None => worker,
        }
    }

    pub(super) fn zero_egress_worker(&self) -> AutoRagWorker {
        let cdc = **self.fastcdc.load();
        self.attach_target_to_worker(
            AutoRagWorker::zero_egress(self.engine.clone()).with_fastcdc_params(cdc),
        )
    }

    pub(super) fn bucket_job_for_policy(
        &self,
        policy: &AutoRagPolicy,
    ) -> Result<Option<BucketAutoIndexJobRecord>> {
        if !is_bucket_auto_index_policy_id(&policy.policy_id)
            || bucket_auto_index_policy_id(&policy.source_bucket)? != policy.policy_id
        {
            return Ok(None);
        }
        self.zero_egress_worker()
            .get_bucket_job(&policy.source_bucket)
    }

    pub(super) fn worker_for_policy(
        &self,
        policy: &AutoRagPolicy,
        expected_epoch: u64,
    ) -> Result<AutoRagWorker> {
        self.check_binding(policy)?;
        let dense = if self.bucket_job_for_policy(policy)?.is_some() {
            match (&policy.provider_id, &policy.dense_embed) {
                (None, None) => None,
                (Some(id), Some(previous)) => {
                    let config = self
                        .bucket_providers
                        .get(id)
                        .filter(|config| {
                            config.endpoint_url == previous.endpoint_url
                                && config.model == previous.model
                                && config.dimensions == previous.dimensions
                                && config.credentials == previous.credentials
                        })
                        .ok_or_else(|| {
                            Error::conflict("bucket embedding provider configuration has changed")
                        })?;
                    Some(config)
                }
                _ => {
                    return Err(Error::conflict(
                        "bucket embedding provider requires trusted configuration",
                    ));
                }
            }
        } else {
            policy.dense_embed.as_ref()
        };
        let cdc = **self.fastcdc.load();
        let embedder: Arc<dyn ChunkEmbedder> = if let Some(factory) =
            self.embedder_factory.load_full()
        {
            let inner = (factory.as_ref())(policy)?;
            Arc::new(PolicyFencedEmbedder {
                inner,
                policy_gate: Arc::clone(&self.policy_gate),
                expected_epoch,
            })
        } else {
            match dense {
                Some(cfg) => {
                    let handle = self
                        .tokio_handle
                        .load_full()
                        .map(|h| (*h).clone())
                        .or_else(|| tokio::runtime::Handle::try_current().ok())
                        .ok_or_else(|| {
                            Error::backend_message("auto-rag Tokio runtime handle not attached")
                        })?;
                    let mut client = HttpChunkEmbedder::new(cfg, handle)?;
                    if let (Some(secrets), Some(source)) =
                        (self.secrets.load_full(), &policy.source_owner)
                    {
                        client =
                            client.with_credentials(secrets, &policy.source_bucket, source.clone());
                    }
                    let inner: Arc<dyn ChunkEmbedder> = Arc::new(client);
                    Arc::new(PolicyFencedEmbedder {
                        inner,
                        policy_gate: Arc::clone(&self.policy_gate),
                        expected_epoch,
                    })
                }
                None => Arc::new(table::auto_rag::NoopEmbedder),
            }
        };
        self.attach_target_to_worker(
            AutoRagWorker::new(self.engine.clone(), embedder).with_fastcdc_params(cdc),
        )
        .bind_bucket(&policy.source_bucket)
    }

    pub(super) fn worker_for_policy_event(
        &self,
        policy: &AutoRagPolicy,
        kind: AutoRagEventKind,
        expected_epoch: u64,
    ) -> Result<AutoRagWorker> {
        match kind {
            AutoRagEventKind::Put => self.worker_for_policy(policy, expected_epoch),
            AutoRagEventKind::Delete => Ok(self.zero_egress_worker()),
        }
    }

    /// Persist or update a validated [`AutoRagPolicy`], preserving `created_at_ms`
    /// and any previously stored dense embedding secret when omitted or masked.
    pub(crate) fn upsert_policy(
        &self,
        policy: &AutoRagPolicy,
        precondition: UpsertPrecondition,
    ) -> Result<()> {
        self.publish_policy(policy, precondition, None).map(drop)
    }

    pub(super) fn publish_policy(
        &self,
        policy: &AutoRagPolicy,
        precondition: UpsertPrecondition,
        caller: Option<(String, Option<PolicyBinding>)>,
    ) -> Result<PolicyBinding> {
        let mut epoch_guard = self.policy_gate.write();
        self.require_migrated()?;
        let prev = self.get_policy(&policy.policy_id)?;
        if matches!(precondition, UpsertPrecondition::MustExist) && prev.is_none() {
            return Err(Error::Conflict(
                "policy was deleted concurrently; retry".into(),
            ));
        }
        let mut next = policy.clone();
        let binding = match (caller, prev.as_ref()) {
            (Some((name, expected)), current) => PolicyBinding::successor(current, name, expected)?,
            (None, Some(current)) => current
                .binding
                .as_ref()
                .ok_or(Error::Unauthorized)?
                .next_revision()?,
            (None, None) => PolicyBinding::new(PolicyOwner::Operator)?,
        };
        next.binding = Some(binding.clone());
        if let Some(prev) = &prev {
            next.created_at_ms = prev.created_at_ms;
            if prev.source_owner != next.source_owner
                || (prev.source_owner.is_some() && prev.source_bucket != next.source_bucket)
            {
                return Err(Error::Unauthorized);
            }
        }
        if self
            .zero_egress_worker()
            .list_bucket_jobs()?
            .iter()
            .any(|job| {
                job.target_table == next.target_table
                    && (job.policy_id != next.policy_id || job.bucket != next.source_bucket)
            })
        {
            return Err(Error::conflict("table belongs to a bucket auto-index"));
        }
        self.check_binding(&next)?;
        next.validate()?;
        if let Some(dense) = &next.dense_embed {
            dense.validate()?;
        }
        self.zero_egress_worker()
            .replace_policy(&next, prev.as_ref())?;
        *epoch_guard = epoch_guard.saturating_add(1);
        self.policy_epoch.store(*epoch_guard, Ordering::Release);
        Ok(binding)
    }

    /// Ensure `policy.target_table` exists in `TableEngine` with `table_id`.
    pub fn ensure_table(&self, table_id: TableId, policy: &AutoRagPolicy) -> Result<TableSchema> {
        let schema = ensure_rag_table(&self.engine, table_id, policy)?;
        Ok((*schema).clone())
    }

    pub fn get_policy(&self, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
        self.zero_egress_worker().get_policy(policy_id)
    }

    pub fn list_policies_masked(&self) -> Result<Vec<AutoRagPolicy>> {
        let policies = self.zero_egress_worker().list_policies()?;
        Ok(policies.into_iter().map(|p| p.masked()).collect())
    }

    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        self.delete_checked(policy_id, None)
    }

    pub(super) fn delete_checked(
        &self,
        policy_id: &str,
        expected: Option<&PolicyBinding>,
    ) -> Result<()> {
        let mut epoch_guard = self.policy_gate.write();
        self.require_migrated()?;
        let current = self.get_policy(policy_id)?.ok_or(Error::NotFound)?;
        self.check_binding(&current)?;
        if let Some(binding) = expected {
            binding.check(&current)?;
        }
        self.zero_egress_worker()
            .delete_observed(policy_id, Some(&current))?;
        *epoch_guard = epoch_guard.saturating_add(1);
        self.policy_epoch.store(*epoch_guard, Ordering::Release);
        Ok(())
    }

    pub fn stats(&self, policy_id: &str) -> Result<AutoRagStats> {
        self.zero_egress_worker().stats(policy_id)
    }

    pub fn list_dlq(
        &self,
        policy_id: Option<&str>,
        limit: usize,
        after: Option<&str>,
    ) -> Result<AutoRagDlqPage> {
        self.zero_egress_worker().list_dlq(policy_id, limit, after)
    }

    pub fn status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.zero_egress_worker().status(policy_id)
    }

    pub(super) fn list_policy_dlq(
        &self,
        policy_id: &str,
        limit: usize,
        after: Option<&str>,
    ) -> Result<AutoRagPolicyDlqPage> {
        self.zero_egress_worker()
            .list_policy_dlq(policy_id, limit, after)
    }

    /// Replay pending DLQ entries (using each policy's configured Mode 1 or Mode 2 embedder).
    pub fn replay_dlq(&self, policy_id: Option<&str>, limit: usize) -> Result<ReplayDlqReport> {
        match policy_id {
            Some(pid) => self.replay_dlq_entry(pid, None, limit),
            None => {
                if limit == 0 {
                    return Err(Error::InvalidArgument(
                        "replay_dlq limit must be >= 1".into(),
                    ));
                }
                self.require_migrated()?;
                let _guard = self.process_lock.lock();
                io::with_class(io::Class::Background, || {
                    self.replay_all_dlq_policies(limit)
                })
            }
        }
    }

    /// Replay pending DLQ entries for `policy_id`, optionally targeting a single `entry_id`.
    pub fn replay_dlq_entry(
        &self,
        policy_id: &str,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<ReplayDlqReport> {
        self.replay_checked(policy_id, entry_id, limit, None)
    }

    pub(super) fn replay_checked(
        &self,
        policy_id: &str,
        entry_id: Option<&str>,
        limit: usize,
        expected: Option<&PolicyBinding>,
    ) -> Result<ReplayDlqReport> {
        self.require_migrated()?;
        if limit == 0 {
            return Err(Error::InvalidArgument(
                "replay_dlq limit must be >= 1".into(),
            ));
        }
        let _guard = self.process_lock.lock();
        io::with_class(io::Class::Background, || {
            let expected_epoch = *self.policy_gate.read();
            let policy = self.get_policy(policy_id)?.ok_or(Error::NotFound)?;
            let worker = self.worker_for_policy(&policy, expected_epoch)?;
            if let Some(binding) = expected {
                binding.check(&policy)?;
            }
            worker.replay_checked(Some(policy_id), entry_id, limit, policy.binding.as_ref())
        })
    }

    fn replay_all_dlq_policies(&self, limit: usize) -> Result<ReplayDlqReport> {
        let selector = self.zero_egress_worker();
        let mut after_policy = None;
        let mut total = ReplayDlqReport::default();
        while total.attempted < limit {
            let Some(policy_id) = selector.next_dlq_policy(after_policy.as_deref())? else {
                break;
            };
            let expected_epoch = *self.policy_gate.read();
            let worker = match self.get_policy(&policy_id)? {
                Some(policy) => self.worker_for_policy(&policy, expected_epoch)?,
                None => self.zero_egress_worker(),
            };
            let part = worker.replay_dlq(Some(&policy_id), limit - total.attempted)?;
            total.attempted += part.attempted;
            total.recovered += part.recovered;
            total.still_failing += part.still_failing;
            after_policy = Some(policy_id);
        }
        Ok(total)
    }
}
