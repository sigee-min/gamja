use super::{
    catalog_port::AutoRagCatalog,
    generation::AutoRagBranchReader,
    reader::{AutoRagListedObject, AutoRagObjectReader},
    rpc_handler::WeakRouterTableTarget,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    auto_rag::{
        AutoRagDlqPage, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagPolicyDlqPage,
        AutoRagStats, AutoRagStatusReply, BucketAutoIndexJobRecord, DEFAULT_BACKFILL_CONCURRENCY,
        DEFAULT_RECONCILE_INTERVAL_MS, PolicyBinding, PolicyOwner, bucket_auto_index_policy_id,
        is_bucket_auto_index_policy_id, rpc::AutoRagDlqReplayReport,
    },
    table::{TableId, TableSchema},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, Result, io};
use parking_lot::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use table::{
    auto_rag::{
        AutoRagTableTarget, AutoRagWorker, Embedder, PolicyRevisionSuperseded, ensure_rag_table,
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

pub(super) fn synthetic_object_event(
    event_id: String,
    kind: AutoRagEventKind,
    bucket: &str,
    object_key: String,
    obj: Option<AutoRagListedObject>,
    timestamp_ms: u64,
    payload: Option<Vec<u8>>,
) -> AutoRagObjectEvent {
    let (etag, content_type) = match obj {
        Some(o) => (Some(o.etag), o.content_type),
        None => (None, None),
    };
    AutoRagObjectEvent {
        event_id,
        kind,
        bucket: bucket.to_owned(),
        object_key,
        etag,
        content_type,
        timestamp_ms,
        payload,
        source_chunks: None,
    }
}

/// Maximum retries when a concurrent policy mutation supersedes an in-flight dispatch revision.
pub(super) const MAX_POLICY_REVISION_RETRIES: usize = 3;

/// Single authority for policy mutation fencing and monotonic epoch tracking.
pub(super) struct PolicyGate {
    lock: RwLock<()>,
    epoch: AtomicU64,
}

impl PolicyGate {
    fn new() -> Self {
        Self {
            lock: RwLock::new(()),
            epoch: AtomicU64::new(1),
        }
    }

    pub(super) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(super) fn read(&self) -> (RwLockReadGuard<'_, ()>, u64) {
        let guard = self.lock.read();
        (guard, self.epoch())
    }

    pub(super) fn try_read_for(&self, timeout: Duration) -> Option<RwLockReadGuard<'_, ()>> {
        self.lock.try_read_for(timeout)
    }

    pub(super) fn write(&self) -> RwLockWriteGuard<'_, ()> {
        self.lock.write()
    }

    pub(super) fn bump(&self, _guard: &mut RwLockWriteGuard<'_, ()>) {
        let next = self.epoch.load(Ordering::Relaxed).saturating_add(1);
        self.epoch.store(next, Ordering::Release);
    }
}

/// Revision-fenced [`Embedder`] wrapper that serializes outbound embedding dispatch
/// with policy mutations via [`AutoRagRuntime::policy_gate`].
///
/// Holding the read guard across the epoch check and `inner.embed` establishes a
/// strict happens-before boundary: a concurrent `upsert_policy` / `delete_policy` either
/// waits for an already-authorized in-flight call to complete or commits first so this
/// call observes the new epoch and aborts with [`PolicyRevisionSuperseded`] before egress.
struct PolicyFencedEmbedder {
    inner: Arc<dyn Embedder>,
    #[cfg(test)]
    calls: Option<Arc<AtomicUsize>>,
    policy_gate: Arc<PolicyGate>,
    expected_epoch: u64,
}

impl Embedder for PolicyFencedEmbedder {
    fn spec(&self) -> &contracts::embedding::EmbeddingProviderSpec {
        self.inner.spec()
    }
    fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        let (_guard, epoch) = self.policy_gate.read();
        if epoch != self.expected_epoch {
            return Err(PolicyRevisionSuperseded.into_error());
        }
        let result = self.inner.embed(texts);
        #[cfg(test)]
        if result.is_ok()
            && let Some(counter) = &self.calls
        {
            counter.fetch_add(texts.len(), Ordering::Relaxed);
        }
        result
    }
}

/// Snapshot of bounded repair discovery counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryStats {
    pub raw_scanned_total: u64,
    pub probes_total: u64,
    pub last_turn_raw_scanned: u64,
    pub last_turn_probes: u64,
    pub max_turn_raw_scanned: u64,
    pub max_turn_probes: u64,
    pub peak_reconcile_states: usize,
    pub reconcile_states: usize,
}

impl DiscoveryStats {
    pub(super) fn record_turn(&mut self, raw_scanned: usize, probes: usize) {
        let (raw, probes) = (raw_scanned as u64, probes as u64);
        self.raw_scanned_total = self.raw_scanned_total.saturating_add(raw);
        self.probes_total = self.probes_total.saturating_add(probes);
        self.last_turn_raw_scanned = raw;
        self.last_turn_probes = probes;
        self.max_turn_raw_scanned = self.max_turn_raw_scanned.max(raw);
        self.max_turn_probes = self.max_turn_probes.max(probes);
    }
}

pub(super) struct QueuedAutoRagItem {
    pub(super) event: AutoRagObjectEvent,
    pub(super) dataset_hint: Option<DatasetId>,
    pub(super) traversal: Option<super::event_queue::PolicyTraversal>,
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
    routed_target: ArcSwapOption<WeakRouterTableTarget>,
    pub(super) enrolled: bool,
    pub(super) providers: ArcSwap<contracts::table::PlatformTableClient>,
    #[cfg(test)]
    pub(super) calls: ArcSwapOption<AtomicUsize>,
    pub(crate) secrets: ArcSwapOption<crate::table_runtime::EmbeddingSecrets>,
    pub(super) tokio_handle: ArcSwapOption<tokio::runtime::Handle>,
    pub(super) process_lock: Mutex<()>,
    pub(super) repair_scheduler: Mutex<super::reconcile::RepairScheduler>,
    pub(super) policy_gate: Arc<PolicyGate>,
    backfill_concurrency: AtomicUsize,
    reconcile_interval_ms: AtomicU64,
    pub(super) enqueued_total: AtomicU64,
    pub(super) dropped_full_total: AtomicU64,
    pub(super) processed_events_total: AtomicU64,
    pub(super) failed_events_total: AtomicU64,
}

impl AutoRagRuntime {
    pub fn new(engine: TableEngine, queue_capacity: usize) -> Self {
        Self {
            providers: ArcSwap::from_pointee(contracts::table::PlatformTableClient::from_unified(
                Arc::new(engine.clone()),
            )),
            engine,
            queue_capacity: queue_capacity.max(1),
            queue: Mutex::new(VecDeque::new()),
            wake_signal: ShutdownSignal::new(),
            reader: ArcSwapOption::empty(),
            branch_reader: ArcSwapOption::empty(),
            routed_target: ArcSwapOption::empty(),
            enrolled: false,
            #[cfg(test)]
            calls: ArcSwapOption::empty(),
            secrets: ArcSwapOption::empty(),
            tokio_handle: ArcSwapOption::empty(),
            process_lock: Mutex::new(()),
            repair_scheduler: Mutex::new(super::reconcile::RepairScheduler::default()),
            policy_gate: Arc::new(PolicyGate::new()),
            backfill_concurrency: AtomicUsize::new(DEFAULT_BACKFILL_CONCURRENCY),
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

    pub(super) fn attach_routed_target(&self, target: &Arc<WeakRouterTableTarget>) {
        if self.routed_target.load().is_none() {
            self.routed_target.store(Some(Arc::clone(target)));
        }
    }

    pub(super) fn catalog_port(&self) -> AutoRagCatalog<'_> {
        match self.routed_target.load_full() {
            Some(target) => AutoRagCatalog::Routed(target.router().ok()),
            None => AutoRagCatalog::Local(&self.engine),
        }
    }

    pub(crate) fn with_enrollment(mut self, enrolled: bool) -> Self {
        self.enrolled = enrolled;
        self
    }

    pub fn set_backfill_concurrency(&self, concurrency: usize) {
        self.backfill_concurrency
            .store(concurrency.max(1), Ordering::Relaxed);
    }

    pub(super) fn backfill_concurrency(&self) -> usize {
        self.backfill_concurrency.load(Ordering::Relaxed)
    }

    pub(super) fn generation_activation_time(&self) -> u64 {
        model::time::now_ms()
    }

    pub fn set_reconcile_interval_ms(&self, interval_ms: u64) {
        self.reconcile_interval_ms
            .store(interval_ms, Ordering::Relaxed);
    }

    pub(super) fn reconcile_interval_ms(&self) -> u64 {
        self.reconcile_interval_ms.load(Ordering::Relaxed)
    }

    pub fn discovery_stats(&self) -> DiscoveryStats {
        let sched = self.repair_scheduler.lock();
        DiscoveryStats {
            reconcile_states: sched.reconciles.len(),
            ..sched.stats
        }
    }

    /// Monotonic epoch bumped on every policy upsert or delete on this runtime.
    pub fn policy_epoch(&self) -> u64 {
        self.policy_gate.epoch()
    }

    pub fn attach_tokio_handle(&self, handle: tokio::runtime::Handle) {
        self.tokio_handle.store(Some(Arc::new(handle)));
    }

    pub fn detach_runtime_handles(&self) {
        self.reader.store(None);
        self.routed_target.store(None);

        self.tokio_handle.store(None);
        self.secrets.store(None);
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
        match self.routed_target.load_full() {
            Some(target) => worker.with_table_target(target as Arc<dyn AutoRagTableTarget>),
            None => worker,
        }
    }

    pub(super) fn zero_egress_worker(&self) -> AutoRagWorker {
        self.attach_target_to_worker(AutoRagWorker::zero_egress(self.engine.clone()))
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
        let Some(id) = &policy.provider_id else {
            return self.zero_egress_worker().bind_bucket(&policy.source_bucket);
        };
        let spec = self.provider(self.provider_account(policy)?, id)?;
        if policy.provider_dims != Some(spec.dims) {
            return Err(Error::conflict("provider dimensions changed"));
        }
        let inner = self.resolve_embedder(spec, Some(policy), None)?;
        let embedder = Arc::new(PolicyFencedEmbedder {
            inner,
            policy_gate: Arc::clone(&self.policy_gate),
            expected_epoch,
            #[cfg(test)]
            calls: self.calls.load_full(),
        });
        self.attach_target_to_worker(AutoRagWorker::new(self.engine.clone(), embedder))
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
    /// across updates.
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
        caller: Option<(String, Option<PolicyBinding>, Option<String>)>,
    ) -> Result<PolicyBinding> {
        let mut epoch_guard = self.policy_gate.write();
        let prev = self.get_policy(&policy.policy_id)?;
        if matches!(precondition, UpsertPrecondition::MustExist) && prev.is_none() {
            return Err(Error::Conflict(
                "policy was deleted concurrently; retry".into(),
            ));
        }
        let mut next = policy.clone();
        let etag = self.bind_provider(&mut next, caller.is_some())?;
        if let Some((_, _, expected)) = &caller
            && &etag != expected
        {
            return Err(Error::conflict(
                "embedding provider changed since authorization",
            ));
        }
        let binding = match (caller, prev.as_ref()) {
            (Some((name, expected, _)), current) => {
                PolicyBinding::successor(current, name, expected)?
            }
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
        self.zero_egress_worker()
            .replace_policy(&next, prev.as_ref())?;
        self.policy_gate.bump(&mut epoch_guard);
        Ok(binding)
    }

    /// Ensure `policy.target_table` exists in `TableEngine` with `table_id`.
    pub fn ensure_table(
        &self,
        table_id: TableId,
        policy: &AutoRagPolicy,
        owner_namespace: &str,
    ) -> Result<TableSchema> {
        let schema = ensure_rag_table(
            &self.engine,
            table_id,
            policy,
            owner_namespace,
            self.provider_version(policy)?,
        )?;
        Ok((*schema).clone())
    }

    pub fn get_policy(&self, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
        self.zero_egress_worker().get_policy(policy_id)
    }

    pub fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        self.zero_egress_worker().list_policies()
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
        let current = self.get_policy(policy_id)?.ok_or(Error::NotFound)?;
        self.check_binding(&current)?;
        if let Some(binding) = expected {
            binding.check(&current)?;
        }
        self.zero_egress_worker()
            .delete_observed(policy_id, Some(&current))?;
        self.policy_gate.bump(&mut epoch_guard);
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
    pub fn replay_dlq(
        &self,
        policy_id: Option<&str>,
        limit: usize,
    ) -> Result<AutoRagDlqReplayReport> {
        match policy_id {
            Some(pid) => self.replay_checked(pid, None, limit, None),
            None => {
                if limit == 0 {
                    return Err(Error::InvalidArgument(
                        "replay_dlq limit must be >= 1".into(),
                    ));
                }
                let _guard = self.process_lock.lock();
                io::with_class(io::Class::Background, || {
                    self.replay_all_dlq_policies(limit)
                })
            }
        }
    }

    pub(super) fn replay_checked(
        &self,
        policy_id: &str,
        entry_id: Option<&str>,
        limit: usize,
        expected: Option<&PolicyBinding>,
    ) -> Result<AutoRagDlqReplayReport> {
        if limit == 0 {
            return Err(Error::InvalidArgument(
                "replay_dlq limit must be >= 1".into(),
            ));
        }
        let _guard = self.process_lock.lock();
        io::with_class(io::Class::Background, || {
            let expected_epoch = self.policy_gate.read().1;
            let policy = self.get_policy(policy_id)?.ok_or(Error::NotFound)?;
            let worker = self.worker_for_policy(&policy, expected_epoch)?;
            if let Some(binding) = expected {
                binding.check(&policy)?;
            }
            worker.replay_checked(Some(policy_id), entry_id, limit, policy.binding.as_ref())
        })
    }

    fn replay_all_dlq_policies(&self, limit: usize) -> Result<AutoRagDlqReplayReport> {
        let selector = self.zero_egress_worker();
        let mut after_policy = None;
        let mut total = AutoRagDlqReplayReport::default();
        while total.attempted < limit {
            let Some(policy_id) = selector.next_dlq_policy(after_policy.as_deref())? else {
                break;
            };
            let expected_epoch = self.policy_gate.read().1;
            let worker = match self.get_policy(&policy_id)? {
                Some(policy) => self.worker_for_policy(&policy, expected_epoch)?,
                None => self.zero_egress_worker(),
            };
            let part = worker.replay_dlq(Some(&policy_id), limit - total.attempted)?;
            total.attempted += part.attempted;
            total.recovered += part.recovered;
            total.still_failing += part.still_failing;
            total.replayed_ids.extend(part.replayed_ids);
            after_policy = Some(policy_id);
        }
        Ok(total)
    }
}
