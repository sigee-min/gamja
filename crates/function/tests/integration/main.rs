#![forbid(unsafe_code)]

mod aws_contract;
mod esm_integration;
#[allow(clippy::unwrap_used)]
#[path = "../support/esm_tables.rs"]
mod esm_tables;
mod sqs_dlq;
mod store_integration;

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use contracts::{table::PlatformTableClient, test_support::MemTable};
use function::{
    FunctionError, FunctionResult,
    esm::record::{EventSourceMappingRecord, LeasedEventSourceMapping},
    history::{
        GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
    },
    invocations::InvocationRecordStore,
    ports::{
        CleanupIntent, EsmLeaseRequest, EsmListQuery, EventSourceMappingStore,
        FunctionMetadataStore, FunctionPolicyStore, Page,
    },
    record::{
        AliasRecord, CodeUpdate, ConfigurationUpdate, EventInvokeConfigRecord,
        FunctionPolicyRecord, FunctionRecord, FunctionVersionRecord, InvocationRecord,
        VersionPublish, VersionRef,
    },
    store::PlatformFunctionMetadataStore,
};
use parking_lot::Mutex;
use tokio::sync::Notify;

#[derive(Default)]
pub struct TestAsyncQueue(
    pub Option<tokio::sync::mpsc::UnboundedSender<function::record::AsyncInvocationEnvelope>>,
);

pub type NoopAsyncQueue = TestAsyncQueue;

#[async_trait]
impl function::dlq::DeadLetterQueue for TestAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        _: &str,
        _: function::record::AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        Ok(function::dlq::ListDeadLettersResponse {
            dead_letters: Vec::new(),
            next_page: None,
        })
    }

    async fn redrive_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<usize>,
        _: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        Ok(function::dlq::RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(0),
            next_page: None,
        })
    }
}

#[async_trait]
impl function::ports::AsyncInvocationQueue for TestAsyncQueue {
    async fn enqueue(
        &self,
        envelope: function::record::AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        if let Some(deliveries) = &self.0 {
            let _ = deliveries.send(envelope);
        }
        Ok(())
    }

    async fn poll(
        &self,
        _: usize,
        _: u32,
        _: u32,
    ) -> FunctionResult<Vec<function::ports::AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

#[derive(Default)]
pub struct TestPause {
    pub entered: Notify,
    pub release: Notify,
}

impl TestPause {
    pub async fn wait(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

pub struct ChildGuard {
    pub counter: Arc<AtomicUsize>,
    pub on_zero: Option<Arc<Notify>>,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::SeqCst) == 1
            && let Some(notify) = &self.on_zero
        {
            notify.notify_waiters();
        }
    }
}

pub async fn wait_until(notify: &Notify, mut cond: impl FnMut() -> bool, msg: &str) {
    assert!(
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if cond() {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_ok(),
        "{msg}"
    );
}

#[derive(Default)]
pub struct StoreFaults {
    /// Number of upcoming function commits that lose a race to a concurrent configuration change.
    pub lose_races: usize,
    /// Commit the next code update, then report an ambiguous failure.
    pub ambiguous_code_commit: bool,
    pub pause_after_commit: Option<Arc<TestPause>>,
    /// ESM lease renewal failure injected for a specific owner.
    pub fail_renew_for: Option<String>,
    /// Remaining ESM processing-result writes to fail with a transient error.
    pub fail_result_writes_remaining: usize,
    /// Continuously fail ESM processing-result writes while true.
    pub fail_result_writes: bool,
    /// Stall `release_esm_lease` forever for this mapping UUID.
    pub stall_release_uuid: Option<String>,
    /// Stall `update_esm_processing_result` forever while true.
    pub stall_result_writes: bool,
    /// Hold `PROBLEM:` result writes in a detached task until `obs.release_error_write`.
    pub delay_error_write: bool,
    /// Optional oneshot fired when `begin_put_invocation_record` starts.
    pub begin_put_notify: Option<tokio::sync::oneshot::Sender<()>>,
}

#[derive(Default)]
pub struct StoreObs {
    pub list_enabled_calls: AtomicUsize,
    pub list_enabled_seen: Notify,
    pub empty_list_seen: Notify,
    pub last_lease_expires_at_ms: AtomicU64,
    pub lease_renewed: Notify,
    pub release_attempts: AtomicUsize,
    pub result_write_attempts: AtomicUsize,
    pub failed_result_writes: AtomicUsize,
    pub succeeded_result_writes: Mutex<Vec<String>>,
    pub result_write_succeeded: Notify,
    pub stalled_result_write_started: Notify,
    pub stalled_result_write_active: Arc<AtomicUsize>,
    pub stalled_result_write_dropped: Arc<Notify>,
    pub error_write_started: Notify,
    pub release_error_write: Notify,
}

/// Single deterministic fault/observation wrapper over the real `PlatformFunctionMetadataStore`.
#[derive(Clone)]
pub struct FaultingMetadataStore {
    pub inner: PlatformFunctionMetadataStore,
    pub table: Option<Arc<MemTable>>,
    pub faults: Arc<Mutex<StoreFaults>>,
    pub obs: Arc<StoreObs>,
}

impl Default for FaultingMetadataStore {
    #[allow(clippy::expect_used)]
    fn default() -> Self {
        let table = Arc::new(MemTable::new());
        let inner =
            PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table.clone()))
                .expect("initialize PlatformFunctionMetadataStore");
        Self {
            inner,
            table: Some(table),
            faults: Arc::default(),
            obs: Arc::default(),
        }
    }
}

impl FaultingMetadataStore {
    pub fn wrap(inner: PlatformFunctionMetadataStore) -> Self {
        Self {
            inner,
            table: None,
            faults: Arc::default(),
            obs: Arc::default(),
        }
    }

    #[allow(clippy::expect_used)]
    pub fn mem_table(&self) -> &Arc<MemTable> {
        self.table.as_ref().expect("MemTable-backed store")
    }

    fn take_lost_race(&self) -> FunctionResult<()> {
        let mut f = self.faults.lock();
        if f.lose_races > 0 {
            f.lose_races = f.lose_races.saturating_sub(1);
            return Err(FunctionError::PreconditionFailed(
                "concurrent revision conflict".into(),
            ));
        }
        Ok(())
    }
}

macro_rules! delegate_async_impl {
    ($trait:path { delegate { $(fn $name:ident(&self $(, $arg:ident : $ty:ty)* $(,)?) -> $ret:ty;)* } $($extra:item)* }) => {
        #[async_trait]
        impl $trait for FaultingMetadataStore {
            $(
                async fn $name(&self $(, $arg: $ty)*) -> $ret {
                    self.inner.$name($($arg),*).await
                }
            )*
            $($extra)*
        }
    };
}

delegate_async_impl!(InvocationRecordStore {
    delegate {
        fn insert_missing_invocation(&self, record: InvocationRecord) -> FunctionResult<bool>;
        fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()>;
        fn list_invocations(&self, namespace: &str, request: ListInvocationsRequest) -> FunctionResult<ListInvocationsResponse>;
        fn get_invocation(&self, namespace: &str, request: GetInvocationRequest) -> FunctionResult<InvocationSummary>;
    }
    fn begin_put_invocation_record(
        self: Arc<Self>,
        record: InvocationRecord,
    ) -> function::invocations::PendingInvocationWrite {
        let inner = Arc::new(self.inner.clone());
        let began = self.faults.lock().begin_put_notify.take();
        drop(self);
        let pending = inner.begin_put_invocation_record(record);
        if let Some(tx) = began {
            let _ = tx.send(());
        }
        pending
    }
    async fn wait_in_flight(&self) {
        self.inner.wait_in_flight().await;
    }
    fn wait_in_flight_blocking(&self) {
        self.inner.wait_in_flight_blocking();
    }
});

delegate_async_impl!(EventSourceMappingStore {
    delegate {
        fn create_event_source_mapping(&self, record: EventSourceMappingRecord) -> FunctionResult<EventSourceMappingRecord>;
        fn get_event_source_mapping(&self, namespace: &str, uuid: &str) -> FunctionResult<Option<EventSourceMappingRecord>>;
        fn update_event_source_mapping(&self, record: EventSourceMappingRecord, expected_revision_id: &str) -> FunctionResult<EventSourceMappingRecord>;
        fn delete_event_source_mapping(&self, namespace: &str, uuid: &str) -> FunctionResult<EventSourceMappingRecord>;
        fn list_event_source_mappings(&self, query: EsmListQuery<'_>) -> FunctionResult<Page<EventSourceMappingRecord>>;
    }
    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let page = self
            .inner
            .list_enabled_event_source_mappings(marker, max_items)
            .await?;
        self.obs.list_enabled_calls.fetch_add(1, Ordering::SeqCst);
        self.obs.list_enabled_seen.notify_waiters();
        if page.items.is_empty() {
            self.obs.empty_list_seen.notify_waiters();
        }
        Ok(page)
    }
    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        if self.faults.lock().fail_renew_for.as_deref() == Some(req.owner) {
            return Err(FunctionError::Service("injected renew failure".into()));
        }
        let expires_at_ms = req.now_ms.saturating_add(req.ttl_ms);
        let res = self.inner.acquire_or_renew_esm_lease(req).await?;
        if res.is_some() {
            self.obs
                .last_lease_expires_at_ms
                .store(expires_at_ms, Ordering::SeqCst);
            self.obs.lease_renewed.notify_waiters();
        }
        Ok(res)
    }
    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        self.obs.release_attempts.fetch_add(1, Ordering::SeqCst);
        if self.faults.lock().stall_release_uuid.as_deref() == Some(uuid) {
            std::future::pending::<()>().await;
        }
        self.inner.release_esm_lease(namespace, uuid, owner).await
    }
    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        self.obs
            .result_write_attempts
            .fetch_add(1, Ordering::SeqCst);
        let (stall, delay_error, fail_now) = {
            let mut f = self.faults.lock();
            let fail = if f.fail_result_writes_remaining > 0 {
                f.fail_result_writes_remaining -= 1;
                true
            } else {
                f.fail_result_writes
            };
            (f.stall_result_writes, f.delay_error_write, fail)
        };
        if stall {
            self.obs
                .stalled_result_write_active
                .fetch_add(1, Ordering::SeqCst);
            let _guard = ChildGuard {
                counter: Arc::clone(&self.obs.stalled_result_write_active),
                on_zero: Some(Arc::clone(&self.obs.stalled_result_write_dropped)),
            };
            self.obs.stalled_result_write_started.notify_waiters();
            std::future::pending::<()>().await;
        }
        if delay_error && result.starts_with("PROBLEM:") {
            let inner = self.inner.clone();
            let obs = Arc::clone(&self.obs);
            let (ns, id, res) = (namespace.to_owned(), uuid.to_owned(), result.to_owned());
            // Mirror `spawn_blocking`: dropping the caller's future does not cancel the durable commit.
            let handle = tokio::spawn(async move {
                obs.error_write_started.notify_one();
                obs.release_error_write.notified().await;
                let out = inner
                    .update_esm_processing_result(&ns, &id, &res, now_ms)
                    .await;
                if out.is_ok() {
                    obs.succeeded_result_writes.lock().push(res);
                    obs.result_write_succeeded.notify_waiters();
                }
                out
            });
            return handle
                .await
                .map_err(|err| FunctionError::Service(format!("detached write failed: {err}")))?;
        }
        if fail_now {
            self.obs.failed_result_writes.fetch_add(1, Ordering::SeqCst);
            return Err(FunctionError::Service("injected result write error".into()));
        }
        self.inner
            .update_esm_processing_result(namespace, uuid, result, now_ms)
            .await?;
        self.obs
            .succeeded_result_writes
            .lock()
            .push(result.to_owned());
        self.obs.result_write_succeeded.notify_waiters();
        Ok(())
    }
});

delegate_async_impl!(FunctionPolicyStore {
    delegate {
        fn get_function_policy(&self, namespace: &str, function_name: &str, qualifier: &str) -> FunctionResult<Option<FunctionPolicyRecord>>;
        fn put_function_policy(&self, record: FunctionPolicyRecord, expected_revision_id: Option<&str>) -> FunctionResult<FunctionPolicyRecord>;
        fn delete_function_policy(&self, namespace: &str, function_name: &str, qualifier: &str, expected_revision_id: &str) -> FunctionResult<()>;
    }
});

delegate_async_impl!(FunctionMetadataStore {
    delegate {
        fn get_function(&self, ns: &str, name: &str) -> FunctionResult<Option<FunctionRecord>>;
        fn list_functions(&self, ns: &str, marker: Option<&str>, max_items: usize) -> FunctionResult<Page<FunctionRecord>>;
        fn get_version(&self, ns: &str, name: &str, version: u64) -> FunctionResult<Option<FunctionVersionRecord>>;
        fn list_versions(&self, ns: &str, name: &str, marker: Option<u64>, max_items: usize) -> FunctionResult<Page<FunctionVersionRecord>>;
        fn create_alias(&self, record: AliasRecord) -> FunctionResult<()>;
        fn get_alias(&self, ns: &str, function_name: &str, alias: &str) -> FunctionResult<Option<AliasRecord>>;
        fn list_aliases(&self, ns: &str, function_name: &str, target: Option<VersionRef>, marker: Option<&str>, max_items: usize) -> FunctionResult<Page<AliasRecord>>;
        fn update_alias(&self, record: AliasRecord, expected: &str) -> FunctionResult<()>;
        fn delete_alias(&self, ns: &str, function_name: &str, alias: &str) -> FunctionResult<()>;
        fn tag_resource(&self, ns: &str, name: &str, tags: BTreeMap<String, String>) -> FunctionResult<()>;
        fn untag_resource(&self, ns: &str, name: &str, tag_keys: &[String]) -> FunctionResult<()>;
        fn list_tags(&self, ns: &str, name: &str) -> FunctionResult<BTreeMap<String, String>>;
        fn delete_function(&self, ns: &str, name: &str, version: Option<u64>) -> FunctionResult<CleanupIntent>;
        fn list_pending_cleanups(&self, marker: Option<&str>, max_items: usize) -> FunctionResult<Page<CleanupIntent>>;
        fn cleanup_ready(&self, intent: &CleanupIntent) -> FunctionResult<bool>;
        fn ack_cleanup(&self, id: &str) -> FunctionResult<()>;
        fn put_event_invoke_config(&self, record: EventInvokeConfigRecord) -> FunctionResult<EventInvokeConfigRecord>;
        fn get_event_invoke_config(&self, namespace: &str, function_name: &str, qualifier: &str) -> FunctionResult<Option<EventInvokeConfigRecord>>;
        fn update_event_invoke_config(&self, record: EventInvokeConfigRecord, expected_revision_id: &str) -> FunctionResult<EventInvokeConfigRecord>;
        fn delete_event_invoke_config(&self, namespace: &str, function_name: &str, qualifier: &str) -> FunctionResult<()>;
        fn list_event_invoke_configs(&self, namespace: &str, function_name: &str, marker: Option<&str>, max_items: usize) -> FunctionResult<Page<EventInvokeConfigRecord>>;
    }
    async fn create_function(&self, record: FunctionRecord) -> FunctionResult<()> {
        self.inner.create_function(record).await?;
        let pause = self.faults.lock().pause_after_commit.take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
        Ok(())
    }
    async fn update_function_code(
        &self,
        ns: &str,
        name: &str,
        update: CodeUpdate,
        expected: &str,
    ) -> FunctionResult<FunctionRecord> {
        self.take_lost_race()?;
        let record = self
            .inner
            .update_function_code(ns, name, update, expected)
            .await?;
        let (ambiguous, pause) = {
            let mut f = self.faults.lock();
            (
                std::mem::take(&mut f.ambiguous_code_commit),
                f.pause_after_commit.take(),
            )
        };
        if ambiguous {
            return Err(FunctionError::Service(
                "connection reset after commit".into(),
            ));
        }
        if let Some(pause) = pause {
            pause.wait().await;
        }
        Ok(record)
    }
    async fn update_function_configuration(
        &self,
        ns: &str,
        name: &str,
        update: ConfigurationUpdate,
        expected: &str,
    ) -> FunctionResult<FunctionRecord> {
        self.take_lost_race()?;
        self.inner
            .update_function_configuration(ns, name, update, expected)
            .await
    }
    async fn publish_version(
        &self,
        ns: &str,
        name: &str,
        publish: VersionPublish,
        expected: &str,
    ) -> FunctionResult<FunctionVersionRecord> {
        self.take_lost_race()?;
        self.inner
            .publish_version(ns, name, publish, expected)
            .await
    }
});
