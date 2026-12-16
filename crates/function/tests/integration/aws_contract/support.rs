//! Canonical `PlatformFunctionMetadataStore` + `ObjectCodeBundleStore` HTTP harness for AWS Lambda
//! contract tests, adding only deterministic fault injection hooks.
#![allow(clippy::expect_used)]

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    ObjectService,
    table::PlatformTableClient,
    test_support::{MemObjects, MemSlab, MemTable},
};
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{LambdaHttpRequest, LambdaHttpResponse, dispatch},
    esm::record::{EventSourceMappingRecord, LeasedEventSourceMapping},
    history::{
        GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
    },
    invocations::InvocationRecordStore,
    ports::{
        AsyncInvocationDelivery, AsyncInvocationQueue, CleanupIntent, CodeBundleStore,
        EsmLeaseRequest, EsmListQuery, EventSourceMappingStore, FunctionMetadataStore,
        FunctionPolicyStore, FunctionRuntime, InvocationOutcome, InvocationRequest, Page,
        RuntimePolicyConfig, StoredBundleMeta,
    },
    record::{
        AliasRecord, AsyncInvocationEnvelope, CodeUpdate, ConfigurationUpdate,
        EventInvokeConfigRecord, FunctionPolicyRecord, FunctionRecord, FunctionVersionRecord,
        InvocationRecord, VersionPublish, VersionRef,
    },
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use model::DatasetId;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub const REGION: &str = "us-east-1";
pub const NS: &str = "acme";
pub const ROLE: &str = "arn:aws:iam::acme:role/lambda-exec";
pub const FUNCTIONS: &str = "/2015-03-31/functions";

#[derive(Default)]
pub struct FaultState {
    /// Number of upcoming function commits that lose a race to a concurrent configuration change.
    pub lose_races: usize,
    /// Commit the next code update, then report an ambiguous failure.
    pub ambiguous_code_commit: bool,
    pub pause_after_commit: Option<Arc<TestPause>>,
}

/// Thin deterministic fault wrapper over the real `PlatformFunctionMetadataStore`.
#[derive(Clone)]
pub struct FaultingMetadata {
    inner: PlatformFunctionMetadataStore,
    pub table: Arc<MemTable>,
    pub faults: Arc<Mutex<FaultState>>,
}

impl Default for FaultingMetadata {
    fn default() -> Self {
        let table = Arc::new(MemTable::new());
        let inner =
            PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table.clone()))
                .expect("initialize PlatformFunctionMetadataStore");
        Self {
            inner,
            table,
            faults: Arc::new(Mutex::new(FaultState::default())),
        }
    }
}

impl FaultingMetadata {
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

#[async_trait]
impl InvocationRecordStore for FaultingMetadata {
    async fn insert_missing_invocation(&self, record: InvocationRecord) -> FunctionResult<bool> {
        self.inner.insert_missing_invocation(record).await
    }
    async fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()> {
        self.inner.put_invocation_record(record).await
    }
    async fn list_invocations(
        &self,
        namespace: &str,
        request: ListInvocationsRequest,
    ) -> FunctionResult<ListInvocationsResponse> {
        self.inner.list_invocations(namespace, request).await
    }
    async fn get_invocation(
        &self,
        namespace: &str,
        request: GetInvocationRequest,
    ) -> FunctionResult<InvocationSummary> {
        self.inner.get_invocation(namespace, request).await
    }
}

#[async_trait]
impl EventSourceMappingStore for FaultingMetadata {
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner.create_event_source_mapping(record).await
    }
    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        self.inner.get_event_source_mapping(namespace, uuid).await
    }
    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner
            .update_event_source_mapping(record, expected_revision_id)
            .await
    }
    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner
            .delete_event_source_mapping(namespace, uuid)
            .await
    }
    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>> {
        self.inner.list_event_source_mappings(query).await
    }
    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        self.inner
            .list_enabled_event_source_mappings(marker, max_items)
            .await
    }
    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        self.inner.acquire_or_renew_esm_lease(req).await
    }
    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        self.inner.release_esm_lease(namespace, uuid, owner).await
    }
    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        self.inner
            .update_esm_processing_result(namespace, uuid, result, now_ms)
            .await
    }
}

#[async_trait]
impl FunctionPolicyStore for FaultingMetadata {
    async fn get_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<FunctionPolicyRecord>> {
        self.inner
            .get_function_policy(namespace, function_name, qualifier)
            .await
    }
    async fn put_function_policy(
        &self,
        record: FunctionPolicyRecord,
        expected_revision_id: Option<&str>,
    ) -> FunctionResult<FunctionPolicyRecord> {
        self.inner
            .put_function_policy(record, expected_revision_id)
            .await
    }
    async fn delete_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
        expected_revision_id: &str,
    ) -> FunctionResult<()> {
        self.inner
            .delete_function_policy(namespace, function_name, qualifier, expected_revision_id)
            .await
    }
}

#[async_trait]
impl FunctionMetadataStore for FaultingMetadata {
    async fn create_function(&self, record: FunctionRecord) -> FunctionResult<()> {
        self.inner.create_function(record).await?;
        let pause = self.faults.lock().pause_after_commit.take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
        Ok(())
    }
    async fn get_function(&self, ns: &str, name: &str) -> FunctionResult<Option<FunctionRecord>> {
        self.inner.get_function(ns, name).await
    }
    async fn list_functions(
        &self,
        ns: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionRecord>> {
        self.inner.list_functions(ns, marker, max_items).await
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
    async fn get_version(
        &self,
        ns: &str,
        name: &str,
        version: u64,
    ) -> FunctionResult<Option<FunctionVersionRecord>> {
        self.inner.get_version(ns, name, version).await
    }
    async fn list_versions(
        &self,
        ns: &str,
        name: &str,
        marker: Option<u64>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionVersionRecord>> {
        self.inner.list_versions(ns, name, marker, max_items).await
    }
    async fn create_alias(&self, record: AliasRecord) -> FunctionResult<()> {
        self.inner.create_alias(record).await
    }
    async fn get_alias(
        &self,
        ns: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<Option<AliasRecord>> {
        self.inner.get_alias(ns, function_name, alias).await
    }
    async fn list_aliases(
        &self,
        ns: &str,
        function_name: &str,
        target: Option<VersionRef>,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<AliasRecord>> {
        self.inner
            .list_aliases(ns, function_name, target, marker, max_items)
            .await
    }
    async fn update_alias(&self, record: AliasRecord, expected: &str) -> FunctionResult<()> {
        self.inner.update_alias(record, expected).await
    }
    async fn delete_alias(&self, ns: &str, function_name: &str, alias: &str) -> FunctionResult<()> {
        self.inner.delete_alias(ns, function_name, alias).await
    }
    async fn tag_resource(
        &self,
        ns: &str,
        name: &str,
        tags: BTreeMap<String, String>,
    ) -> FunctionResult<()> {
        self.inner.tag_resource(ns, name, tags).await
    }
    async fn untag_resource(
        &self,
        ns: &str,
        name: &str,
        tag_keys: &[String],
    ) -> FunctionResult<()> {
        self.inner.untag_resource(ns, name, tag_keys).await
    }
    async fn list_tags(&self, ns: &str, name: &str) -> FunctionResult<BTreeMap<String, String>> {
        self.inner.list_tags(ns, name).await
    }
    async fn delete_function(
        &self,
        ns: &str,
        name: &str,
        version: Option<u64>,
    ) -> FunctionResult<CleanupIntent> {
        self.inner.delete_function(ns, name, version).await
    }
    async fn list_pending_cleanups(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<CleanupIntent>> {
        self.inner.list_pending_cleanups(marker, max_items).await
    }
    async fn cleanup_ready(&self, intent: &CleanupIntent) -> FunctionResult<bool> {
        self.inner.cleanup_ready(intent).await
    }
    async fn ack_cleanup(&self, id: &str) -> FunctionResult<()> {
        self.inner.ack_cleanup(id).await
    }
    async fn put_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        self.inner.put_event_invoke_config(record).await
    }
    async fn get_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<EventInvokeConfigRecord>> {
        self.inner
            .get_event_invoke_config(namespace, function_name, qualifier)
            .await
    }
    async fn update_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        self.inner
            .update_event_invoke_config(record, expected_revision_id)
            .await
    }
    async fn delete_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<()> {
        self.inner
            .delete_event_invoke_config(namespace, function_name, qualifier)
            .await
    }
    async fn list_event_invoke_configs(
        &self,
        namespace: &str,
        function_name: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<EventInvokeConfigRecord>> {
        self.inner
            .list_event_invoke_configs(namespace, function_name, marker, max_items)
            .await
    }
}

/// Thin observation wrapper over the real `ObjectCodeBundleStore` backed by `MemObjects`.
#[derive(Clone)]
pub struct ObservedBundles {
    inner: Arc<ObjectCodeBundleStore>,
    pub objects: Arc<MemObjects>,
    pub obs: Arc<BundleObservation>,
}

impl Default for ObservedBundles {
    fn default() -> Self {
        let objects = Arc::new(MemObjects::new());
        let inner = Arc::new(ObjectCodeBundleStore::new(objects.clone(), DatasetId(1), 0));
        Self {
            inner,
            objects,
            obs: Arc::new(BundleObservation::default()),
        }
    }
}

impl ObservedBundles {
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    pub fn keys(&self) -> Vec<String> {
        self.objects
            .list_objects(DatasetId(1), "", None, usize::MAX)
            .expect("list MemObjects")
            .objects
            .into_iter()
            .map(|e| e.key)
            .collect()
    }

    pub fn get_bytes(&self, key: &str) -> Vec<u8> {
        let head = self
            .objects
            .head_object(DatasetId(1), key)
            .expect("head MemObjects");
        let mut buf = Vec::new();
        self.objects
            .get_range(&head, 0, head.size, &mut buf)
            .expect("read MemObjects");
        buf
    }
}

#[derive(Default)]
pub struct BundleObservation {
    pub reads: AtomicUsize,
    pub pause: Mutex<Option<Arc<TestPause>>>,
}

#[derive(Default)]
pub struct TestPause {
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl TestPause {
    async fn wait(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

#[async_trait]
impl CodeBundleStore for ObservedBundles {
    async fn put_bundle(&self, blob_key: &str, bytes: Bytes) -> FunctionResult<StoredBundleMeta> {
        self.inner.put_bundle(blob_key, bytes).await
    }

    async fn get_bundle(&self, blob_key: &str) -> FunctionResult<Bytes> {
        self.obs.reads.fetch_add(1, Ordering::Relaxed);
        let pause = self.obs.pause.lock().take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
        self.inner.get_bundle(blob_key).await
    }

    async fn delete_bundles(&self, blob_keys: &[String]) -> FunctionResult<()> {
        self.inner.delete_bundles(blob_keys).await
    }
}

/// Records invocations and echoes the payload unless an outcome is scripted.
#[derive(Clone, Default)]
pub struct FakeRuntime {
    pub slots: Option<Arc<tokio::sync::Semaphore>>,
    pub calls: Arc<Mutex<Vec<InvocationRequest>>>,
    pub next: Arc<Mutex<Option<FunctionResult<InvocationOutcome>>>>,
    pub invalidated: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait]
impl FunctionRuntime for FakeRuntime {
    type Slot = Option<tokio::sync::OwnedSemaphorePermit>;

    fn acquire_slot(&self) -> FunctionResult<Self::Slot> {
        self.slots
            .clone()
            .map(|slots| {
                slots.try_acquire_owned().map_err(|_| {
                    FunctionError::TooManyRequests("No function isolate is available".into())
                })
            })
            .transpose()
    }

    async fn invoke_with_slot(
        &self,
        _: Self::Slot,
        req: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome> {
        self.calls.lock().push(req.clone());
        self.next.lock().take().unwrap_or(Ok(InvocationOutcome {
            payload: req.payload,
            function_error: None,
            log_tail: None,
            executed_version: req.executed_version,
        }))
    }

    async fn invalidate_credentials(&self, namespace: &str, function_name: &str) {
        self.invalidated
            .lock()
            .push((namespace.to_owned(), function_name.to_owned()));
    }
}

struct RealSqsQueue {
    _dir: tempfile::TempDir,
    _sqs: Arc<sqs::SqsEngine>,
    queue: SqsAsyncInvocationQueue,
}

/// Thin fault wrapper over the real [`SqsAsyncInvocationQueue`] backed by [`sqs::SqsEngine`]
/// and [`MemTable`], initialized lazily per harness with isolated storage and deterministic drop.
#[derive(Clone, Default)]
pub struct FaultingAsyncQueue {
    inner: Arc<tokio::sync::OnceCell<RealSqsQueue>>,
    pub fail_dlq_write: Arc<AtomicBool>,
}

impl FaultingAsyncQueue {
    async fn queue(&self) -> FunctionResult<&SqsAsyncInvocationQueue> {
        let cell = self
            .inner
            .get_or_try_init(|| async {
                let dir = tempfile::tempdir().expect("create aws_contract sqs tempdir");
                let group =
                    volume::device::Group::create_image(dir.path().join("sqs.img"), 16 << 20)
                        .expect("create aws_contract sqs image");
                let store = Arc::new(
                    volume::Store::new(group, volume::Limits::default()).expect("open sqs store"),
                );
                let tables = Arc::new(MemTable::new());
                let sqs = sqs::SqsEngine::open(
                    store,
                    Arc::new(MemSlab::default()),
                    tables.clone(),
                    tables,
                    sqs::SqsConfig::default(),
                );
                let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION).await?;
                Ok::<_, FunctionError>(RealSqsQueue {
                    _dir: dir,
                    _sqs: sqs,
                    queue,
                })
            })
            .await?;
        Ok(&cell.queue)
    }
}

#[async_trait]
impl function::dlq::DeadLetterQueue for FaultingAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        namespace: &str,
        envelope: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        if self.fail_dlq_write.load(Ordering::SeqCst) {
            return Err(FunctionError::Service("injected DLQ write failure".into()));
        }
        self.queue()
            .await?
            .enqueue_dead_letter(namespace, envelope)
            .await
    }

    async fn list_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        page: Option<&str>,
        page_size: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        self.queue()
            .await?
            .list_dead_letters(namespace, function, page, page_size)
            .await
    }

    async fn redrive_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        max_messages: Option<usize>,
        page: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        self.queue()
            .await?
            .redrive_dead_letters(namespace, function, max_messages, page)
            .await
    }
}

#[async_trait]
impl AsyncInvocationQueue for FaultingAsyncQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        self.queue().await?.enqueue(envelope).await
    }

    async fn enqueue_by_id(
        &self,
        envelope: AsyncInvocationEnvelope,
        dedup_id: &str,
    ) -> FunctionResult<()> {
        self.queue().await?.enqueue_by_id(envelope, dedup_id).await
    }

    async fn poll(
        &self,
        max_messages: usize,
        wait_time_secs: u32,
        visibility_timeout_secs: u32,
    ) -> FunctionResult<Vec<AsyncInvocationDelivery>> {
        self.queue()
            .await?
            .poll(max_messages, wait_time_secs, visibility_timeout_secs)
            .await
    }

    async fn ack(&self, receipt_handle: &str) -> FunctionResult<()> {
        self.queue().await?.ack(receipt_handle).await
    }

    async fn nack_with_delay(&self, receipt_handle: &str, delay_secs: u32) -> FunctionResult<()> {
        self.queue()
            .await?
            .nack_with_delay(receipt_handle, delay_secs)
            .await
    }
}

pub struct Harness {
    pub metadata: FaultingMetadata,
    pub bundles: ObservedBundles,
    pub runtime: FakeRuntime,
    pub async_queue: Arc<FaultingAsyncQueue>,
    pub service: Arc<FunctionService<FaultingMetadata, ObservedBundles, FakeRuntime>>,
}

impl Harness {
    pub fn new() -> Self {
        Self::with_policy(RuntimePolicyConfig::default())
    }

    pub fn with_policy(policy: RuntimePolicyConfig) -> Self {
        let metadata = FaultingMetadata::default();
        let bundles = ObservedBundles::default();
        let runtime = FakeRuntime {
            slots: Some(Arc::new(tokio::sync::Semaphore::new(policy.max_isolates))),
            ..FakeRuntime::default()
        };
        let async_queue = Arc::new(FaultingAsyncQueue::default());
        let service = FunctionService::new(
            REGION,
            policy,
            metadata.clone(),
            bundles.clone(),
            runtime.clone(),
            async_queue.clone(),
        )
        .unwrap();
        Self {
            metadata,
            bundles,
            runtime,
            async_queue,
            service: Arc::new(service),
        }
    }

    pub async fn send(&self, req: LambdaHttpRequest) -> LambdaHttpResponse {
        dispatch(&self.service, &req, NS, None, |_| async { Ok(()) }).await
    }

    /// Send a JSON request and return the body, asserting the status.
    pub async fn call(&self, method: Method, uri: &str, body: Value, status: u16) -> Value {
        let response = self.send(request(method, uri, body)).await;
        let text = String::from_utf8_lossy(&response.body).into_owned();
        assert_eq!(response.status.as_u16(), status, "{uri}: {text}");
        assert_eq!(header(&response, "x-amzn-requestid"), Some("req-1"));
        if response.body.is_empty() {
            return Value::Null;
        }
        assert_eq!(header(&response, "content-type"), Some("application/json"));
        serde_json::from_str(&text).unwrap()
    }

    pub async fn get(&self, uri: &str) -> Value {
        self.call(Method::GET, uri, Value::Null, 200).await
    }

    pub async fn create(&self, name: &str) -> Value {
        let body = create_body(name, "v1");
        self.call(Method::POST, FUNCTIONS, body, 201).await
    }

    /// Assert an error's status, `x-amzn-errortype`, and JSON shape, returning its message.
    pub async fn expect_error(&self, req: LambdaHttpRequest, status: u16, code: &str) -> String {
        let uri = req.path.clone();
        assert_error(&self.send(req).await, status, code, &uri)
    }

    pub async fn all_functions(&self) -> Vec<FunctionRecord> {
        self.metadata
            .list_functions(NS, None, 1000)
            .await
            .unwrap()
            .items
    }

    pub async fn all_versions(&self, name: &str) -> Vec<FunctionVersionRecord> {
        self.metadata
            .list_versions(NS, name, None, 1000)
            .await
            .unwrap()
            .items
    }

    /// Assert the stored blobs are exactly those referenced by function and version records, each
    /// owned once and named after its owner.
    pub async fn assert_exact_blob_ownership(&self) {
        let functions = self.all_functions().await;
        let mut owned = Vec::new();
        for f in &functions {
            owned.push(f.code.blob_key.clone());
            for v in self.all_versions(&f.name).await {
                let expected = format!("code/{}/{}/{}", v.namespace, v.name, v.revision_id);
                assert_eq!(v.code.blob_key, expected);
                owned.push(expected);
            }
        }
        owned.sort();
        let mut stored = self.bundles.keys();
        stored.sort();
        assert_eq!(stored, owned);
    }
}

pub fn assert_error(response: &LambdaHttpResponse, status: u16, code: &str, uri: &str) -> String {
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(response.status.as_u16(), status, "{uri}: {body}");
    assert_eq!(header(response, "x-amzn-errortype"), Some(code), "{uri}");
    let request_id = header(response, "x-amzn-requestid").unwrap();
    assert_eq!(request_id, "req-1");
    assert_eq!(body.as_object().unwrap().len(), 2);
    assert_eq!(body["RequestId"], request_id);
    body["message"].as_str().unwrap().to_owned()
}

pub fn header<'a>(response: &'a LambdaHttpResponse, name: &str) -> Option<&'a str> {
    response.headers.get(name).map(|v| v.to_str().unwrap())
}

pub fn raw_request(method: Method, uri: &str, body: impl Into<Bytes>) -> LambdaHttpRequest {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    LambdaHttpRequest {
        request_id: "req-1".into(),
        method,
        path: path.into(),
        query: query.into(),
        headers: HeaderMap::new(),
        body: body.into(),
    }
}

/// Build a request with a JSON body; `Null` sends no body.
pub fn request(method: Method, uri: &str, body: Value) -> LambdaHttpRequest {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    raw_request(method, uri, body)
}

pub fn with_header(
    mut req: LambdaHttpRequest,
    name: &'static str,
    value: &'static str,
) -> LambdaHttpRequest {
    req.headers.insert(
        HeaderName::from_static(name),
        HeaderValue::from_static(value),
    );
    req
}

/// Bytes with a ZIP signature; extraction belongs to the runtime.
pub fn bundle(tag: &str) -> Vec<u8> {
    [b"PK\x03\x04".as_slice(), tag.as_bytes()].concat()
}

pub fn zip(tag: &str) -> String {
    STANDARD.encode(bundle(tag))
}

pub fn sha(tag: &str) -> String {
    STANDARD.encode(model::crypto::sha256(&bundle(tag)))
}

pub fn create_body(name: &str, code: &str) -> Value {
    json!({
        "FunctionName": name,
        "Runtime": "nodejs22.x",
        "Role": ROLE,
        "Handler": "index.handler",
        "Code": { "ZipFile": zip(code) },
    })
}
