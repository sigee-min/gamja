//! Canonical `PlatformFunctionMetadataStore` + `ObjectCodeBundleStore` HTTP harness for AWS Lambda
//! contract tests, adding only deterministic fault injection hooks.
#![allow(clippy::expect_used)]

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    ObjectService,
    test_support::{MemObjects, MemSlab, MemTable},
};
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{LambdaHttpRequest, LambdaHttpResponse, dispatch},
    ports::{
        AsyncInvocationDelivery, AsyncInvocationQueue, CodeBundleStore, FunctionMetadataStore,
        FunctionRuntime, InvocationOutcome, InvocationRequest, RuntimePolicyConfig,
        StoredBundleMeta,
    },
    record::{AsyncInvocationEnvelope, FunctionRecord, FunctionVersionRecord},
    store::{ObjectCodeBundleStore, SqsAsyncInvocationQueue},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use model::DatasetId;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

pub use crate::{FaultingMetadataStore as FaultingMetadata, TestPause};

pub const REGION: &str = "us-east-1";
pub const NS: &str = "acme";
pub const ROLE: &str = "arn:aws:iam::acme:role/lambda-exec";
pub const FUNCTIONS: &str = "/2015-03-31/functions";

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

macro_rules! delegate_queue {
    ($trait:path { delegate { $(fn $name:ident(&self $(, $arg:ident : $ty:ty)* $(,)?) -> $ret:ty;)* } $($extra:item)* }) => {
        #[async_trait]
        impl $trait for FaultingAsyncQueue {
            $(
                async fn $name(&self $(, $arg: $ty)*) -> $ret {
                    self.queue().await?.$name($($arg),*).await
                }
            )*
            $($extra)*
        }
    };
}

delegate_queue!(function::dlq::DeadLetterQueue {
    delegate {
        fn list_dead_letters(&self, namespace: &str, function: Option<&str>, page: Option<&str>, page_size: usize) -> FunctionResult<function::dlq::ListDeadLettersResponse>;
        fn redrive_dead_letters(&self, namespace: &str, function: Option<&str>, max_messages: Option<usize>, page: Option<&str>) -> FunctionResult<function::dlq::RedriveDeadLettersResponse>;
    }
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
});

delegate_queue!(AsyncInvocationQueue {
    delegate {
        fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()>;
        fn enqueue_by_id(&self, envelope: AsyncInvocationEnvelope, dedup_id: &str) -> FunctionResult<()>;
        fn poll(&self, max_messages: usize, wait_time_secs: u32, visibility_timeout_secs: u32) -> FunctionResult<Vec<AsyncInvocationDelivery>>;
        fn ack(&self, receipt_handle: &str) -> FunctionResult<()>;
        fn nack_with_delay(&self, receipt_handle: &str, delay_secs: u32) -> FunctionResult<()>;
    }
});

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
        Self::with_service(policy, |svc| svc)
    }

    pub fn with_service(
        policy: RuntimePolicyConfig,
        configure: impl FnOnce(
            FunctionService<FaultingMetadata, ObservedBundles, FakeRuntime>,
        )
            -> FunctionService<FaultingMetadata, ObservedBundles, FakeRuntime>,
    ) -> Self {
        let metadata = FaultingMetadata::default();
        let bundles = ObservedBundles::default();
        let runtime = FakeRuntime {
            slots: Some(Arc::new(tokio::sync::Semaphore::new(policy.max_isolates))),
            ..FakeRuntime::default()
        };
        let async_queue = Arc::new(FaultingAsyncQueue::default());
        let service = configure(
            FunctionService::new(
                REGION,
                policy,
                metadata.clone(),
                bundles.clone(),
                runtime.clone(),
                async_queue.clone(),
            )
            .unwrap(),
        );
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

    pub async fn post(&self, uri: &str, body: Value, status: u16) -> Value {
        self.call(Method::POST, uri, body, status).await
    }

    pub async fn put(&self, uri: &str, body: Value, status: u16) -> Value {
        self.call(Method::PUT, uri, body, status).await
    }

    pub async fn delete(&self, uri: &str, status: u16) -> Value {
        self.call(Method::DELETE, uri, Value::Null, status).await
    }

    pub async fn create(&self, name: &str) -> Value {
        self.post(FUNCTIONS, create_body(name, "v1"), 201).await
    }

    /// Assert an error's status, `x-amzn-errortype`, and JSON shape, returning its message.
    pub async fn expect_error(&self, req: LambdaHttpRequest, status: u16, code: &str) -> String {
        let uri = req.path.clone();
        assert_error(&self.send(req).await, status, code, &uri)
    }

    pub async fn err(&self, method: Method, uri: &str, body: Value, status: u16) -> String {
        let code = match status {
            400 => "InvalidParameterValueException",
            404 => "ResourceNotFoundException",
            409 => "ResourceConflictException",
            412 => "PreconditionFailedException",
            413 => "RequestTooLargeException",
            429 => "TooManyRequestsException",
            500 => "ServiceException",
            other => panic!("unmapped AWS error status {other}"),
        };
        self.expect_error(request(method, uri, body), status, code)
            .await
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
    value: &str,
) -> LambdaHttpRequest {
    req.headers.insert(
        HeaderName::from_static(name),
        HeaderValue::from_str(value).unwrap(),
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
