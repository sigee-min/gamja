pub use crate::base_support::{
    EVENT_INVOKE_FUNCTIONS, FUNCTIONS, FixedClock, PassRole, REGION, ROLE, UNTRUSTED_ROLE,
    assert_status, json_body, zip, zip_bytes,
};

use crate::base_support::{Fixture as BaseFixture, FixtureHooks, PASSWORD};
use auth::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertResourcePolicyInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    static_key::{CreateStaticKeyRequest, StaticKeyCreated},
};
use bytes::Bytes;
use contracts::{
    ObjectService, QuarantineSet,
    authz::LAMBDA_SERVICE_PRINCIPAL,
    headers::amz,
    sqs::{CreateQueueReq, ExecutionAdmission, SqsPort},
    table::PlatformTableClient,
    test_support::{MemObjects, MemSlab, MemTable},
};
use function::{
    FunctionError, FunctionResult,
    dlq::{DeadLetterQueue, ListDeadLettersResponse, RedriveDeadLettersResponse},
    ports::{AsyncInvocationDelivery, AsyncInvocationQueue},
    record::AsyncInvocationEnvelope,
    store::SqsAsyncInvocationQueue,
};
use gamja_gateway::s3::shield_auth::GatewayCredentialProvider;
use gamja_gateway::sqs::{
    auth_sigv4::SigV4Verifier,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits},
};
use gateway_kit::{
    PlaneIsolationLimits,
    http::{
        ClusterTlsSlot, HttpServerConfig, PeerRole, serve_api_http, test_support::ClusterTestPki,
        verified_peer,
    },
    plane::PlaneIsolation,
    security::SecuritySyncTracker,
};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PutOutcome, Result};
use s3::{
    GeneratedDataKey, HttpMiddleware, MiddlewareDecision, MiddlewareError, PersistentState,
    RequestMeta, SseKmsPort,
};
use serde_json::{Value, json};
use sqs::{SqsConfig, SqsEngine};
use std::{
    collections::{BTreeMap, HashMap},
    io::{Read, Write},
    net::SocketAddr,
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Notify, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};
use transport::http_client::HttpRequest;
use volume::Store;
use zeroize::Zeroizing;

pub const ALLOWED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:000000000000:allowed-dest";
pub const DENIED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:000000000000:denied-dest";
pub const DELETED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:000000000000:deleted-dest";
const DENIED_KMS_KEY_ID: &str = "arn:gamja:kms:us-east-1:root:key/denied";
const DEFAULT_KMS_KEY_ID: &str = "arn:gamja:kms:us-east-1:root:key/default";

const PREPOPULATED_BUCKETS: &[(&str, u64)] = &[
    ("allowed-bucket", 1),
    ("denied-bucket", 2),
    ("deploy-bucket", 3),
    ("team-a-bucket", 4),
    ("team-b-bucket", 5),
    ("root-bucket", 6),
    ("unowned-bucket", 7),
];

struct SqsServer {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl Drop for SqsServer {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

struct S3Server {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Drop for S3Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.task.abort();
    }
}

/// Deterministic KMS port for real `s3::Gateway` SSE-KMS envelope encryption/decryption.
struct TestKmsPort;

#[async_trait::async_trait]
impl SseKmsPort for TestKmsPort {
    async fn generate_data_key(
        &self,
        key_id: Option<&str>,
        _context: &BTreeMap<String, String>,
    ) -> Result<GeneratedDataKey> {
        let dek = [0x42u8; 32];
        let mut blob = dek.to_vec();
        blob.reverse();
        Ok(GeneratedDataKey {
            key_id: key_id.unwrap_or(DEFAULT_KMS_KEY_ID).to_owned(),
            plaintext: Zeroizing::new(dek.to_vec()),
            ciphertext_blob: blob,
        })
    }

    async fn decrypt(
        &self,
        key_id: Option<&str>,
        ciphertext_blob: &[u8],
        _context: &BTreeMap<String, String>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if key_id == Some(DENIED_KMS_KEY_ID) {
            return Err(Error::Unauthorized);
        }
        let mut out = ciphertext_blob.to_vec();
        out.reverse();
        Ok(Zeroizing::new(out))
    }
}

/// Blocking key gate used inside `s3::Gateway`'s blocking storage worker to hold specific
/// S3 object reads deterministically without timing sleeps.
pub struct S3KeyGate {
    keys: Vec<String>,
    expected: usize,
    arrived: AtomicUsize,
    ready: Notify,
    released: (parking_lot::Mutex<bool>, parking_lot::Condvar),
}

impl S3KeyGate {
    pub fn new(keys: &[&str], expected: usize) -> Arc<Self> {
        Arc::new(Self {
            keys: keys.iter().map(|s| (*s).to_owned()).collect(),
            expected,
            arrived: AtomicUsize::new(0),
            ready: Notify::new(),
            released: (parking_lot::Mutex::new(false), parking_lot::Condvar::new()),
        })
    }

    pub async fn wait_ready(&self, limit: Duration) {
        let notified = self.ready.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.arrived.load(Ordering::SeqCst) >= self.expected {
            return;
        }
        timeout(limit, notified).await.unwrap_or_else(|_| {
            panic!(
                "timed out waiting for gated S3 object request (arrived={}/{}, keys={:?})",
                self.arrived.load(Ordering::SeqCst),
                self.expected,
                self.keys
            )
        });
    }

    pub fn release(&self) {
        let (lock, cvar) = &self.released;
        let mut open = lock.lock();
        *open = true;
        cvar.notify_all();
    }

    fn maybe_block(&self, key: &str) {
        if !self.keys.iter().any(|k| k == key) {
            return;
        }
        if self.arrived.fetch_add(1, Ordering::SeqCst) + 1 >= self.expected {
            self.ready.notify_waiters();
        }
        let (lock, cvar) = &self.released;
        let mut open = lock.lock();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !*open {
            if cvar.wait_until(&mut open, deadline).timed_out() {
                break;
            }
        }
    }
}

impl Drop for S3KeyGate {
    fn drop(&mut self) {
        self.release();
    }
}

struct GatedObjects {
    inner: Arc<MemObjects>,
    gate: Arc<parking_lot::Mutex<Option<Arc<S3KeyGate>>>>,
}

impl ObjectService for GatedObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let gate = self.gate.lock().clone();
        if let Some(gate) = gate {
            gate.maybe_block(key);
        }
        self.inner.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<PutOutcome> {
        self.inner
            .put_object(dataset, key, input, condition, application_metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.inner.get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.inner.delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, destination)
    }
}

struct TestBucketDirectory {
    buckets: parking_lot::RwLock<BTreeMap<String, (DatasetId, Option<String>)>>,
}

impl TestBucketDirectory {
    fn new(buckets: &[(&str, u64)]) -> Arc<Self> {
        Arc::new(Self {
            buckets: parking_lot::RwLock::new(
                buckets
                    .iter()
                    .map(|&(name, id)| (name.to_owned(), (DatasetId(id), None)))
                    .collect(),
            ),
        })
    }

    fn dataset_id(&self, bucket: &str) -> u64 {
        self.buckets
            .read()
            .get(bucket)
            .map(|(ds, _)| ds.0)
            .unwrap_or(99)
    }

    fn set_creation_token(&self, bucket: &str, token: Option<String>) {
        if let Some((_, slot)) = self.buckets.write().get_mut(bucket) {
            *slot = token;
        }
    }
}

impl contracts::containers::Directory for TestBucketDirectory {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> Result<Vec<contracts::containers::Container>> {
        if kind != contracts::containers::Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(self
            .buckets
            .read()
            .iter()
            .map(|(name, (ds, token))| contracts::containers::Container {
                kind: contracts::containers::Kind::Bucket,
                id: name.clone(),
                name: name.clone(),
                dataset: ds.0,
                revision: 1,
                slot: 0,
                read_only: false,
                creation_token: token.clone(),
            })
            .collect())
    }

    fn create(
        &self,
        _req: contracts::containers::Create,
    ) -> Result<contracts::containers::Container> {
        Err(Error::InvalidArgument("create unsupported".into()))
    }

    fn delete(&self, _kind: contracts::containers::Kind, _id: &str, _revision: u64) -> Result<()> {
        Err(Error::InvalidArgument("delete unsupported".into()))
    }

    fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

struct S3GetCounterMiddleware(Arc<AtomicUsize>);

impl HttpMiddleware for S3GetCounterMiddleware {
    fn on_request(
        &self,
        req: &RequestMeta<'_>,
    ) -> std::result::Result<MiddlewareDecision, MiddlewareError> {
        if req.method() == "GET" {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        Ok(MiddlewareDecision::passthrough())
    }
}

/// Thin fault/observation wrapper over real [`SqsAsyncInvocationQueue`] (backed by real
/// [`SqsEngine`]) for deterministic lost-claim / lost-ack injection and event-driven waits.
pub struct ObservedAsyncQueue {
    inner: Arc<SqsAsyncInvocationQueue>,
    pub nacks: AtomicUsize,
    pub lose_claim: AtomicBool,
    pub lose_ack: AtomicBool,
    pub acked: Notify,
    pub nacked: Notify,
    pub dlq_enqueued: Notify,
    pub acknowledged: parking_lot::Mutex<Vec<Option<ExecutionAdmission>>>,
    pub attempts: parking_lot::Mutex<Vec<u32>>,
    receipt_to_msg: parking_lot::Mutex<HashMap<String, String>>,
    admissions: parking_lot::Mutex<HashMap<String, ExecutionAdmission>>,
}

impl ObservedAsyncQueue {
    fn new(inner: Arc<SqsAsyncInvocationQueue>) -> Self {
        Self {
            inner,
            nacks: AtomicUsize::new(0),
            lose_claim: AtomicBool::new(false),
            lose_ack: AtomicBool::new(false),
            acked: Notify::new(),
            nacked: Notify::new(),
            dlq_enqueued: Notify::new(),
            acknowledged: parking_lot::Mutex::new(Vec::new()),
            attempts: parking_lot::Mutex::new(Vec::new()),
            receipt_to_msg: parking_lot::Mutex::new(HashMap::new()),
            admissions: parking_lot::Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait::async_trait]
impl DeadLetterQueue for ObservedAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        namespace: &str,
        envelope: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        let res = self.inner.enqueue_dead_letter(namespace, envelope).await;
        if res.is_ok() {
            self.dlq_enqueued.notify_waiters();
        }
        res
    }

    async fn list_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        page: Option<&str>,
        page_size: usize,
    ) -> FunctionResult<ListDeadLettersResponse> {
        self.inner
            .list_dead_letters(namespace, function, page, page_size)
            .await
    }

    async fn redrive_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        max_messages: Option<usize>,
        page: Option<&str>,
    ) -> FunctionResult<RedriveDeadLettersResponse> {
        self.inner
            .redrive_dead_letters(namespace, function, max_messages, page)
            .await
    }
}

#[async_trait::async_trait]
impl AsyncInvocationQueue for ObservedAsyncQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        self.inner.enqueue(envelope).await
    }

    async fn enqueue_by_id(
        &self,
        envelope: AsyncInvocationEnvelope,
        dedup_id: &str,
    ) -> FunctionResult<()> {
        self.inner.enqueue_by_id(envelope, dedup_id).await
    }

    async fn poll(
        &self,
        max_messages: usize,
        wait_time_secs: u32,
        visibility_timeout_secs: u32,
    ) -> FunctionResult<Vec<AsyncInvocationDelivery>> {
        let deliveries = self
            .inner
            .poll(max_messages, wait_time_secs, visibility_timeout_secs)
            .await?;
        let mut map = self.receipt_to_msg.lock();
        for d in &deliveries {
            map.insert(d.receipt_handle.clone(), d.message_id.clone());
        }
        Ok(deliveries)
    }

    async fn claim_execution(
        &self,
        delivery: &AsyncInvocationDelivery,
        expires_at_ms: u64,
        max_attempts: u32,
        visibility_timeout: u32,
    ) -> FunctionResult<ExecutionAdmission> {
        let admission = self
            .inner
            .claim_execution(delivery, expires_at_ms, max_attempts, visibility_timeout)
            .await?;
        self.admissions
            .lock()
            .insert(delivery.message_id.clone(), admission);
        self.attempts.lock().push(admission.ordinal);
        if self.lose_claim.swap(false, Ordering::SeqCst) {
            let _ = self
                .inner
                .nack_with_delay(&delivery.receipt_handle, 0)
                .await;
            return Err(FunctionError::Service("claim reply lost".into()));
        }
        Ok(admission)
    }

    async fn ack(&self, receipt_handle: &str) -> FunctionResult<()> {
        if self.lose_ack.swap(false, Ordering::SeqCst) {
            let _ = self.inner.nack_with_delay(receipt_handle, 0).await;
            return Err(FunctionError::Service("ack lost".into()));
        }
        self.inner.ack(receipt_handle).await?;
        let msg_id = self.receipt_to_msg.lock().remove(receipt_handle);
        let admission = msg_id.and_then(|id| self.admissions.lock().remove(&id));
        self.acknowledged.lock().push(admission);
        self.acked.notify_waiters();
        Ok(())
    }

    async fn nack_with_delay(&self, receipt_handle: &str, delay_secs: u32) -> FunctionResult<()> {
        self.inner
            .nack_with_delay(receipt_handle, delay_secs)
            .await?;
        self.nacks.fetch_add(1, Ordering::SeqCst);
        self.nacked.notify_waiters();
        Ok(())
    }
}

struct GatewayBackends {
    s3: Option<S3Server>,
    _sqs: SqsServer,
    _sqs_dir: TempDir,
    s3_origin: Option<String>,
    s3_buckets: Option<Arc<TestBucketDirectory>>,
    s3_gate: Arc<parking_lot::Mutex<Option<Arc<S3KeyGate>>>>,
    s3_get_requests: Arc<AtomicUsize>,
    sqs_deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    sqs_delivered: Arc<Notify>,
    sqs_denied: Arc<parking_lot::Mutex<Vec<String>>>,
    sqs_denied_notify: Arc<Notify>,
    sqs_peer_roles: Arc<parking_lot::Mutex<Vec<PeerRole>>>,
    async_queue: Arc<dyn AsyncInvocationQueue>,
    queue_stub: Arc<ObservedAsyncQueue>,
    s3_admin_key: StaticKeyCreated,
}

pub struct Fixture {
    inner: BaseFixture,
    _s3: Option<S3Server>,
    _sqs: SqsServer,
    _sqs_dir: TempDir,
    s3_origin: Option<String>,
    s3_buckets: Option<Arc<TestBucketDirectory>>,
    pub s3_gate: Arc<parking_lot::Mutex<Option<Arc<S3KeyGate>>>>,
    s3_get_requests: Arc<AtomicUsize>,
    pub sqs_deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    pub sqs_delivered: Arc<Notify>,
    pub sqs_denied: Arc<parking_lot::Mutex<Vec<String>>>,
    pub sqs_denied_notify: Arc<Notify>,
    pub sqs_peer_roles: Arc<parking_lot::Mutex<Vec<PeerRole>>>,
    pub async_queue: Arc<dyn AsyncInvocationQueue>,
    pub queue_stub: Arc<ObservedAsyncQueue>,
    s3_admin_key: StaticKeyCreated,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(gate) = self.s3_gate.lock().take() {
            gate.release();
        }
    }
}

impl Deref for Fixture {
    type Target = BaseFixture;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for Fixture {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl Fixture {
    pub async fn start(pass_role: PassRole) -> Self {
        Self::start_full(pass_role, "root", None, &[], None, None).await
    }

    pub async fn start_with_s3_access(pass_role: PassRole, s3_resources: &[&str]) -> Self {
        Self::start_full(pass_role, "root", None, s3_resources, None, None).await
    }

    pub async fn start_with_custom_s3_endpoint(s3_resources: &[&str], s3_endpoint: String) -> Self {
        Self::start_full(
            PassRole::Lambda,
            "root",
            None,
            s3_resources,
            Some(s3_endpoint),
            None,
        )
        .await
    }

    pub async fn start_in_namespace(
        namespace: &str,
        boundary_policy: Option<Value>,
        s3_resources: &[&str],
    ) -> Self {
        Self::start_full(
            PassRole::Lambda,
            namespace,
            boundary_policy,
            s3_resources,
            None,
            None,
        )
        .await
    }

    pub async fn start_clustered() -> Self {
        Self::start_full(
            PassRole::Lambda,
            "root",
            None,
            &[],
            None,
            Some(Arc::new(ClusterTestPki::new())),
        )
        .await
    }

    async fn start_full(
        pass_role: PassRole,
        namespace: &str,
        boundary_policy: Option<Value>,
        s3_resources: &[&str],
        custom_s3_endpoint: Option<String>,
        cluster: Option<Arc<ClusterTestPki>>,
    ) -> Self {
        let hooks = FixtureHooks {
            namespace: Some(namespace.to_owned()),
            boundary_policy,
            s3_resources: s3_resources.iter().map(|s| (*s).to_owned()).collect(),
            exec_role_statements: vec![
                json!({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::allowed-bucket/*"}),
                json!({"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": [ALLOWED_DEST_ARN, DELETED_DEST_ARN]}),
            ],
            cluster,
            plane_clock: None,
        };
        let (inner, backends) = BaseFixture::start_with_setup(
            pass_role,
            BaseFixture::default_test_config(),
            hooks,
            move |authority, cluster, mut config| async move {
                let s3_admin_key = admin_s3_key_in_namespace(&authority, "root").await;
                let s3_gate: Arc<parking_lot::Mutex<Option<Arc<S3KeyGate>>>> = Default::default();
                let s3_get_requests = Arc::new(AtomicUsize::new(0));
                let (s3, s3_origin, s3_buckets) = match custom_s3_endpoint {
                    Some(url) => (None, Some(url), None),
                    None => {
                        let buckets = TestBucketDirectory::new(PREPOPULATED_BUCKETS);
                        let server = spawn_real_s3(
                            authority.clone(),
                            Arc::clone(&buckets),
                            Arc::clone(&s3_gate),
                            Arc::clone(&s3_get_requests),
                        )
                        .await;
                        let url = format!("http://{}", server.addr);
                        (Some(server), Some(url), Some(buckets))
                    }
                };

                let sqs_dir = tempfile::tempdir().unwrap();
                let sqs_group =
                    volume::device::Group::create_image(sqs_dir.path().join("sqs.img"), 32 << 20)
                        .unwrap();
                let sqs_store = Arc::new(Store::new(sqs_group, volume::Limits::default()).unwrap());
                let sqs_slab = Arc::new(MemSlab::default());
                let sqs_tables = Arc::new(TableEngine::new(sqs_store.clone(), sqs_slab.clone()));
                let sqs_engine = SqsEngine::open(
                    sqs_store,
                    sqs_slab,
                    sqs_tables.clone(),
                    sqs_tables,
                    SqsConfig::default(),
                );
                for dest in ["allowed-dest", "denied-dest"] {
                    sqs_engine
                        .create_queue(&CreateQueueReq {
                            namespace: "root".into(),
                            queue_name: dest.into(),
                            ..Default::default()
                        })
                        .await
                        .unwrap();
                }
                let real_async_queue = Arc::new(
                    SqsAsyncInvocationQueue::ensure(sqs_engine.clone(), REGION)
                        .await
                        .unwrap(),
                );
                let queue_stub = Arc::new(ObservedAsyncQueue::new(real_async_queue));
                let async_queue: Arc<dyn AsyncInvocationQueue> = queue_stub.clone();

                let sqs_deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>> =
                    Default::default();
                let sqs_delivered = Arc::new(Notify::new());
                let sqs_denied: Arc<parking_lot::Mutex<Vec<String>>> = Default::default();
                let sqs_denied_notify = Arc::new(Notify::new());
                let sqs_peer_roles: Arc<parking_lot::Mutex<Vec<PeerRole>>> = Default::default();
                let sqs_slot = cluster
                    .as_ref()
                    .map(|pki| pki.slot(PeerRole::GatewaySqs, "gw-sqs-0"));
                let sqs_server = spawn_real_sqs_gateway(
                    sqs_engine,
                    authority,
                    sqs_slot,
                    Arc::clone(&sqs_deliveries),
                    Arc::clone(&sqs_delivered),
                    Arc::clone(&sqs_denied),
                    Arc::clone(&sqs_denied_notify),
                    Arc::clone(&sqs_peer_roles),
                )
                .await;

                config.internal_gateways.s3_endpoint = s3_origin.clone();
                config.internal_gateways.sqs_endpoint = Some(match cluster {
                    Some(_) => format!("https://localhost:{}", sqs_server.addr.port()),
                    None => format!("http://{}", sqs_server.addr),
                });
                (
                    config,
                    Some(async_queue.clone()),
                    GatewayBackends {
                        s3,
                        _sqs: sqs_server,
                        _sqs_dir: sqs_dir,
                        s3_origin,
                        s3_buckets,
                        s3_gate,
                        s3_get_requests,
                        sqs_deliveries,
                        sqs_delivered,
                        sqs_denied,
                        sqs_denied_notify,
                        sqs_peer_roles,
                        async_queue,
                        queue_stub,
                        s3_admin_key,
                    },
                )
            },
        )
        .await;
        let fixture = Self {
            inner,
            _s3: backends.s3,
            _sqs: backends._sqs,
            _sqs_dir: backends._sqs_dir,
            s3_origin: backends.s3_origin,
            s3_buckets: backends.s3_buckets,
            s3_gate: backends.s3_gate,
            s3_get_requests: backends.s3_get_requests,
            sqs_deliveries: backends.sqs_deliveries,
            sqs_delivered: backends.sqs_delivered,
            sqs_denied: backends.sqs_denied,
            sqs_denied_notify: backends.sqs_denied_notify,
            sqs_peer_roles: backends.sqs_peer_roles,
            async_queue: backends.async_queue,
            queue_stub: backends.queue_stub,
            s3_admin_key: backends.s3_admin_key,
        };
        if fixture._s3.is_some() {
            fixture
                .put_s3_plaintext(
                    "allowed-bucket",
                    "item.txt",
                    Bytes::from_static(b"secret-allowed-data"),
                )
                .await;
            fixture
                .put_s3_plaintext(
                    "allowed-bucket",
                    "drain-gate",
                    Bytes::from_static(b"drained"),
                )
                .await;
        }
        fixture
    }

    pub async fn connect_stack(
        &mut self,
    ) -> (
        transport::ServerHandle,
        Arc<gateway_kit::http::test_support::stack::Boundary>,
    ) {
        let mut config = BaseFixture::default_test_config();
        config.internal_gateways.s3_endpoint = self.s3_origin.clone();
        self.inner.connect_stack_with_config(config).await
    }

    pub fn register_bucket_owner(&self, bucket: &str, owner_namespace: &str) {
        let root = ActorAuthority::root();
        let store = self.authority().authz_store();
        store
            .upsert_namespace(
                &root,
                UpsertNamespaceInput {
                    namespace: owner_namespace.into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        let dataset = self
            .s3_buckets
            .as_ref()
            .map(|b| b.dataset_id(bucket))
            .unwrap_or(99);
        let record = store
            .record_bucket_owner(bucket, owner_namespace, &format!("{dataset}:1"))
            .unwrap();
        if let Some(buckets) = &self.s3_buckets {
            buckets.set_creation_token(bucket, record.creation_token);
        }
        self.authority().authorizer().invalidate_cache();
    }

    pub fn put_bucket_policy(&self, bucket: &str, authoring_namespace: &str) {
        let root = ActorAuthority::root();
        self.authority()
            .authz_store()
            .put_resource_policy(
                &root,
                UpsertResourcePolicyInput {
                    bucket: bucket.into(),
                    authoring_namespace: authoring_namespace.into(),
                    policy_json: json!({
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": format!("arn:aws:s3:::{bucket}/*"),
                        }]
                    })
                    .to_string(),
                },
            )
            .unwrap();
        self.authority().authorizer().invalidate_cache();
    }

    pub fn delete_bucket_policy(&self, bucket: &str) {
        let root = ActorAuthority::root();
        self.authority()
            .authz_store()
            .delete_resource_policy(&root, bucket)
            .unwrap();
        self.authority().authorizer().invalidate_cache();
    }

    async fn s3_admin_request(
        &self,
        method: Method,
        bucket: &str,
        key: &str,
        body: Bytes,
        extra_headers: &[(&str, &str)],
    ) {
        let base = self.s3_origin.as_deref().expect("real s3 gateway running");
        let host = base.strip_prefix("http://").unwrap_or(base);
        let path = format!("/{bucket}/{}", encode_s3_key(key));
        let mut req = HttpRequest::new(method, format!("{base}{path}"));
        req.body = body;
        for (k, v) in extra_headers {
            req.headers
                .insert(k.parse::<http::HeaderName>().unwrap(), v.parse().unwrap());
        }
        let owner_ns = self
            .authority()
            .authz_store()
            .get_bucket_owner(bucket)
            .unwrap()
            .map(|r| r.owner_namespace);
        let seed_key = match owner_ns.as_deref() {
            None | Some("root") => self.s3_admin_key.clone(),
            Some(ns) => admin_s3_key_in_namespace(self.authority(), ns).await,
        };
        let date = model::time::format_amz_date(model::time::now_secs());
        let hash = sha256_hex(&req.body);
        req.headers
            .insert(http::header::HOST, host.parse().unwrap());
        req.headers.insert(amz::DATE, date.parse().unwrap());
        req.headers
            .insert(amz::CONTENT_SHA256, hash.parse().unwrap());
        let signed_headers: Vec<_> = req
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        let sig = sign_v4(
            SigV4Credentials {
                access_key: &seed_key.access_key,
                secret_key: seed_key.secret_access_key.expose_secret(),
                region: REGION,
                service: "s3",
            },
            req.method.as_str(),
            &path,
            "",
            &signed_headers,
            &date,
            &hash,
        );
        req.headers
            .insert(http::header::AUTHORIZATION, sig.parse().unwrap());
        let resp = self.http_client().send(req).await.unwrap();
        assert!(
            resp.status.is_success(),
            "s3 admin {path} failed: {} {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }

    pub async fn put_s3_plaintext(&self, bucket: &str, key: &str, bytes: Bytes) {
        self.s3_admin_request(Method::PUT, bucket, key, bytes, &[])
            .await;
    }

    pub async fn put_s3_sse_kms(&self, bucket: &str, key: &str, plaintext: Bytes) {
        self.s3_admin_request(
            Method::PUT,
            bucket,
            key,
            plaintext,
            &[("x-amz-server-side-encryption", "aws:kms")],
        )
        .await;
    }

    pub async fn put_s3_decrypt_denied(&self, bucket: &str, key: &str, plaintext: Bytes) {
        self.s3_admin_request(
            Method::PUT,
            bucket,
            key,
            plaintext,
            &[
                ("x-amz-server-side-encryption", "aws:kms"),
                (
                    "x-amz-server-side-encryption-aws-kms-key-id",
                    DENIED_KMS_KEY_ID,
                ),
            ],
        )
        .await;
    }

    pub async fn delete_s3_object(&self, bucket: &str, key: &str) {
        self.s3_admin_request(Method::DELETE, bucket, key, Bytes::new(), &[])
            .await;
    }

    pub fn s3_get_count(&self) -> usize {
        self.s3_get_requests.load(Ordering::SeqCst)
    }
}

fn encode_s3_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for (i, seg) in key.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        for &b in seg.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

async fn spawn_real_s3(
    authority: Arc<Authority>,
    buckets: Arc<TestBucketDirectory>,
    gate: Arc<parking_lot::Mutex<Option<Arc<S3KeyGate>>>>,
    get_requests: Arc<AtomicUsize>,
) -> S3Server {
    let objects: Arc<dyn ObjectService> = Arc::new(GatedObjects {
        inner: Arc::new(MemObjects::new()),
        gate,
    });
    let mut cfg = s3::Config::new(
        PersistentState {
            tables: PlatformTableClient::from_unified(Arc::new(MemTable::new())),
            parts: Arc::clone(&objects),
        },
        buckets,
    );
    cfg.security.credential_provider = Some(Arc::new(GatewayCredentialProvider::new(
        authority,
        Arc::new(QuarantineSet::default()),
        Arc::new(SecuritySyncTracker::default()),
    )));
    cfg.security.sse_kms = Some(Arc::new(TestKmsPort));
    let gateway = s3::Gateway::new(objects, cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let middleware: Arc<dyn HttpMiddleware> = Arc::new(S3GetCounterMiddleware(get_requests));
    let task = tokio::spawn(async move {
        let _ = gateway
            .serve_with_middleware(
                listener,
                None,
                async {
                    let _ = stop_rx.await;
                },
                Some(middleware),
            )
            .await;
    });
    S3Server {
        addr,
        stop: Some(stop_tx),
        task,
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_real_sqs_gateway(
    engine: Arc<SqsEngine>,
    authority: Arc<Authority>,
    tls: Option<ClusterTlsSlot>,
    deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    delivered: Arc<Notify>,
    denied: Arc<parking_lot::Mutex<Vec<String>>>,
    denied_notify: Arc<Notify>,
    peer_roles: Arc<parking_lot::Mutex<Vec<PeerRole>>>,
) -> SqsServer {
    let verifier = Arc::new(SigV4Verifier::new(REGION, 300, Some(authority)).unwrap());
    let app = SqsGatewayApp::new(
        engine,
        verifier,
        PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
        SqsGatewayLimits {
            max_body_bytes: 512 * 1024,
            max_inflight_body_bytes: 2 * 1024 * 1024,
            max_inflight_response_bytes: 2 * 1024 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(16, Duration::from_secs(5), Duration::from_secs(5))
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction]),
        stopping,
        move |req, _| {
            let app = Arc::clone(&app);
            let deliveries = Arc::clone(&deliveries);
            let delivered = Arc::clone(&delivered);
            let denied = Arc::clone(&denied);
            let denied_notify = Arc::clone(&denied_notify);
            let peer_roles = Arc::clone(&peer_roles);
            async move {
                let (parts, body) = req.into_parts();
                if let Some(peer) = verified_peer(&parts.extensions) {
                    peer_roles.lock().push(peer.role);
                }
                let raw = body.collect().await.unwrap().to_bytes();
                let is_send = parts.headers.get(amz::TARGET).and_then(|v| v.to_str().ok())
                    == Some("AmazonSQS.SendMessage");
                let send_meta = is_send
                    .then(|| {
                        serde_json::from_slice::<Value>(&raw)
                            .ok()
                            .and_then(|parsed| {
                                let url = parsed["QueueUrl"].as_str()?;
                                let (ns, queue_name) =
                                    contracts::sqs::parse_queue_url_parts(url, "root").ok()?;
                                let arn = contracts::sqs::queue_gamja_arn(REGION, &ns, &queue_name);
                                let body = parsed["MessageBody"]
                                    .as_str()
                                    .and_then(|s| serde_json::from_str::<Value>(s).ok());
                                Some((arn, body))
                            })
                    })
                    .flatten();
                let resp = app
                    .handle_http_body(Request::from_parts(parts, Full::new(raw)))
                    .await;
                if let Some((arn, msg_body)) = send_meta {
                    if resp.status().is_success() {
                        if let Some(msg_body) = msg_body {
                            deliveries.lock().push((arn, msg_body));
                            delivered.notify_waiters();
                        }
                    } else if resp.status() == StatusCode::FORBIDDEN {
                        denied.lock().push(arn);
                        denied_notify.notify_waiters();
                    }
                }
                resp
            }
        },
    ));
    SqsServer { addr, stop, task }
}

async fn admin_s3_key_in_namespace(authority: &Authority, namespace: &str) -> StaticKeyCreated {
    let policy_json = json!({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"s3:*","Resource":"*"}
    ]})
    .to_string();
    let role_arn = if namespace != "root" {
        let root = ActorAuthority::root();
        authority
            .authz_store()
            .upsert_role(
                &root,
                UpsertRoleInput {
                    namespace: namespace.into(),
                    name: "s3-seed".into(),
                    description: None,
                    trust_policy_json: json!({
                        "Version":"2012-10-17",
                        "Statement":[{
                            "Effect":"Allow",
                            "Principal":{"Service":LAMBDA_SERVICE_PRINCIPAL},
                            "Action":"sts:AssumeRole",
                        }]
                    })
                    .to_string(),
                    attached_policies: vec![],
                    inline_policy_json: Some(policy_json.clone()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        Some(format!("arn:gamja:iam::{namespace}:role/s3-seed"))
    } else {
        None
    };
    let session = authority
        .local_login(
            std::net::Ipv4Addr::LOCALHOST.into(),
            "admin",
            PASSWORD.to_owned().into(),
        )
        .await
        .unwrap();
    authority
        .create_static_key(
            &session.cookie,
            &session.csrf_token,
            CreateStaticKeyRequest {
                name: format!("s3-admin-seed-{namespace}"),
                namespace: None,
                role_arn,
                policy_json: Some(policy_json),
                ..Default::default()
            },
        )
        .await
        .unwrap()
}

pub async fn begin_body(
    fixture: &Fixture,
    request: &HttpRequest,
    path: &str,
    length: Option<usize>,
) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(fixture.addr()).await.unwrap();
    let mut head = format!(
        "{} {path} HTTP/1.1\r\nHost: {}\r\nExpect: 100-continue\r\n",
        request.method,
        fixture.addr()
    );
    if let Some(length) = length {
        head.push_str(&format!("Content-Length: {length}\r\n"));
    } else {
        head.push_str("Transfer-Encoding: chunked\r\n");
    }
    for (name, value) in &request.headers {
        if name != http::header::HOST {
            head.push_str(&format!("{name}: {}\r\n", value.to_str().unwrap()));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    BufReader::new(stream)
}

pub async fn read_head(stream: &mut BufReader<TcpStream>) -> (String, http::HeaderMap) {
    timeout(Duration::from_secs(3), async {
        let mut status = String::new();
        assert_ne!(stream.read_line(&mut status).await.unwrap(), 0);
        let mut headers = http::HeaderMap::new();
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(value.trim()).unwrap(),
            );
        }
        (status, headers)
    })
    .await
    .unwrap()
}

/// Raw TCP fault injector advertising `Content-Length: declared_len` without sending the body.
pub async fn spawn_oversized_content_length_s3(declared_len: u64) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut sock, _) = streaming::net::accept_resilient(&listener).await;
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {declared_len}\r\nConnection: close\r\n\r\n"
        );
        let _ = sock.write_all(head.as_bytes()).await;
        let _ = sock.shutdown().await;
    });
    (format!("http://{addr}"), task)
}

/// Raw TCP fault injector streaming `total_bytes` in chunked transfer encoding without `Content-Length`.
pub async fn spawn_chunked_oversized_s3(
    total_bytes: usize,
    chunk_bytes: usize,
) -> (String, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let streamed = Arc::new(AtomicUsize::new(0));
    let streamed_task = Arc::clone(&streamed);
    let task = tokio::spawn(async move {
        let (mut sock, _) = streaming::net::accept_resilient(&listener).await;
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        if sock
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .is_err()
        {
            return;
        }
        let mut chunk = vec![0u8; chunk_bytes];
        let mut remaining = total_bytes;
        let mut first = true;
        while remaining > 0 {
            let n = remaining.min(chunk_bytes);
            if first && n >= 4 {
                chunk[..4].copy_from_slice(b"PK\x03\x04");
                first = false;
            }
            let header = format!("{n:x}\r\n");
            if sock.write_all(header.as_bytes()).await.is_err()
                || sock.write_all(&chunk[..n]).await.is_err()
                || sock.write_all(b"\r\n").await.is_err()
            {
                return;
            }
            streamed_task.fetch_add(n, Ordering::Relaxed);
            remaining -= n;
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    });
    (format!("http://{addr}"), streamed, task)
}
