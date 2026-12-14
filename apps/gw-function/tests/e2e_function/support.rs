use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertResourcePolicyInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, SigV4Request, sha256_hex, sign_v4},
    static_key::{CreateStaticKeyRequest, StaticKeyCreated},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    authz::LAMBDA_SERVICE_PRINCIPAL,
    events::{TraceCloudEvent, TraceEventPublisher},
    headers::amz,
    sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageReq,
        ReceiveMessageReq, ReceiveMessageResp, SendMessageReq, SendMessageResp, SqsError,
        SqsFuture, SqsMessage, SqsPort,
    },
    table::{
        PlatformTableClient, TablePort,
        platform_specs::{FUNCTION_INVOCATIONS_TABLE, function_platform_table_specs},
    },
    test_support::{MemObjects, MemTable},
};
use function::{
    ports::AsyncInvocationQueue,
    store::{PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use gamja_gw_function::{
    FunctionGatewayConfig,
    gateway::{
        AsyncWorkerConfig, AsyncWorkerPool, FunctionGatewayApp, GatewayService,
        GatewayServiceExtras, IdVaultRoleAssumer, build_service_with_events, serve_http,
    },
};
use gateway_kit::{
    http::{
        BodyByteBudget, ClusterHttpClient, ClusterHttpClientConfig, Http1ServerConfig,
        HttpServerConfig, PeerRole, collect_budgeted_body, parse_content_length, serve_api_http,
        serve_http1, test_support::ClusterTestPki, verified_peer,
    },
    sigv4::GatewaySigV4Authorizer,
};
use http::{HeaderValue, Method, Response, StatusCode};
use http_body_util::Full;
use rawzip::ZipArchiveWriter;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{RwLock, watch},
    task::JoinHandle,
};
use transport::http_client::{HttpClient, HttpRequest, HttpResponse};

use super::id_vault::MockIdVault;

pub const FUNCTIONS: &str = "/2015-03-31/functions";
pub const EVENT_INVOKE_FUNCTIONS: &str = "/2019-09-25/functions";
pub const ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";
pub const UNTRUSTED_ROLE: &str = "arn:gamja:iam::root:role/ec2-exec";
pub const ALLOWED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:root:allowed-dest";
pub const DENIED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:root:denied-dest";
pub const DELETED_DEST_ARN: &str = "arn:aws:sqs:us-east-1:root:deleted-dest";
pub const PUBLIC_ORIGIN: &str = "http://127.0.0.1:8087";
pub const REGION: &str = "us-east-1";
const PASSWORD: &str = "Lambda-E2E-admin-2026!";

#[derive(Clone, Copy)]
pub enum PassRole {
    Missing,
    Ec2,
    Lambda,
}

struct Server {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<model::Result<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}

pub type S3DrainGate = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

#[derive(Clone)]
pub enum MockS3Object {
    Plaintext(Bytes),
    SseKms { ciphertext: Bytes, key_byte: u8 },
}

#[derive(Default)]
pub struct MockS3State {
    objects: RwLock<HashMap<(String, String), MockS3Object>>,
    get_requests: AtomicUsize,
}

pub struct FixedClock(pub u64);

impl model::time::Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

struct TestPublisher(tokio::sync::broadcast::Sender<TraceCloudEvent>);

impl TraceEventPublisher for TestPublisher {
    fn publish(&self, event: TraceCloudEvent) {
        let _ = self.0.send(event);
    }
}

pub struct Fixture {
    pub traces: tokio::sync::broadcast::Sender<TraceCloudEvent>,
    gateway: Server,
    _s3: Server,
    _sqs: Server,
    pub queue_stub: Arc<InMemorySqsPort>,
    /// Mock `gamja-id` that mints and revokes every execution-role session over cluster mTLS.
    pub id_vault: MockIdVault,
    workers: Option<AsyncWorkerPool>,
    pub s3_gate: Arc<parking_lot::Mutex<Option<S3DrainGate>>>,
    pub sqs_deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    pub sqs_denied: Arc<parking_lot::Mutex<Vec<String>>>,
    /// Verified mTLS `PeerRole` of every caller the clustered mock gw-sqs served.
    pub sqs_peer_roles: Arc<parking_lot::Mutex<Vec<PeerRole>>>,
    /// Cluster PKI of a [`Fixture::start_clustered`] fixture (gateway served over h2 mTLS).
    pub cluster: Option<Arc<ClusterTestPki>>,
    edge_client: Option<ClusterHttpClient>,
    origin: String,
    pub async_queue: Arc<dyn AsyncInvocationQueue>,
    pub service: Arc<GatewayService>,
    pub app: Arc<FunctionGatewayApp>,
    s3_state: Arc<MockS3State>,
    authority: Arc<Authority>,
    client: HttpClient,
    key: StaticKeyCreated,
    table: Arc<MemTable>,
    objects: Arc<MemObjects>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(workers) = self.workers.take() {
            tokio::spawn(workers.shutdown(Duration::from_secs(2)));
        }
    }
}

impl Fixture {
    pub async fn start(pass_role: PassRole) -> Self {
        Self::start_with_s3_access(pass_role, &[]).await
    }

    fn default_test_config() -> FunctionGatewayConfig {
        let mut cfg = FunctionGatewayConfig::default();
        cfg.base.metrics_bind = None;
        cfg
    }

    pub async fn start_with_s3_access(pass_role: PassRole, s3_resources: &[&str]) -> Self {
        Self::start_with_caller(
            pass_role,
            "root",
            None,
            s3_resources,
            Self::default_test_config(),
            None,
            None,
        )
        .await
    }

    pub async fn start_with_config(config: FunctionGatewayConfig) -> Self {
        Self::start_with_caller(PassRole::Lambda, "root", None, &[], config, None, None).await
    }

    pub async fn start_with_config_and_clock(
        config: FunctionGatewayConfig,
        plane_clock: Arc<dyn model::time::Clock>,
    ) -> Self {
        Self::start_with_caller(
            PassRole::Lambda,
            "root",
            None,
            &[],
            config,
            None,
            Some(plane_clock),
        )
        .await
    }

    pub async fn start_with_custom_s3_endpoint(s3_resources: &[&str], s3_endpoint: String) -> Self {
        let mut config = Self::default_test_config();
        config.internal_gateways.s3_endpoint = Some(s3_endpoint);
        config.max_body_bytes = 128 * 1024 * 1024;
        Self::start_with_caller(
            PassRole::Lambda,
            "root",
            None,
            s3_resources,
            config,
            None,
            None,
        )
        .await
    }

    pub async fn start_in_namespace(
        namespace: &str,
        boundary_policy: Option<Value>,
        s3_resources: &[&str],
    ) -> Self {
        Self::start_with_caller(
            PassRole::Lambda,
            namespace,
            boundary_policy,
            s3_resources,
            Self::default_test_config(),
            None,
            None,
        )
        .await
    }

    /// Serve the gateway over cluster h2 mTLS (PeerRole::GatewayFunction leaf) and dial gw-sqs
    /// (a mock enforcing the real `Edge`/`GatewayFunction` allowlist) through `ClusterHttpClient`.
    pub async fn start_clustered() -> Self {
        let pki = Arc::new(ClusterTestPki::new());
        Self::start_with_caller(
            PassRole::Lambda,
            "root",
            None,
            &[],
            Self::default_test_config(),
            Some(pki),
            None,
        )
        .await
    }

    async fn start_with_caller(
        pass_role: PassRole,
        namespace: &str,
        boundary_policy: Option<Value>,
        s3_resources: &[&str],
        mut config: FunctionGatewayConfig,
        cluster: Option<Arc<ClusterTestPki>>,
        plane_clock: Option<Arc<dyn model::time::Clock>>,
    ) -> Self {
        let fn_slot = cluster
            .as_ref()
            .map(|pki| pki.slot(PeerRole::GatewayFunction, "gw-function-0"));
        let table = Arc::new(MemTable::new());
        let tables = PlatformTableClient::from_unified(table.clone());
        let mut auth_cfg = Config::new(PUBLIC_ORIGIN).unwrap();
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password = Some(PASSWORD.to_owned().into());
        let authority = Authority::new(tables.clone(), auth_cfg).await.unwrap();
        setup_roles(&authority, namespace, boundary_policy);
        let key = caller_key(&authority, pass_role, namespace, s3_resources).await;
        let s3_gate = Arc::new(parking_lot::Mutex::new(None));
        let s3_state = Arc::new(MockS3State::default());
        let s3 = mock_s3(authority.clone(), s3_gate.clone(), s3_state.clone()).await;
        let sqs_deliveries = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sqs_denied = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sqs_peer_roles = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sqs_srv = mock_sqs(
            authority.clone(),
            sqs_deliveries.clone(),
            sqs_denied.clone(),
            sqs_peer_roles.clone(),
            cluster
                .as_ref()
                .map(|pki| pki.slot(PeerRole::GatewaySqs, "gw-sqs-0")),
        )
        .await;
        // gw-function holds no STS write path: execution roles always come from id-vault mTLS.
        let id_vault_pki = cluster
            .clone()
            .unwrap_or_else(|| Arc::new(ClusterTestPki::new()));
        let id_vault = MockIdVault::spawn(
            authority.clone(),
            id_vault_pki.slot(PeerRole::IdVault, "gamja-id-0"),
        )
        .await;
        config.id_vault_url = Some(id_vault.url());
        let assumer = Arc::new(
            IdVaultRoleAssumer::new(
                config.id_vault_url.as_deref(),
                Some(id_vault_pki.slot(PeerRole::GatewayFunction, "gw-function-0")),
            )
            .unwrap(),
        );
        let listener = listen().await;
        let addr = listener.local_addr().unwrap();
        config.runtime.max_isolates = 1;
        config.runtime.max_async_workers = 1;
        config
            .internal_gateways
            .s3_endpoint
            .get_or_insert_with(|| format!("http://{}", s3.addr));
        config.internal_gateways.sqs_endpoint = Some(match cluster {
            Some(_) => format!("https://localhost:{}", sqs_srv.addr.port()),
            None => format!("http://{}", sqs_srv.addr),
        });
        let objects = Arc::new(MemObjects::new());
        let metadata = PlatformFunctionMetadataStore::new(tables).unwrap();
        let stub_sqs = Arc::new(InMemorySqsPort::default());
        let async_queue: Arc<dyn AsyncInvocationQueue> = Arc::new(
            SqsAsyncInvocationQueue::ensure(stub_sqs.clone(), REGION)
                .await
                .unwrap(),
        );
        let (traces, _) = tokio::sync::broadcast::channel(16);
        let service = build_service_with_events(
            &config,
            metadata,
            objects.clone(),
            assumer,
            super::sandbox_worker(),
            async_queue.clone(),
            GatewayServiceExtras {
                cluster_tls: fn_slot.clone(),
                event_publisher: Arc::new(TestPublisher(traces.clone())),
            },
        )
        .unwrap();
        let workers = AsyncWorkerPool::spawn(
            Arc::clone(&service),
            AsyncWorkerConfig {
                worker_count: 1,
                poll_wait_secs: 1,
                visibility_timeout_secs: 30,
                base_backoff_secs: 1,
                error_backoff: Duration::from_millis(50),
            },
        );
        let verifier =
            GatewaySigV4Authorizer::new(REGION, &["lambda"], 300, Some(authority.clone()));
        let app = match plane_clock {
            Some(clock) => {
                let plane = gateway_kit::PlaneIsolation::with_clock(
                    config
                        .base
                        .effective_plane_isolation(config.max_active_requests),
                    clock,
                )
                .unwrap();
                FunctionGatewayApp::with_plane(Arc::clone(&service), verifier, &config, plane)
                    .unwrap()
            }
            None => FunctionGatewayApp::new(Arc::clone(&service), verifier, &config).unwrap(),
        };
        let (stop, stopping) = watch::channel(false);
        let task = tokio::spawn(serve_http(
            listener,
            fn_slot,
            Arc::clone(&app),
            8,
            Duration::from_secs(5),
            Duration::from_secs(5),
            stopping,
        ));
        Self {
            traces,
            gateway: Server { addr, stop, task },
            _s3: s3,
            _sqs: sqs_srv,
            queue_stub: stub_sqs,
            id_vault,
            workers: Some(workers),
            s3_gate,
            sqs_deliveries,
            sqs_denied,
            sqs_peer_roles,
            edge_client: cluster.as_ref().map(|pki| {
                ClusterHttpClient::new(
                    Some(pki.slot(PeerRole::Edge, "edge-0")),
                    ClusterHttpClientConfig::default(),
                )
            }),
            origin: match cluster {
                Some(_) => format!("localhost:{}", addr.port()),
                None => addr.to_string(),
            },
            cluster,
            async_queue,
            service,
            app,
            s3_state,
            authority,
            client: HttpClient::new(Default::default()).unwrap(),
            key,
            table,
            objects,
        }
    }

    pub fn authority(&self) -> &Arc<Authority> {
        &self.authority
    }

    pub async fn connect_stack(&mut self) -> transport::ServerHandle {
        let tables = PlatformTableClient::from_unified(self.table.clone());
        let owner =
            gateway_kit::http::test_support::stack::Boundary::new(self.authority.clone(), tables);
        let (pool, server) = owner.serve(PeerRole::GatewayFunction).unwrap();
        let mut verifier =
            GatewaySigV4Authorizer::new(REGION, &["lambda"], 300, Some(self.authority.clone()));
        verifier.stack_pool = Some(pool);
        let app =
            FunctionGatewayApp::new(self.service.clone(), verifier, &Self::default_test_config())
                .unwrap();
        let listener = listen().await;
        let addr = listener.local_addr().unwrap();
        let (stop, stopping) = watch::channel(false);
        let task = tokio::spawn(serve_http(
            listener,
            None,
            app.clone(),
            8,
            Duration::from_secs(5),
            Duration::from_secs(5),
            stopping,
        ));
        self.gateway = Server { addr, stop, task };
        self.origin = addr.to_string();
        self.app = app;
        server
    }

    pub fn table(&self) -> &Arc<MemTable> {
        &self.table
    }

    pub fn access_key(&self) -> &str {
        &self.key.access_key
    }

    pub fn take_workers(&mut self) -> Option<AsyncWorkerPool> {
        self.workers.take()
    }

    /// Record a bucket's persistent owning namespace in `AuthzStore` (independent of any bucket
    /// resource policy).
    pub fn register_bucket_owner(&self, bucket: &str, owner_namespace: &str) {
        let root = ActorAuthority::root();
        let store = self.authority.authz_store();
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
        static NEXT_DATASET: AtomicUsize = AtomicUsize::new(1);
        let dataset = NEXT_DATASET.fetch_add(1, Ordering::Relaxed);
        store
            .record_bucket_owner(bucket, owner_namespace, &format!("{dataset}:1"))
            .unwrap();
    }

    /// Attach a mutable wildcard `s3:GetObject` bucket resource policy authored by
    /// `authoring_namespace`.
    pub fn put_bucket_policy(&self, bucket: &str, authoring_namespace: &str) {
        let root = ActorAuthority::root();
        self.authority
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
        self.authority.authorizer().invalidate_cache();
    }

    /// Delete the mutable bucket resource policy for `bucket` without changing bucket ownership.
    pub fn delete_bucket_policy(&self, bucket: &str) {
        let root = ActorAuthority::root();
        self.authority
            .authz_store()
            .delete_resource_policy(&root, bucket)
            .unwrap();
        self.authority.authorizer().invalidate_cache();
    }

    pub async fn put_s3_object(&self, bucket: &str, key: &str, object: MockS3Object) {
        self.s3_state
            .objects
            .write()
            .await
            .insert((bucket.to_owned(), key.to_owned()), object);
    }

    pub async fn put_s3_plaintext(&self, bucket: &str, key: &str, bytes: Bytes) {
        self.put_s3_object(bucket, key, MockS3Object::Plaintext(bytes))
            .await;
    }

    pub async fn put_s3_sse_kms(&self, bucket: &str, key: &str, plaintext: Bytes) {
        let key_byte = 0xA5u8;
        let ciphertext: Vec<u8> = plaintext.iter().map(|b| b ^ key_byte).collect();
        self.put_s3_object(
            bucket,
            key,
            MockS3Object::SseKms {
                ciphertext: Bytes::from(ciphertext),
                key_byte,
            },
        )
        .await;
    }

    pub async fn delete_s3_object(&self, bucket: &str, key: &str) {
        self.s3_state
            .objects
            .write()
            .await
            .remove(&(bucket.to_owned(), key.to_owned()));
    }

    pub fn s3_get_count(&self) -> usize {
        self.s3_state.get_requests.load(Ordering::Relaxed)
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        payload: Option<Value>,
        headers: &[(&str, &str)],
    ) -> HttpResponse {
        let mut request = self.prepare(method, path, payload);
        for (name, value) in headers {
            request.headers.insert(
                name.parse::<http::HeaderName>().unwrap(),
                value.parse().unwrap(),
            );
        }
        self.sign(&mut request, path);
        self.send(request).await
    }

    pub async fn create_scoped_key(&self, name: &str, policy: Value) -> StaticKeyCreated {
        let session = self
            .authority
            .local_login(
                std::net::Ipv4Addr::LOCALHOST.into(),
                "admin",
                PASSWORD.to_owned().into(),
            )
            .await
            .unwrap();
        self.authority
            .create_static_key(
                &session.cookie,
                &session.csrf_token,
                CreateStaticKeyRequest {
                    name: name.into(),
                    description: "scoped ESM authz test".into(),
                    namespace: None,
                    role_arn: None,
                    policy_json: Some(policy.to_string()),
                    expires_at: None,
                },
            )
            .await
            .unwrap()
    }

    pub async fn request_with_key(
        &self,
        key: &StaticKeyCreated,
        method: Method,
        path: &str,
        payload: Option<Value>,
    ) -> HttpResponse {
        let request = self.prepare(method, path, payload);
        self.send_with_key(key, path, request).await
    }

    pub async fn send_with_key(
        &self,
        key: &StaticKeyCreated,
        path: &str,
        mut request: HttpRequest,
    ) -> HttpResponse {
        let (p, query) = path.split_once('?').unwrap_or((path, ""));
        let date = model::time::format_amz_date(model::time::now_secs());
        let hash = sha256_hex(&request.body);
        request
            .headers
            .insert(http::header::HOST, self.origin.parse().unwrap());
        request.headers.insert(amz::DATE, date.parse().unwrap());
        request
            .headers
            .insert(amz::CONTENT_SHA256, hash.parse().unwrap());
        let signed_headers: Vec<_> = request
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        let signature = sign_v4(
            SigV4Credentials {
                access_key: &key.access_key,
                secret_key: key.secret_access_key.expose_secret(),
                region: REGION,
                service: "lambda",
            },
            request.method.as_str(),
            p,
            query,
            &signed_headers,
            &date,
            &hash,
        );
        request
            .headers
            .insert(http::header::AUTHORIZATION, signature.parse().unwrap());
        self.send(request).await
    }

    pub fn prepare(&self, method: Method, path: &str, payload: Option<Value>) -> HttpRequest {
        let scheme = if self.edge_client.is_some() {
            "https"
        } else {
            "http"
        };
        let mut request = HttpRequest::new(method, format!("{scheme}://{}{path}", self.origin));
        if let Some(payload) = payload {
            request.body = payload.to_string().into();
            request.headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        request
    }

    pub fn sign(&self, request: &mut HttpRequest, target: &str) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let date = model::time::format_amz_date(model::time::now_secs());
        let hash = sha256_hex(&request.body);
        request
            .headers
            .insert(http::header::HOST, self.origin.parse().unwrap());
        request.headers.insert(amz::DATE, date.parse().unwrap());
        request
            .headers
            .insert(amz::CONTENT_SHA256, hash.parse().unwrap());
        let signed_headers: Vec<_> = request
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        let signature = sign_v4(
            SigV4Credentials {
                access_key: &self.key.access_key,
                secret_key: self.key.secret_access_key.expose_secret(),
                region: REGION,
                service: "lambda",
            },
            request.method.as_str(),
            path,
            query,
            &signed_headers,
            &date,
            &hash,
        );
        request
            .headers
            .insert(http::header::AUTHORIZATION, signature.parse().unwrap());
    }

    pub fn addr(&self) -> SocketAddr {
        self.gateway.addr
    }

    /// Send through the public edge hop: plain HTTP, or HTTP/2 mTLS as `PeerRole::Edge` (no
    /// `Host` header; the signed host is the `:authority`) for a clustered fixture.
    pub async fn send(&self, mut request: HttpRequest) -> HttpResponse {
        match &self.edge_client {
            Some(edge) => {
                request.headers.remove(http::header::HOST);
                edge.send_signed(request).await.unwrap()
            }
            None => self.client.send(request).await.unwrap(),
        }
    }

    /// The fixture caller's static key `(access_key, secret_key)`.
    pub fn credentials(&self) -> (String, String) {
        (
            self.key.access_key.clone(),
            self.key.secret_access_key.expose_secret().to_owned(),
        )
    }

    pub async fn create(
        &self,
        name: &str,
        role: &str,
        timeout: u32,
        files: &[(&str, &str)],
    ) -> HttpResponse {
        self.request(Method::POST, FUNCTIONS, Some(json!({
            "FunctionName": name, "Runtime": "nodejs22.x", "Handler": "index.handler", "Role": role,
            "Timeout": timeout, "Code": {"ZipFile": zip(files)},
        })), &[]).await
    }

    pub fn assert_no_lambda_rows_or_blobs(&self) {
        let client = PlatformTableClient::from_unified(self.table.clone());
        for spec in function_platform_table_specs() {
            if spec.name == FUNCTION_INVOCATIONS_TABLE {
                // Invocation records are append-only audit rows reaped by TTL.
                continue;
            }
            let id = client.ensure_table(&spec).unwrap();
            assert_eq!(
                self.table.table_metrics(id).unwrap().item_count,
                0,
                "{}",
                spec.name
            );
        }
        assert_eq!(self.objects.len(), 0);
    }
}

fn setup_roles(authority: &Authority, namespace: &str, boundary_policy: Option<Value>) {
    let root = ActorAuthority::root();
    let store = authority.authz_store();
    store
        .upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: namespace.into(),
                display_name: None,
                description: None,
                boundary_policy_json: boundary_policy.map(|v| v.to_string()),
            },
        )
        .unwrap();
    for (name, service) in [
        ("lambda-exec", LAMBDA_SERVICE_PRINCIPAL),
        ("ec2-exec", "ec2.amazonaws.com"),
    ] {
        store.upsert_role(&root, UpsertRoleInput {
            namespace: namespace.into(), name: name.into(), description: None,
            trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                "Effect":"Allow", "Principal":{"Service":service}, "Action":"sts:AssumeRole",
            }]}).to_string(),
            attached_policies: vec![],
            inline_policy_json: Some(json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow", "Action":"s3:GetObject", "Resource":"arn:aws:s3:::allowed-bucket/*"},
                {"Effect":"Allow", "Action":"sqs:SendMessage", "Resource": [ALLOWED_DEST_ARN, DELETED_DEST_ARN]}
            ]}).to_string()),
            permission_boundary: None, max_session_secs: 3600, allow_console_admin: false, enabled: true,
        }).unwrap();
    }
}

async fn caller_key(
    authority: &Authority,
    pass_role: PassRole,
    namespace: &str,
    s3_resources: &[&str],
) -> StaticKeyCreated {
    let session = authority
        .local_login(
            std::net::Ipv4Addr::LOCALHOST.into(),
            "admin",
            PASSWORD.to_owned().into(),
        )
        .await
        .unwrap();
    let mut statements = vec![json!({"Effect":"Allow","Action":"lambda:*","Resource":"*"})];
    let service = match pass_role {
        PassRole::Missing => None,
        PassRole::Ec2 => Some("ec2.amazonaws.com"),
        PassRole::Lambda => Some(LAMBDA_SERVICE_PRINCIPAL),
    };
    if let Some(service) = service {
        let role = format!("arn:gamja:iam::{namespace}:role/lambda-exec");
        let untrusted = format!("arn:gamja:iam::{namespace}:role/ec2-exec");
        statements.push(json!({
            "Effect":"Allow", "Action":"iam:PassRole", "Resource": [role, untrusted],
            "Condition": {"StringEquals":{"iam:PassedToService": service}},
        }));
    }
    if !s3_resources.is_empty() {
        statements.push(json!({
            "Effect":"Allow", "Action":"s3:GetObject", "Resource": s3_resources,
        }));
    }
    let policy_json = json!({"Version":"2012-10-17","Statement":statements}).to_string();
    let role_arn = if namespace != "root" {
        let root = ActorAuthority::root();
        authority
            .authz_store()
            .upsert_role(
                &root,
                UpsertRoleInput {
                    namespace: namespace.into(),
                    name: "caller".into(),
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
        Some(format!("arn:gamja:iam::{namespace}:role/caller"))
    } else {
        None
    };
    authority
        .create_static_key(
            &session.cookie,
            &session.csrf_token,
            CreateStaticKeyRequest {
                name: "lambda-e2e".into(),
                namespace: None,
                role_arn,
                policy_json: Some(policy_json),
                ..Default::default()
            },
        )
        .await
        .unwrap()
}

pub fn zip_bytes(files: &[(&str, &str)]) -> Bytes {
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, source) in files {
        let (mut entry, config) = archive.new_file(*name).start().unwrap();
        let mut writer = config.wrap(&mut entry);
        writer.write_all(source.as_bytes()).unwrap();
        let (_, descriptor) = writer.finish().unwrap();
        entry.finish(descriptor).unwrap();
    }
    Bytes::from(archive.finish().unwrap())
}

pub fn zip(files: &[(&str, &str)]) -> String {
    STANDARD.encode(zip_bytes(files))
}

async fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn mock_s3(
    authority: Arc<Authority>,
    s3_gate: Arc<parking_lot::Mutex<Option<S3DrainGate>>>,
    state: Arc<MockS3State>,
) -> Server {
    let listener = listen().await;
    let addr = listener.local_addr().unwrap();
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(serve_http1(
        listener,
        Http1ServerConfig {
            max_connections: 8,
            header_timeout: Duration::from_secs(5),
            drain_timeout: Duration::from_secs(5),
        },
        stopping,
        move |request, _| {
            let authority = Arc::clone(&authority);
            let s3_gate = Arc::clone(&s3_gate);
            let state = Arc::clone(&state);
            async move {
                state.get_requests.fetch_add(1, Ordering::Relaxed);
                let (parts, body) = request.into_parts();
                let budget = Arc::new(BodyByteBudget::new(4096));
                let body = collect_budgeted_body(
                    body,
                    parse_content_length(&parts.headers),
                    4096,
                    &budget,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                let signature = authority
                    .verify_sigv4_session(
                        SigV4Request {
                            method: parts.method.as_str(),
                            path: parts.uri.path(),
                            query: parts.uri.query().unwrap_or_default(),
                            headers: &parts.headers,
                            body: &body,
                        },
                        REGION,
                        &["s3"],
                    )
                    .await;
                let Ok((_, session)) = signature else {
                    return full_response(
                        StatusCode::UNAUTHORIZED,
                        Bytes::from_static(b"InvalidSignature"),
                    );
                };
                let raw_path = parts.uri.path().trim_start_matches('/');
                let Some((bucket, raw_key)) = raw_path.split_once('/') else {
                    return full_response(
                        StatusCode::NOT_FOUND,
                        Bytes::from_static(b"NoSuchBucket"),
                    );
                };
                let decoded_key = raw_key
                    .split('/')
                    .map(|seg| model::encoding::percent_decode_utf8(seg).unwrap())
                    .collect::<Vec<_>>()
                    .join("/");
                let resource = format!("arn:aws:s3:::{bucket}/{decoded_key}");
                // Model S3 admission independently of the Function preflight. A
                // bound policy cannot be evaluated from the bucket name alone.
                let allowed = (|| -> model::Result<bool> {
                    let action = contracts::iam_actions::s3::GET_OBJECT;
                    session.check_quarantine(action)?;
                    let principal = session
                        .authz_principal()
                        .ok_or(model::Error::Unauthorized)?;
                    let mut req = auth::authz::AuthzRequest::new(action, &resource);
                    req.bucket_instance = authority
                        .authz_store()
                        .get_bucket_owner(bucket)?
                        .map(|owner| owner.active_instance(bucket))
                        .transpose()?;
                    req.email_verified = session.email_verified();
                    if let Some(inline) = session.inline_policy_json() {
                        req = req.with_inline_policy(inline);
                    }
                    if let Some(policy) = session.session_policy_json() {
                        req = req.with_session_policy(policy);
                    }
                    Ok(authority
                        .authorizer()
                        .authorize(principal, &req)?
                        .is_allow())
                })();
                if !matches!(allowed, Ok(true)) {
                    return full_response(
                        StatusCode::FORBIDDEN,
                        Bytes::from_static(b"AccessDenied"),
                    );
                }
                if bucket == "allowed-bucket" && decoded_key == "drain-gate" {
                    let gate = s3_gate.lock().take();
                    if let Some((started, release)) = gate {
                        started.notify_one();
                        release.notified().await;
                    }
                    return full_response(
                        StatusCode::OK,
                        Bytes::from_static(b"secret-allowed-data"),
                    );
                }
                let entry = state
                    .objects
                    .read()
                    .await
                    .get(&(bucket.to_owned(), decoded_key.clone()))
                    .cloned();
                match entry {
                    Some(MockS3Object::Plaintext(bytes)) => full_response(StatusCode::OK, bytes),
                    Some(MockS3Object::SseKms {
                        ciphertext,
                        key_byte,
                    }) => {
                        let plaintext: Vec<u8> = ciphertext.iter().map(|b| b ^ key_byte).collect();
                        let mut resp = full_response(StatusCode::OK, Bytes::from(plaintext));
                        resp.headers_mut().insert(
                            "x-amz-server-side-encryption",
                            HeaderValue::from_static("aws:kms"),
                        );
                        resp
                    }
                    None if bucket == "allowed-bucket" && decoded_key == "item.txt" => {
                        full_response(StatusCode::OK, Bytes::from_static(b"secret-allowed-data"))
                    }
                    None => full_response(StatusCode::NOT_FOUND, Bytes::from_static(b"NoSuchKey")),
                }
            }
        },
    ));
    Server { addr, stop, task }
}

fn full_response(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response
}

/// Spawn a minimal HTTP/1.1 server that advertises `Content-Length: declared_len` without
/// sending the body, so the client must reject based on the response header alone.
pub async fn spawn_oversized_content_length_s3(declared_len: u64) -> (String, JoinHandle<()>) {
    let listener = listen().await;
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

/// Spawn a minimal HTTP/1.1 server that streams `total_bytes` in chunked transfer encoding
/// without `Content-Length`, returning its origin URL and an atomic counter of bytes written
/// before the client aborts the connection.
pub async fn spawn_chunked_oversized_s3(
    total_bytes: usize,
    chunk_bytes: usize,
) -> (String, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = listen().await;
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

pub fn assert_status(response: &HttpResponse, expected: StatusCode) {
    assert_eq!(
        response.status,
        expected,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
}

pub fn json_body(response: &HttpResponse) -> Value {
    response.json().unwrap()
}

struct StoredMsg {
    seq: u64,
    id: String,
    receipt_handle: String,
    body: String,
    execution: Option<contracts::sqs::ExecutionAdmission>,
    receive_count: u32,
    first_receive_ms: Option<u64>,
    sent_ts_ms: u64,
    visible_at: tokio::time::Instant,
}

#[derive(Default)]
pub struct InMemorySqsPort {
    pub nacks: std::sync::atomic::AtomicUsize,
    pub lose_claim: std::sync::atomic::AtomicBool,
    pub lose_ack: std::sync::atomic::AtomicBool,
    pub acked: tokio::sync::Notify,
    pub acknowledged: parking_lot::Mutex<Vec<Option<contracts::sqs::ExecutionAdmission>>>,
    pub attempts: parking_lot::Mutex<Vec<u32>>,
    sent_ids: parking_lot::Mutex<std::collections::HashSet<(String, String)>>,
    seq: std::sync::atomic::AtomicU64,
    queues: parking_lot::Mutex<std::collections::BTreeMap<String, Vec<StoredMsg>>>,
    notify: tokio::sync::Notify,
}

impl SqsPort for InMemorySqsPort {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async move {
            assert!(
                contracts::sqs::is_function_system_queue(&req.namespace, &req.queue_name),
                "unexpected internal queue {}/{}",
                req.namespace,
                req.queue_name
            );
            let queue_url = format!("/{}/{}", req.namespace, req.queue_name);
            self.queues.lock().entry(queue_url.clone()).or_default();
            Ok(CreateQueueResp {
                queue_url,
                queue_arn: contracts::sqs::queue_gamja_arn(REGION, &req.namespace, &req.queue_name),
            })
        })
    }

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            let id = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            self.queues
                .lock()
                .entry(req.queue_url.clone())
                .or_default()
                .push(StoredMsg {
                    seq: id,
                    id: format!("msg-{id}"),
                    receipt_handle: format!("rh-{id}"),
                    body: req.message_body.clone(),
                    execution: None,
                    receive_count: 0,
                    first_receive_ms: None,
                    sent_ts_ms: model::time::now_ms(),
                    visible_at: tokio::time::Instant::now(),
                });
            self.notify.notify_waiters();
            Ok(SendMessageResp {
                message_id: format!("msg-{id}"),
                ..Default::default()
            })
        })
    }

    fn send_message_by_id<'a>(
        &'a self,
        req: &'a contracts::sqs::SendMessageByIdReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let key = (req.message.queue_url.clone(), req.dedup_id.clone());
            if self.sent_ids.lock().insert(key) {
                self.send_message(&req.message).await?;
            }
            Ok(())
        })
    }

    fn send_redriven_message<'a>(
        &'a self,
        req: &'a contracts::sqs::SendRedrivenMessageReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move { self.send_message(&req.message).await.map(|_| ()) })
    }

    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            let wait = Duration::from_secs(u64::from(req.wait_time_seconds.unwrap_or(0)));
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let now = tokio::time::Instant::now();
                let mut next_visible = None;
                {
                    let mut queues = self.queues.lock();
                    let msgs = queues.entry(req.queue_url.clone()).or_default();
                    let max = req.max_number_of_messages.unwrap_or(1) as usize;
                    let vis = Duration::from_secs(u64::from(req.visibility_timeout.unwrap_or(30)));
                    let mut out = Vec::new();
                    for msg in msgs.iter_mut() {
                        if out.len() >= max {
                            break;
                        }
                        if msg.visible_at <= now {
                            msg.receive_count += 1;
                            msg.receipt_handle = format!("rh-{}-{}", msg.seq, msg.receive_count);
                            let now_wall = model::time::now_ms();
                            let first = *msg.first_receive_ms.get_or_insert(now_wall);
                            msg.visible_at = now + vis;
                            let mut attributes = std::collections::BTreeMap::new();
                            attributes.insert(
                                "ApproximateReceiveCount".into(),
                                msg.receive_count.to_string(),
                            );
                            attributes.insert("SentTimestamp".into(), msg.sent_ts_ms.to_string());
                            attributes.insert(
                                "ApproximateFirstReceiveTimestamp".into(),
                                first.to_string(),
                            );
                            out.push(SqsMessage {
                                execution: msg.execution,
                                message_id: msg.id.clone(),
                                receipt_handle: msg.receipt_handle.clone(),
                                body: msg.body.clone(),
                                attributes,
                                ..Default::default()
                            });
                        } else if next_visible.is_none_or(|t| msg.visible_at < t) {
                            next_visible = Some(msg.visible_at);
                        }
                    }
                    if !out.is_empty() {
                        return Ok(ReceiveMessageResp { messages: out });
                    }
                }
                if now >= deadline {
                    return Ok(ReceiveMessageResp {
                        messages: Vec::new(),
                    });
                }
                let wake = next_visible.map_or(deadline, |t| t.min(deadline));
                let _ = tokio::time::timeout_at(wake, self.notify.notified()).await;
            }
        })
    }

    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(msgs) = self.queues.lock().get_mut(&req.queue_url) {
                if self
                    .lose_ack
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    let msg = msgs
                        .iter_mut()
                        .find(|m| m.receipt_handle == req.receipt_handle)
                        .unwrap();
                    msg.visible_at = tokio::time::Instant::now() + Duration::from_millis(50);
                    return Err(SqsError::internal("ack lost"));
                }
                if let Some(pos) = msgs
                    .iter()
                    .position(|m| m.receipt_handle == req.receipt_handle)
                {
                    self.acknowledged.lock().push(msgs.remove(pos).execution);
                    self.acked.notify_one();
                }
            }
            Ok(())
        })
    }

    fn claim_execution<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, contracts::sqs::ExecutionAdmission> {
        Box::pin(async move {
            let mut queues = self.queues.lock();
            let condition = req.execution.as_ref().unwrap();
            let now = tokio::time::Instant::now();
            let msg = queues
                .get_mut(&req.queue_url)
                .and_then(|msgs| {
                    msgs.iter_mut().find(|m| {
                        m.id == condition.message_id
                            && m.receipt_handle == req.receipt_handle
                            && m.visible_at > now
                    })
                })
                .ok_or_else(|| SqsError::internal("stale"))?;
            let admission = condition
                .admit(
                    msg.execution,
                    u64::from(msg.receive_count),
                    model::time::now_ms(),
                )
                .ok_or_else(|| SqsError::internal("rejected"))?;
            msg.execution = Some(admission);
            self.attempts.lock().push(admission.ordinal);
            if self
                .lose_claim
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                msg.visible_at = now + Duration::from_millis(50);
                return Err(SqsError::internal("claim reply lost"));
            }
            msg.visible_at = now + Duration::from_secs(u64::from(req.visibility_timeout));
            Ok(admission)
        })
    }
    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(msgs) = self.queues.lock().get_mut(&req.queue_url)
                && let Some(msg) = msgs
                    .iter_mut()
                    .find(|m| m.receipt_handle == req.receipt_handle)
            {
                self.nacks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                msg.visible_at = tokio::time::Instant::now()
                    + Duration::from_secs(u64::from(req.visibility_timeout));
                self.notify.notify_waiters();
            }
            Ok(())
        })
    }

    fn delete_queue<'a>(&'a self, _: &'a contracts::sqs::DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_url<'a>(
        &'a self,
        req: &'a contracts::sqs::GetQueueUrlReq,
    ) -> SqsFuture<'a, contracts::sqs::GetQueueUrlResp> {
        Box::pin(async move {
            Ok(contracts::sqs::GetQueueUrlResp {
                queue_url: format!("/{}/{}", req.namespace, req.queue_name),
            })
        })
    }
    fn get_queue_attributes<'a>(
        &'a self,
        _: &'a contracts::sqs::GetQueueAttributesReq,
    ) -> SqsFuture<'a, contracts::sqs::GetQueueAttributesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn set_queue_attributes<'a>(
        &'a self,
        _: &'a contracts::sqs::SetQueueAttributesReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn list_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn purge_queue<'a>(&'a self, _: &'a contracts::sqs::PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn send_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::SendMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::SendMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::DeleteMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::DeleteMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::ChangeMessageVisibilityBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn add_permission<'a>(&'a self, _: &'a contracts::sqs::AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn remove_permission<'a>(
        &'a self,
        _: &'a contracts::sqs::RemovePermissionReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn tag_queue<'a>(&'a self, _: &'a contracts::sqs::TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn untag_queue<'a>(&'a self, _: &'a contracts::sqs::UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queue_tags<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueueTagsReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueueTagsResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListDeadLetterSourceQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn start_message_move_task<'a>(
        &'a self,
        req: &'a contracts::sqs::StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, contracts::sqs::StartMessageMoveTaskResp> {
        Box::pin(async move {
            let (_, src_ns, src_name) = contracts::sqs::parse_queue_arn(&req.source_arn)?;
            let dest_arn = req
                .destination_arn
                .as_deref()
                .ok_or_else(|| SqsError::invalid_param("destination_arn required"))?;
            let (_, dst_ns, dst_name) = contracts::sqs::parse_queue_arn(dest_arn)?;
            let src_url = format!("/{src_ns}/{src_name}");
            let dst_url = format!("/{dst_ns}/{dst_name}");
            let mut queues = self.queues.lock();
            let moved: Vec<StoredMsg> = std::mem::take(queues.entry(src_url).or_default());
            let dest = queues.entry(dst_url).or_default();
            for mut msg in moved {
                let id = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                msg.seq = id;
                msg.id = format!("msg-{id}");
                msg.receipt_handle = format!("rh-{id}");
                msg.receive_count = 0;
                msg.execution = None;
                msg.first_receive_ms = None;
                msg.sent_ts_ms = model::time::now_ms();
                msg.visible_at = tokio::time::Instant::now();
                dest.push(msg);
            }
            self.notify.notify_waiters();
            Ok(contracts::sqs::StartMessageMoveTaskResp {
                task_handle: format!(
                    "stub-move-{}",
                    self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
                ),
            })
        })
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        _: &'a contracts::sqs::CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, contracts::sqs::CancelMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        _: &'a contracts::sqs::ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, contracts::sqs::ListMessageMoveTasksResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_authz_info<'a>(
        &'a self,
        _: &'a str,
    ) -> SqsFuture<'a, contracts::sqs::QueueAuthzInfo> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn peek_messages<'a>(
        &'a self,
        req: &'a contracts::sqs::PeekMessagesReq,
    ) -> SqsFuture<'a, contracts::sqs::PeekMessagesResp> {
        Box::pin(async move {
            let after_seq = match req.cursor.as_deref() {
                None => 0u64,
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| SqsError::invalid_param("Invalid peek cursor"))?,
            };
            let max = req.max_number_of_messages.unwrap_or(10).clamp(1, 100) as usize;
            let queues = self.queues.lock();
            let msgs = queues.get(&req.queue_url);
            let mut out = Vec::new();
            let mut has_more = false;
            if let Some(msgs) = msgs {
                for msg in msgs.iter().filter(|m| m.seq > after_seq) {
                    if out.len() >= max {
                        has_more = true;
                        break;
                    }
                    let mut attributes = std::collections::BTreeMap::new();
                    attributes.insert("SentTimestamp".into(), msg.sent_ts_ms.to_string());
                    attributes.insert(
                        "ApproximateReceiveCount".into(),
                        msg.receive_count.to_string(),
                    );
                    if let Some(first) = msg.first_receive_ms {
                        attributes
                            .insert("ApproximateFirstReceiveTimestamp".into(), first.to_string());
                    }
                    out.push(contracts::sqs::PeekedSqsMessage {
                        cursor: msg.seq.to_string(),
                        message: SqsMessage {
                            message_id: msg.id.clone(),
                            receipt_handle: String::new(),
                            body: msg.body.clone(),
                            attributes,
                            ..Default::default()
                        },
                    });
                }
            }
            let next_cursor = has_more
                .then(|| out.last().map(|m| m.cursor.clone()))
                .flatten();
            Ok(contracts::sqs::PeekMessagesResp {
                messages: out,
                next_cursor,
            })
        })
    }
    fn claim_message_by_cursor<'a>(
        &'a self,
        req: &'a contracts::sqs::ClaimMessageByCursorReq,
    ) -> SqsFuture<'a, contracts::sqs::ClaimMessageByCursorResp> {
        Box::pin(async move {
            let seq = req
                .cursor
                .parse::<u64>()
                .map_err(|_| SqsError::invalid_param("Invalid peek cursor"))?;
            let vis = u64::from(req.visibility_timeout.unwrap_or(30));
            let now = tokio::time::Instant::now();
            let mut queues = self.queues.lock();
            let Some(msg) = queues.get_mut(&req.queue_url).and_then(|msgs| {
                msgs.iter_mut()
                    .find(|m| m.seq == seq && m.id == req.message_id && m.visible_at <= now)
            }) else {
                return Ok(contracts::sqs::ClaimMessageByCursorResp { message: None });
            };
            msg.visible_at = now + Duration::from_secs(vis);
            let mut attributes = std::collections::BTreeMap::new();
            attributes.insert("SentTimestamp".into(), msg.sent_ts_ms.to_string());
            attributes.insert(
                "ApproximateReceiveCount".into(),
                msg.receive_count.to_string(),
            );
            Ok(contracts::sqs::ClaimMessageByCursorResp {
                message: Some(SqsMessage {
                    message_id: msg.id.clone(),
                    receipt_handle: msg.receipt_handle.clone(),
                    body: msg.body.clone(),
                    attributes,
                    ..Default::default()
                }),
            })
        })
    }
}

async fn mock_sqs(
    authority: Arc<Authority>,
    deliveries: Arc<parking_lot::Mutex<Vec<(String, Value)>>>,
    denied: Arc<parking_lot::Mutex<Vec<String>>>,
    peer_roles: Arc<parking_lot::Mutex<Vec<PeerRole>>>,
    tls: Option<gateway_kit::http::ClusterTlsSlot>,
) -> Server {
    let listener = listen().await;
    let addr = listener.local_addr().unwrap();
    let (stop, stopping) = watch::channel(false);
    let handler = move |request: http::Request<hyper::body::Incoming>, _| {
        let authority = Arc::clone(&authority);
        let deliveries = Arc::clone(&deliveries);
        let denied = Arc::clone(&denied);
        let peer_roles = Arc::clone(&peer_roles);
        async move {
            let (parts, body) = request.into_parts();
            if let Some(peer) = verified_peer(&parts.extensions) {
                peer_roles.lock().push(peer.role);
            }
            let budget = Arc::new(BodyByteBudget::new(512 * 1024));
            let body = collect_budgeted_body(
                body,
                parse_content_length(&parts.headers),
                512 * 1024,
                &budget,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let signature = authority
                .verify_sigv4_session(
                    SigV4Request {
                        method: parts.method.as_str(),
                        path: parts.uri.path(),
                        query: parts.uri.query().unwrap_or_default(),
                        headers: &parts.headers,
                        body: &body,
                    },
                    REGION,
                    &["sqs"],
                )
                .await;
            let (status, resp_body) = match signature {
                Ok((key, _)) if key.starts_with("ASIA") => {
                    assert_eq!(parts.headers[amz::TARGET], "AmazonSQS.SendMessage");
                    let token = parts
                        .headers
                        .get(amz::SECURITY_TOKEN)
                        .unwrap()
                        .to_str()
                        .unwrap();
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    let queue_url = parsed["QueueUrl"].as_str().unwrap();
                    let (ns, queue_name) =
                        contracts::sqs::parse_queue_url_parts(queue_url, "root").unwrap();
                    let resource = contracts::sqs::queue_gamja_arn(REGION, &ns, &queue_name);
                    if authority
                        .authorize(&key, Some(token), "sqs:SendMessage", &resource)
                        .await
                        .unwrap()
                    {
                        if queue_name == "deleted-dest" {
                            (
                                StatusCode::BAD_REQUEST,
                                r#"{"__type":"AWS.SimpleQueueService.NonExistentQueue","message":"The specified queue does not exist."}"#,
                            )
                        } else {
                            let msg_body: Value =
                                serde_json::from_str(parsed["MessageBody"].as_str().unwrap())
                                    .unwrap();
                            deliveries.lock().push((resource, msg_body));
                            (StatusCode::OK, r#"{"MessageId":"dest-1"}"#)
                        }
                    } else {
                        denied.lock().push(resource);
                        (
                            StatusCode::FORBIDDEN,
                            r#"{"__type":"AccessDeniedException"}"#,
                        )
                    }
                }
                _ => (StatusCode::UNAUTHORIZED, r#"{"__type":"InvalidSignature"}"#),
            };
            let mut response = Response::new(Full::new(Bytes::from_static(resp_body.as_bytes())));
            *response.status_mut() = status;
            response
        }
    };
    let task = match tls {
        // Same allowlist as the real gw-sqs `:8085` listener.
        Some(tls) => tokio::spawn(serve_api_http(
            listener,
            Some(tls),
            HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_secs(5))
                .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction]),
            stopping,
            handler,
        )),
        None => tokio::spawn(serve_http1(
            listener,
            Http1ServerConfig {
                max_connections: 8,
                header_timeout: Duration::from_secs(5),
                drain_timeout: Duration::from_secs(5),
            },
            stopping,
            handler,
        )),
    };
    Server { addr, stop, task }
}
