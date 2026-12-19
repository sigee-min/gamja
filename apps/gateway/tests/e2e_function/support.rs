use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    static_key::{CreateStaticKeyRequest, StaticKeyCreated},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    authz::LAMBDA_SERVICE_PRINCIPAL,
    events::{TraceCloudEvent, TraceEventPublisher},
    headers::amz,
    table::{
        PlatformTableClient, TablePort,
        platform_specs::{FUNCTION_INVOCATIONS_TABLE, function_platform_table_specs},
    },
};
use contracts_test_support::{MemObjects, MemTable};
use function::{
    FunctionResult,
    dlq::{
        DeadLetterQueue, DeadLetterSummary, ListDeadLettersResponse, RedriveDeadLettersResponse,
    },
    ports::{AsyncInvocationDelivery, AsyncInvocationQueue},
    record::AsyncInvocationEnvelope,
    store::PlatformFunctionMetadataStore,
};
use gamja_gateway::function::{
    FunctionGatewayConfig,
    gateway::{
        AsyncWorkerConfig, AsyncWorkerPool, FunctionGatewayApp, GatewayService,
        GatewayServiceExtras, IdVaultRoleAssumer, build_service_with_events, serve_http,
    },
};
use gateway_kit::{
    http::{ClusterHttpClient, ClusterHttpClientConfig, PeerRole, test_support::ClusterTestPki},
    sigv4::GatewaySigV4Authorizer,
};
use http::{HeaderValue, Method, StatusCode};
use rawzip::ZipArchiveWriter;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::http_client::{HttpClient, HttpRequest, HttpResponse};

use gateway_kit::http::test_support::id_vault::MockIdVault;

pub const FUNCTIONS: &str = "/2015-03-31/functions";
#[allow(dead_code)]
pub const EVENT_INVOKE_FUNCTIONS: &str = "/2019-09-25/functions";
pub const ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";
#[allow(dead_code)]
pub const UNTRUSTED_ROLE: &str = "arn:gamja:iam::root:role/ec2-exec";
pub const PUBLIC_ORIGIN: &str = "http://127.0.0.1:8087";
pub const REGION: &str = "us-east-1";
pub(crate) const PASSWORD: &str = "Lambda-E2E-admin-2026!";

#[allow(dead_code)]
#[derive(Default)]
pub struct FixtureHooks {
    pub namespace: Option<String>,
    pub boundary_policy: Option<Value>,
    pub s3_resources: Vec<String>,
    pub exec_role_statements: Vec<Value>,
    pub cluster: Option<Arc<ClusterTestPki>>,
    pub plane_clock: Option<Arc<dyn model::time::Clock>>,
}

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

#[allow(dead_code)]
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

/// Minimal in-process async queue for non-SQS unit/trace fixtures (`gamja-gw-function` and
/// `gamja-console` library tests cannot depend on `sqs` under `tools/ci/dag.py`). Cross-gateway
/// SQS/S3 async E2E suites run against real `sqs::SqsEngine`, `gamja-gw-sqs`, and `s3::Gateway`
/// in `apps/gateway-e2e`.
#[derive(Default)]
struct LocalAsyncQueue {
    seq: AtomicU64,
    dedup: parking_lot::Mutex<std::collections::HashSet<String>>,
    pending: parking_lot::Mutex<VecDeque<(String, AsyncInvocationEnvelope)>>,
    dead_letters: parking_lot::Mutex<Vec<(String, String, AsyncInvocationEnvelope)>>,
    notify: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl DeadLetterQueue for LocalAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        namespace: &str,
        envelope: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        let id = format!("dlq-{}", self.seq.fetch_add(1, Ordering::Relaxed) + 1);
        self.dead_letters
            .lock()
            .push((id, namespace.to_owned(), envelope));
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        _page: Option<&str>,
        page_size: usize,
    ) -> FunctionResult<ListDeadLettersResponse> {
        let dead_letters = self
            .dead_letters
            .lock()
            .iter()
            .filter(|(_, ns, env)| {
                ns == namespace && function.is_none_or(|f| env.function_name == f)
            })
            .take(page_size)
            .map(|(id, _, env)| DeadLetterSummary {
                message_id: id.clone(),
                request_id: env.request_id.clone(),
                function_name: env.function_name.clone(),
                qualifier: env.qualifier.clone(),
                enqueued_at_ms: env.enqueued_at_ms,
                failure: env.failure.clone(),
            })
            .collect();
        Ok(ListDeadLettersResponse {
            dead_letters,
            next_page: None,
        })
    }

    async fn redrive_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        max_messages: Option<usize>,
        _page: Option<&str>,
    ) -> FunctionResult<RedriveDeadLettersResponse> {
        let mut moved = 0u64;
        let mut remaining = Vec::new();
        {
            let mut dlq = self.dead_letters.lock();
            let mut pending = self.pending.lock();
            for (id, ns, mut env) in dlq.drain(..) {
                let matches = ns == namespace && function.is_none_or(|f| env.function_name == f);
                let under = max_messages.is_none_or(|m| (moved as usize) < m);
                if matches && under {
                    env.failure = None;
                    env.attempt = 0;
                    let rh = format!("rh-{}", self.seq.fetch_add(1, Ordering::Relaxed) + 1);
                    pending.push_back((rh, env));
                    moved += 1;
                } else {
                    remaining.push((id, ns, env));
                }
            }
            *dlq = remaining;
        }
        if moved > 0 {
            self.notify.notify_waiters();
        }
        Ok(RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(moved),
            next_page: None,
        })
    }
}

#[async_trait::async_trait]
impl AsyncInvocationQueue for LocalAsyncQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        let rh = format!("rh-{}", self.seq.fetch_add(1, Ordering::Relaxed) + 1);
        self.pending.lock().push_back((rh, envelope));
        self.notify.notify_waiters();
        Ok(())
    }

    async fn enqueue_by_id(
        &self,
        envelope: AsyncInvocationEnvelope,
        dedup_id: &str,
    ) -> FunctionResult<()> {
        if self.dedup.lock().insert(dedup_id.to_owned()) {
            self.enqueue(envelope).await?;
        }
        Ok(())
    }

    async fn claim_execution(
        &self,
        _delivery: &AsyncInvocationDelivery,
        _expires_at_ms: u64,
        _max_attempts: u32,
        _visibility_timeout: u32,
    ) -> FunctionResult<contracts::sqs::ExecutionAdmission> {
        let now = model::time::now_ms();
        Ok(contracts::sqs::ExecutionAdmission {
            ordinal: 1,
            first_ms: now,
            last_ms: now,
            receipt_gen: 1,
        })
    }

    async fn poll(
        &self,
        max_messages: usize,
        wait_time_secs: u32,
        _visibility_timeout_secs: u32,
    ) -> FunctionResult<Vec<AsyncInvocationDelivery>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(wait_time_secs));
        loop {
            let notified = self.notify.notified();
            {
                let mut pending = self.pending.lock();
                if !pending.is_empty() {
                    let mut out = Vec::new();
                    while out.len() < max_messages {
                        let Some((receipt_handle, envelope)) = pending.pop_front() else {
                            break;
                        };
                        out.push(AsyncInvocationDelivery {
                            message_id: receipt_handle.clone(),
                            last_attempt_ms: None,
                            receipt_handle,
                            envelope,
                        });
                    }
                    return Ok(out);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(Vec::new());
            }
            let _ = tokio::time::timeout_at(deadline, notified).await;
        }
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

pub struct Fixture {
    #[allow(dead_code)]
    pub traces: tokio::sync::broadcast::Sender<TraceCloudEvent>,
    gateway: Server,
    /// Mock `gamja-id` that mints and revokes every execution-role session over cluster mTLS.
    pub id_vault: MockIdVault,
    workers: Option<AsyncWorkerPool>,
    /// Cluster PKI of a [`Fixture::start_clustered`] fixture (gateway served over h2 mTLS).
    #[allow(dead_code)]
    pub cluster: Option<Arc<ClusterTestPki>>,
    edge_client: Option<ClusterHttpClient>,
    origin: String,
    pub service: Arc<GatewayService>,
    pub app: Arc<FunctionGatewayApp>,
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
        Self::start_with_caller(pass_role, Self::default_test_config(), None, None).await
    }

    pub fn default_test_config() -> FunctionGatewayConfig {
        let mut cfg = FunctionGatewayConfig::default();
        cfg.base.metrics_bind = None;
        cfg
    }

    pub async fn start_with_config(config: FunctionGatewayConfig) -> Self {
        Self::start_with_caller(PassRole::Lambda, config, None, None).await
    }

    /// Serve the gateway over cluster h2 mTLS (`PeerRole::GatewayFunction` leaf).
    #[allow(dead_code)]
    pub async fn start_clustered() -> Self {
        let pki = Arc::new(ClusterTestPki::new());
        Self::start_with_caller(
            PassRole::Lambda,
            Self::default_test_config(),
            Some(pki),
            None,
        )
        .await
    }

    async fn start_with_caller(
        pass_role: PassRole,
        config: FunctionGatewayConfig,
        cluster: Option<Arc<ClusterTestPki>>,
        plane_clock: Option<Arc<dyn model::time::Clock>>,
    ) -> Self {
        Self::start_with_setup(
            pass_role,
            config,
            FixtureHooks {
                cluster,
                plane_clock,
                ..Default::default()
            },
            |_, _, config| async move { (config, None, ()) },
        )
        .await
        .0
    }

    #[allow(dead_code)]
    pub async fn start_with_setup<B, F, Fut>(
        pass_role: PassRole,
        mut config: FunctionGatewayConfig,
        hooks: FixtureHooks,
        setup_backends: F,
    ) -> (Self, B)
    where
        F: FnOnce(Arc<Authority>, Option<Arc<ClusterTestPki>>, FunctionGatewayConfig) -> Fut,
        Fut: std::future::Future<
                Output = (
                    FunctionGatewayConfig,
                    Option<Arc<dyn AsyncInvocationQueue>>,
                    B,
                ),
            >,
    {
        let namespace = hooks.namespace.as_deref().unwrap_or("root");
        let cluster = hooks.cluster;
        let fn_slot = cluster
            .as_ref()
            .map(|pki| pki.slot(PeerRole::GatewayFunction, "gw-function-0"));
        let table = Arc::new(MemTable::new());
        let tables = PlatformTableClient::from_unified(table.clone());
        let mut auth_cfg = Config::new(PUBLIC_ORIGIN).unwrap();
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password = Some(PASSWORD.to_owned().into());
        let authority = Authority::new(tables.clone(), auth_cfg).await.unwrap();
        setup_roles(
            &authority,
            namespace,
            hooks.boundary_policy.as_ref(),
            &hooks.exec_role_statements,
        );
        let s3_refs: Vec<&str> = hooks.s3_resources.iter().map(String::as_str).collect();
        let key = caller_key(&authority, pass_role, namespace, &s3_refs).await;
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
        let (mut config, custom_queue, backends) =
            setup_backends(authority.clone(), cluster.clone(), config).await;
        let listener = listen().await;
        let addr = listener.local_addr().unwrap();
        config.runtime.max_isolates = 1;
        config.runtime.max_async_workers = 1;
        let objects = Arc::new(MemObjects::new());
        let metadata = PlatformFunctionMetadataStore::new(tables).unwrap();
        let async_queue: Arc<dyn AsyncInvocationQueue> =
            custom_queue.unwrap_or_else(|| Arc::new(LocalAsyncQueue::default()));
        let (traces, _) = tokio::sync::broadcast::channel(16);
        let service = build_service_with_events(
            &config,
            metadata,
            objects.clone(),
            assumer,
            super::sandbox_worker(),
            async_queue,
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
                error_backoff: Duration::from_millis(25),
            },
        );
        let verifier =
            GatewaySigV4Authorizer::new(REGION, &["lambda"], 300, Some(authority.clone()));
        let app = match hooks.plane_clock {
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
        (
            Self {
                traces,
                gateway: Server { addr, stop, task },
                id_vault,
                workers: Some(workers),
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
                service,
                app,
                authority,
                client: HttpClient::new(Default::default()).unwrap(),
                key,
                table,
                objects,
            },
            backends,
        )
    }

    #[allow(dead_code)]
    pub fn take_workers(&mut self) -> Option<AsyncWorkerPool> {
        self.workers.take()
    }

    #[allow(dead_code)]
    pub fn http_client(&self) -> &HttpClient {
        &self.client
    }

    pub fn authority(&self) -> &Arc<Authority> {
        &self.authority
    }

    pub async fn connect_stack(
        &mut self,
    ) -> (
        transport::ServerHandle,
        Arc<gateway_kit::http::test_support::stack::Boundary>,
    ) {
        self.connect_stack_with_config(Self::default_test_config())
            .await
    }

    #[allow(dead_code)]
    pub async fn connect_stack_with_config(
        &mut self,
        config: FunctionGatewayConfig,
    ) -> (
        transport::ServerHandle,
        Arc<gateway_kit::http::test_support::stack::Boundary>,
    ) {
        let tables = PlatformTableClient::from_unified(self.table.clone());
        let owner =
            gateway_kit::http::test_support::stack::Boundary::new(self.authority.clone(), tables);
        let (pool, server) = owner.serve(PeerRole::GatewayFunction).unwrap();
        let mut verifier =
            GatewaySigV4Authorizer::new(REGION, &["lambda"], 300, Some(self.authority.clone()));
        verifier.stack_pool = Some(pool);
        let app = FunctionGatewayApp::new(self.service.clone(), verifier, &config).unwrap();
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
        (server, owner)
    }

    pub fn table(&self) -> &Arc<MemTable> {
        &self.table
    }

    pub fn access_key(&self) -> &str {
        &self.key.access_key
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
        self.sign_with_key(key, &mut request, path);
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
        self.sign_with_key(&self.key, request, target);
    }

    fn sign_with_key(&self, key: &StaticKeyCreated, request: &mut HttpRequest, target: &str) {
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
                access_key: &key.access_key,
                secret_key: key.secret_access_key.expose_secret(),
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
    #[allow(dead_code)]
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

fn setup_roles(
    authority: &Authority,
    namespace: &str,
    boundary_policy: Option<&Value>,
    exec_statements: &[Value],
) {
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
    let inline_policy_json = (!exec_statements.is_empty())
        .then(|| json!({"Version": "2012-10-17", "Statement": exec_statements}).to_string());
    for (name, service) in [
        ("lambda-exec", LAMBDA_SERVICE_PRINCIPAL),
        ("ec2-exec", "ec2.amazonaws.com"),
    ] {
        store
            .upsert_role(
                &root,
                UpsertRoleInput {
                    namespace: namespace.into(),
                    name: name.into(),
                    description: None,
                    trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                        "Effect":"Allow", "Principal":{"Service":service}, "Action":"sts:AssumeRole",
                    }]})
                    .to_string(),
                    attached_policies: vec![],
                    inline_policy_json: inline_policy_json.clone(),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
    }
}

async fn caller_key(
    authority: &Authority,
    pass_role: PassRole,
    namespace: &str,
    s3_resources: &[&str],
) -> StaticKeyCreated {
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
    create_namespaced_static_key(authority, namespace, "caller", "lambda-e2e", policy_json).await
}

pub async fn create_namespaced_static_key(
    authority: &Authority,
    namespace: &str,
    role_name: &str,
    key_name: &str,
    policy_json: String,
) -> StaticKeyCreated {
    let role_arn = if namespace != "root" {
        let root = ActorAuthority::root();
        authority
            .authz_store()
            .upsert_role(
                &root,
                UpsertRoleInput {
                    namespace: namespace.into(),
                    name: role_name.into(),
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
        Some(format!("arn:gamja:iam::{namespace}:role/{role_name}"))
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
                name: key_name.into(),
                namespace: None,
                role_arn,
                policy_json: Some(policy_json),
                ..Default::default()
            },
        )
        .await
        .unwrap()
}

pub fn bind_execution_role_table(table: &Arc<MemTable>) {
    use contracts::table::{
        AttributeValue::S, GetItemReq, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort,
        platform_specs::auth_policies_spec,
    };
    let table_id = PlatformTableClient::from_unified(table.clone())
        .ensure_table(&auth_policies_spec())
        .unwrap();
    let mut item = table
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("ns:root".into()),
                sk: Some(KeyScalar::String("role/lambda-exec".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    item.insert("stack_owner".into(), S(format!("{ROLE}/1")));
    table
        .put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

/// Send only headers. Hyper sends 100 Continue when the gateway first polls the body.
pub async fn begin_raw_body(
    addr: SocketAddr,
    request: &HttpRequest,
    path: &str,
    length: Option<usize>,
) -> tokio::io::BufReader<tokio::net::TcpStream> {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut head = format!(
        "{} {path} HTTP/1.1\r\nHost: {addr}\r\nExpect: 100-continue\r\n",
        request.method,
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
    tokio::io::BufReader::new(stream)
}

pub async fn read_raw_head(
    stream: &mut tokio::io::BufReader<tokio::net::TcpStream>,
) -> (String, http::HeaderMap) {
    use tokio::io::AsyncBufReadExt;
    tokio::time::timeout(Duration::from_secs(3), async {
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
