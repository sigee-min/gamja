//! Stateful `gamja-gw-sqs` HTTP/1.1 + cluster HTTP/2 integration tests backed by the real
//! `sqs::SqsEngine` over `MemTable` + isolated `volume::Store` (retiring `StubSqsBackend`).

use auth::sigv4::SigV4Credentials;
use bytes::Bytes;
use contracts::{
    sqs::{
        AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
        ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp,
        ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq,
        DeleteMessageBatchResp, DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq,
        GetQueueAttributesResp, GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq,
        ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq, ListMessageMoveTasksResp,
        ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp, PurgeQueueReq,
        QueueAuthzInfo, ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq,
        SendMessageBatchReq, SendMessageBatchResp, SendMessageReq, SendMessageResp,
        SetQueueAttributesReq, SqsError, SqsFuture, SqsPort, StartMessageMoveTaskReq,
        StartMessageMoveTaskResp, TagQueueReq, UntagQueueReq,
    },
    test_support::{MemSlab, MemTable},
};
use gamja_gateway::sqs::{
    SqsGatewayConfig,
    auth_sigv4::SigV4Verifier,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits, serve_http},
};
use gateway_kit::{
    PlaneBudgetLimits, PlaneIsolation, PlaneIsolationLimits,
    http::{
        ClusterHttpClient, ClusterHttpClientConfig,
        test_support::{
            ClusterTestPki, SignedCall, assert_authorizer_request_id, assert_cluster_api_contract,
            attach_edge_request_id, h2_send, signed_h2_request, static_key_authority,
        },
    },
};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use pki::PeerRole;
use sqs::{SqsConfig, SqsEngine};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinHandle,
};

const SQS_JSON_CONTENT_TYPE: &str = "application/x-amz-json-1.0";
const FORM: &str = "application/x-www-form-urlencoded";

fn default_max_inflight_response_bytes() -> usize {
    SqsGatewayConfig::default().max_inflight_response_bytes
}

struct AsyncGate {
    release: Mutex<Option<oneshot::Receiver<()>>>,
    entered: Notify,
    entered_flag: AtomicBool,
}

impl AsyncGate {
    fn new() -> Self {
        Self {
            release: Mutex::new(None),
            entered: Notify::new(),
            entered_flag: AtomicBool::new(false),
        }
    }

    fn arm(&self) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        self.entered_flag.store(false, Ordering::Release);
        *self.release.lock() = Some(rx);
        tx
    }

    async fn maybe_wait(&self) {
        let rx = self.release.lock().take();
        if let Some(rx) = rx {
            self.entered_flag.store(true, Ordering::Release);
            self.entered.notify_waiters();
            let _ = rx.await;
        }
    }

    async fn wait_entered(&self) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while !self.entered_flag.load(Ordering::Acquire) {
                self.entered.notified().await;
            }
        })
        .await
        .expect("timed out waiting for AsyncGate::maybe_wait");
    }
}

/// Real `sqs::SqsEngine` backed by `MemTable` + isolated `TempDir` volume image, with targeted
/// fault/observation controls (`lookup_error`, `sends`, optional CP/DP gates).
struct RealSqsBackend {
    _dir: tempfile::TempDir,
    engine: Arc<SqsEngine>,
    lookup_error: Mutex<Option<SqsError>>,
    sends: AtomicUsize,
    get_queue_url_calls: AtomicUsize,
    dp_gate: Option<Arc<AsyncGate>>,
    cp_gate: Option<Arc<AsyncGate>>,
}

impl RealSqsBackend {
    fn new() -> Self {
        Self::with_clock(Arc::new(model::time::SystemClock))
    }

    fn with_clock(clock: Arc<dyn model::time::Clock>) -> Self {
        let dir = tempfile::tempdir().expect("create sqs_gateway tempdir");
        let group = volume::device::Group::create_image(dir.path().join("sqs.img"), 16 << 20)
            .expect("create sqs_gateway image");
        let store =
            Arc::new(volume::Store::new(group, volume::Limits::default()).expect("open sqs store"));
        let tables = Arc::new(MemTable::new());
        let engine = SqsEngine::open_with_clock(
            store,
            Arc::new(MemSlab::default()),
            tables.clone(),
            tables,
            SqsConfig::default(),
            clock,
        );
        Self {
            _dir: dir,
            engine,
            lookup_error: Mutex::new(None),
            sends: AtomicUsize::new(0),
            get_queue_url_calls: AtomicUsize::new(0),
            dp_gate: None,
            cp_gate: None,
        }
    }

    fn with_gates(dp_gate: Arc<AsyncGate>, cp_gate: Arc<AsyncGate>) -> Self {
        Self {
            dp_gate: Some(dp_gate),
            cp_gate: Some(cp_gate),
            ..Self::new()
        }
    }
}

impl SqsPort for RealSqsBackend {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        self.engine.create_queue(req)
    }
    fn delete_queue<'a>(&'a self, req: &'a DeleteQueueReq) -> SqsFuture<'a, ()> {
        self.engine.delete_queue(req)
    }
    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        self.get_queue_url_calls.fetch_add(1, Ordering::Relaxed);
        self.engine.get_queue_url(req)
    }
    fn get_queue_attributes<'a>(
        &'a self,
        req: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp> {
        self.engine.get_queue_attributes(req)
    }
    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        self.engine.set_queue_attributes(req)
    }
    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async move {
            if let Some(gate) = &self.cp_gate {
                gate.maybe_wait().await;
            }
            self.engine.list_queues(req).await
        })
    }
    fn purge_queue<'a>(&'a self, req: &'a PurgeQueueReq) -> SqsFuture<'a, ()> {
        self.engine.purge_queue(req)
    }
    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            self.sends.fetch_add(1, Ordering::Relaxed);
            if let Some(gate) = &self.dp_gate {
                gate.maybe_wait().await;
            }
            self.engine.send_message(req).await
        })
    }
    fn send_message_batch<'a>(
        &'a self,
        req: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp> {
        self.engine.send_message_batch(req)
    }
    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        self.engine.receive_message(req)
    }
    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        self.engine.delete_message(req)
    }
    fn delete_message_batch<'a>(
        &'a self,
        req: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp> {
        self.engine.delete_message_batch(req)
    }
    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        self.engine.change_message_visibility(req)
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp> {
        self.engine.change_message_visibility_batch(req)
    }
    fn add_permission<'a>(&'a self, req: &'a AddPermissionReq) -> SqsFuture<'a, ()> {
        self.engine.add_permission(req)
    }
    fn remove_permission<'a>(&'a self, req: &'a RemovePermissionReq) -> SqsFuture<'a, ()> {
        self.engine.remove_permission(req)
    }
    fn tag_queue<'a>(&'a self, req: &'a TagQueueReq) -> SqsFuture<'a, ()> {
        self.engine.tag_queue(req)
    }
    fn untag_queue<'a>(&'a self, req: &'a UntagQueueReq) -> SqsFuture<'a, ()> {
        self.engine.untag_queue(req)
    }
    fn list_queue_tags<'a>(
        &'a self,
        req: &'a ListQueueTagsReq,
    ) -> SqsFuture<'a, ListQueueTagsResp> {
        self.engine.list_queue_tags(req)
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        req: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp> {
        self.engine.list_dead_letter_source_queues(req)
    }
    fn start_message_move_task<'a>(
        &'a self,
        req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        self.engine.start_message_move_task(req)
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        req: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp> {
        self.engine.cancel_message_move_task(req)
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        req: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp> {
        self.engine.list_message_move_tasks(req)
    }
    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async move {
            if let Some(err) = self.lookup_error.lock().take() {
                return Err(err);
            }
            self.engine.get_queue_authz_info(queue_url).await
        })
    }
}

async fn read_http_response(stream: &mut TcpStream) -> (u16, String, String) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) && !raw.is_empty() =>
            {
                break;
            }
            Err(err) => panic!("failed to read HTTP response: {err}"),
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head.to_owned(), resp_body.to_owned())
}

fn sign_v4(
    credentials: SigV4Credentials<'_>,
    method: &str,
    path: &str,
    host: &str,
    amz_date: &str,
    target: Option<&str>,
    body: &[u8],
) -> String {
    let payload_hash = auth::sigv4::sha256_hex(body);
    let mut headers = vec![
        ("host", host),
        (
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.as_str(),
        ),
        (contracts::headers::amz::DATE, amz_date),
    ];
    if let Some(t) = target {
        headers.push((contracts::headers::amz::TARGET, t));
    }
    auth::sigv4::sign_v4(
        credentials,
        method,
        path,
        "",
        &headers,
        amz_date,
        &payload_hash,
    )
}

async fn send_signed_http(
    addr: SocketAddr,
    ak: &str,
    sk: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let host = addr.to_string();
    let amz_date = model::time::format_amz_date(model::time::now_secs());
    let target = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Amz-Target"))
        .map(|(_, v)| *v);
    let payload_hash = auth::sigv4::sha256_hex(body);
    let auth_header = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sqs",
        },
        "POST",
        path,
        &host,
        &amz_date,
        target,
        body,
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "X-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {payload_hash}\r\nAuthorization: {auth_header}\r\n\r\n"
    ));
    stream.write_all(req.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
    read_http_response(&mut stream).await
}

async fn make_sqs_test_authority() -> (Arc<auth::Authority>, String, String) {
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    make_sqs_test_authority_with_tables(tables).await
}

async fn make_sqs_test_authority_with_tables(
    tables: contracts::table::PlatformTableClient,
) -> (Arc<auth::Authority>, String, String) {
    let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password = Some("GwSqs-Test-Admin-1234!".to_owned().into());
    let authority = auth::Authority::new(tables, cfg).await.unwrap();
    let sess = authority
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Test-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let created = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-sqs-test-key".into(),
                description: "gw-sqs integration test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}"#
                        .to_owned(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    (
        authority,
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

#[tokio::test]
async fn cluster_h2_listener_contract() {
    let (authority, ak, sk) = static_key_authority(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"},{"Effect":"Deny","Action":"sqs:CreateQueue","Resource":"*"}]}"#,
    )
    .await;
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::new());
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(8)).unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 1024 * 1024,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let pki = ClusterTestPki::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(serve_http(
        listener,
        Some(pki.slot(PeerRole::GatewaySqs, "gw-sqs-0")),
        app,
        8,
        Duration::from_secs(5),
        Duration::from_millis(200),
        stop_rx,
    ));
    let call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "sqs",
        region: "us-east-1",
        headers: &[
            ("x-amz-target", "AmazonSQS.ListQueues"),
            ("content-type", SQS_JSON_CONTENT_TYPE),
        ],
        body: b"{}",
    };
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::GatewayFunction,
        PeerRole::GatewayS3,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| resp.status() == StatusCode::OK,
    )
    .await;

    let function = ClusterHttpClient::new(
        Some(pki.slot(PeerRole::GatewayFunction, "gw-function-0")),
        ClusterHttpClientConfig::default(),
    );
    let mut req = signed_h2_request(addr.port(), &ak, &sk, &call);
    *req.version_mut() = http::Version::HTTP_11;
    let resp = function.send(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let edge = pki.slot(PeerRole::Edge, "request-id-edge");
    let denied_call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "sqs",
        region: "us-east-1",
        headers: &[
            ("x-amz-target", "AmazonSQS.CreateQueue"),
            ("content-type", SQS_JSON_CONTENT_TYPE),
        ],
        body: br#"{"QueueName":"protected"}"#,
    };
    let mut denied = signed_h2_request(addr.port(), &ak, &sk, &denied_call);
    let id = attach_edge_request_id(&mut denied);
    let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
    let denied = h2_send(&edge, addr, denied).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{denied:?}");
    assert_eq!(denied.headers()["x-amzn-requestid"], id.as_str());
    let body: serde_json::Value = serde_json::from_slice(denied.body()).unwrap();
    assert_eq!(body["RequestId"], id);
    assert!(
        body["__type"]
            .as_str()
            .unwrap()
            .ends_with("AccessDeniedException")
    );
    assert_authorizer_request_id(&capture, &id, "sqs:CreateQueue", None);

    let _ = stop_tx.send(true);
    let _ = server.await;
}

struct Key {
    ak: String,
    sk: String,
    token: Option<String>,
}

fn sqs_policy(resource: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"sqs:*","Resource":"{resource}"}}]}}"#
    )
}

async fn tenant_a_session(authority: &auth::Authority, role: &str, resource: &str) -> Key {
    use auth::authz::{ActorAuthority, UpsertPolicyInput, UpsertRoleInput};
    let actor = ActorAuthority::root();
    let store = authority.authz_store();
    store
        .upsert_policy(
            &actor,
            UpsertPolicyInput {
                namespace: "tenant-a".into(),
                name: role.into(),
                description: None,
                policy_json: sqs_policy(resource),
            },
        )
        .unwrap();
    store
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "tenant-a".into(),
                name: role.into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![format!("tenant-a/{role}")],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    let role_arn = format!("arn:gamja:iam::tenant-a:role/{role}");
    let issued = authority
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity: auth::identity::Identity {
                provider: auth::identity::IdentityProvider::Oidc,
                issuer: "https://idp.gamja.test".into(),
                tenant: None,
                local_idp_kind: None,
                subject: format!("workload-{role}"),
                display_name: None,
                email: None,
                groups: Vec::new(),
                roles: Vec::new(),
                claims: Default::default(),
                aud: vec!["gamja-sts".into()],
                tags: Default::default(),
                transitive_tag_keys: Vec::new(),
                source_identity: None,
            },
            token_exp: model::time::now_secs() + 3600,
            email_verified: Some(true),
            role_arn: &role_arn,
            session_name: "gw-sqs-namespace-authz",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await
        .unwrap();
    Key {
        ak: issued.credentials.access_key_id,
        sk: issued
            .credentials
            .secret_access_key
            .expose_secret()
            .to_owned(),
        token: Some(issued.credentials.session_token),
    }
}

struct FaultableAuthTable {
    inner: Arc<MemTable>,
    sessions_table: Mutex<Option<contracts::table::TableId>>,
    fail_authz_detail: Mutex<Option<&'static str>>,
}

impl FaultableAuthTable {
    fn client(self: &Arc<Self>) -> contracts::table::PlatformTableClient {
        let s = Arc::clone(self);
        contracts::test_support::HookedTable::new(self.inner.clone())
            .on_get(move |port, req| {
                if let Some(detail) = *s.fail_authz_detail.lock()
                    && *s.sessions_table.lock() != Some(req.table_id)
                {
                    return Err(model::Error::ResourceExhausted(detail.into()));
                }
                port.get_item(req)
            })
            .platform_client(Arc::clone(&self.inner))
    }
}

struct AuthzHarness {
    backend: Arc<RealSqsBackend>,
    authority: Arc<auth::Authority>,
    auth_table: Arc<FaultableAuthTable>,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    srv: JoinHandle<model::Result<()>>,
    all: Key,
    root_scoped: Key,
    other_scoped: Key,
    explicit_deny_get_queue_url: Key,
    tenant_root_scoped: Key,
    tenant_scoped: Key,
}

impl AuthzHarness {
    async fn start() -> Self {
        let backend = Arc::new(RealSqsBackend::new());
        for ns in ["root", "tenant-a", "tenant-b"] {
            backend
                .create_queue(&CreateQueueReq {
                    namespace: ns.into(),
                    queue_name: "existing".into(),
                    ..Default::default()
                })
                .await
                .unwrap();
        }
        let inner = Arc::new(MemTable::new());
        let auth_table = Arc::new(FaultableAuthTable {
            inner: Arc::clone(&inner),
            sessions_table: Mutex::new(None),
            fail_authz_detail: Mutex::new(None),
        });
        let tables = auth_table.client();
        let (authority, all_ak, all_sk) = make_sqs_test_authority_with_tables(tables.clone()).await;
        let sessions_tid = tables
            .ensure_table(&contracts::table::platform_specs::auth_sessions_spec())
            .unwrap();
        *auth_table.sessions_table.lock() = Some(sessions_tid);
        let sess = authority
            .local_login(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                "admin",
                "GwSqs-Test-Admin-1234!".to_owned().into(),
            )
            .await
            .unwrap();
        let mut keys = Vec::new();
        for (name, policy) in [
            ("root-scoped", sqs_policy("arn:aws:sqs:us-east-1:root:*")),
            (
                "tenant-b-scoped",
                sqs_policy("arn:aws:sqs:us-east-1:tenant-b:*"),
            ),
            (
                "explicit-deny-get-queue-url",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"},{"Effect":"Deny","Action":"sqs:GetQueueUrl","Resource":"*"}]}"#.to_owned(),
            ),
        ] {
            let created = authority
                .create_static_key(
                    &sess.cookie,
                    &sess.csrf_token,
                    auth::static_key::CreateStaticKeyRequest {
                        name: name.into(),
                        description: "gw-sqs namespace authz test".into(),
                        namespace: None,
                        role_arn: None,
                        policy_json: Some(policy),
                        expires_at: None,
                    },
                )
                .await
                .unwrap();
            keys.push(Key {
                ak: created.access_key,
                sk: created.secret_access_key.expose_secret().to_owned(),
                token: None,
            });
        }
        let explicit_deny_get_queue_url = keys.pop().unwrap();
        let other_scoped = keys.pop().unwrap();
        let root_scoped = keys.pop().unwrap();
        let all = Key {
            ak: all_ak,
            sk: all_sk,
            token: None,
        };
        authority
            .authz_store()
            .upsert_namespace(
                &auth::authz::ActorAuthority::root(),
                auth::authz::UpsertNamespaceInput {
                    namespace: "tenant-a".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        let tenant_root_scoped =
            tenant_a_session(&authority, "root-scoped", "arn:aws:sqs:us-east-1:root:*").await;
        let tenant_scoped = tenant_a_session(
            &authority,
            "tenant-scoped",
            "arn:aws:sqs:us-east-1:tenant-a:*",
        )
        .await;

        let verifier =
            Arc::new(SigV4Verifier::new("us-east-1", 300, Some(Arc::clone(&authority))).unwrap());
        let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(8)).unwrap();
        let app = SqsGatewayApp::new(
            Arc::clone(&backend) as Arc<dyn SqsPort>,
            verifier,
            plane,
            SqsGatewayLimits {
                max_body_bytes: 64 * 1024,
                max_inflight_body_bytes: 256 * 1024,
                max_inflight_response_bytes: default_max_inflight_response_bytes(),
                body_read_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(5),
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http(
            listener,
            None,
            app,
            16,
            Duration::from_secs(5),
            Duration::from_secs(1),
            stop_rx,
        ));
        Self {
            backend,
            authority,
            auth_table,
            addr,
            stop,
            srv,
            all,
            root_scoped,
            other_scoped,
            explicit_deny_get_queue_url,
            tenant_root_scoped,
            tenant_scoped,
        }
    }

    async fn send_full(
        &self,
        key: &Key,
        path: &str,
        mut headers: Vec<(&str, &str)>,
        body: &[u8],
    ) -> (u16, String, String) {
        if let Some(token) = key.token.as_deref() {
            headers.push((contracts::headers::amz::SECURITY_TOKEN, token));
        }
        send_signed_http(self.addr, &key.ak, &key.sk, path, &headers, body).await
    }

    async fn json_full(
        &self,
        key: &Key,
        op: &str,
        body: serde_json::Value,
    ) -> (u16, String, String) {
        let target = format!("AmazonSQS.{op}");
        let headers = vec![
            ("X-Amz-Target", target.as_str()),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ];
        self.send_full(key, "/", headers, body.to_string().as_bytes())
            .await
    }

    async fn json(&self, key: &Key, op: &str, body: serde_json::Value) -> (u16, String) {
        let (st, _, body) = self.json_full(key, op, body).await;
        (st, body)
    }

    async fn query_full(&self, key: &Key, path: &str, form: &str) -> (u16, String, String) {
        let body = format!("{form}&Version=2012-11-05");
        self.send_full(key, path, vec![("Content-Type", FORM)], body.as_bytes())
            .await
    }

    async fn query(&self, key: &Key, path: &str, form: &str) -> (u16, String) {
        let (st, _, body) = self.query_full(key, path, form).await;
        (st, body)
    }

    async fn queue_exists(&self, ns: &str, name: &str) -> bool {
        self.backend
            .get_queue_authz_info(&format!("/{ns}/{name}"))
            .await
            .is_ok()
    }

    async fn stop(self) {
        let _ = self.stop.send(true);
        self.srv.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn sqs_namespace_sts_cross_namespace_and_queue_policy_authz() {
    let h = AuthzHarness::start().await;
    let create = |name: &str| serde_json::json!({ "QueueName": name });
    let existing = serde_json::json!({ "QueueName": "existing" });
    let send = |url: &str| serde_json::json!({ "QueueUrl": url, "MessageBody": "m" });

    // 1. JSON & Query CreateQueue authorize caller namespace ARN.
    for (key, name, expected) in [
        (&h.other_scoped, "j-other", 403),
        (&h.root_scoped, "j-ok", 200),
    ] {
        let (st, body) = h.json(key, "CreateQueue", create(name)).await;
        assert_eq!(st, expected, "JSON CreateQueue {name}: {body}");
    }
    for (key, name, expected) in [
        (&h.other_scoped, "q-other", 403),
        (&h.root_scoped, "q-ok", 200),
    ] {
        let (st, body) = h
            .query(key, "/", &format!("Action=CreateQueue&QueueName={name}"))
            .await;
        assert_eq!(st, expected, "Query CreateQueue {name}: {body}");
    }
    assert!(
        !h.queue_exists("root", "j-other").await && !h.queue_exists("tenant-b", "j-other").await
    );
    assert!(
        !h.queue_exists("root", "q-other").await && !h.queue_exists("tenant-b", "q-other").await
    );
    assert!(h.queue_exists("root", "j-ok").await && h.queue_exists("root", "q-ok").await);

    // 2. Tenant STS session CreateQueue & GetQueueUrl authorize tenant ARN in JSON & Query.
    assert_eq!(
        h.json(&h.tenant_root_scoped, "CreateQueue", create("tj-root"))
            .await
            .0,
        403
    );
    assert_eq!(
        h.query(
            &h.tenant_root_scoped,
            "/",
            "Action=CreateQueue&QueueName=tq-root"
        )
        .await
        .0,
        403
    );
    for (ns, name) in [
        ("root", "tj-root"),
        ("tenant-a", "tj-root"),
        ("root", "tq-root"),
        ("tenant-a", "tq-root"),
    ] {
        assert!(!h.queue_exists(ns, name).await, "{ns}/{name}");
    }
    assert_eq!(
        h.json(&h.tenant_root_scoped, "GetQueueUrl", existing.clone())
            .await
            .0,
        403
    );
    assert_eq!(
        h.query(
            &h.tenant_root_scoped,
            "/",
            "Action=GetQueueUrl&QueueName=existing"
        )
        .await
        .0,
        403
    );

    assert_eq!(
        h.json(&h.tenant_scoped, "CreateQueue", create("tj-ok"))
            .await
            .0,
        200
    );
    assert_eq!(
        h.query(&h.tenant_scoped, "/", "Action=CreateQueue&QueueName=tq-ok")
            .await
            .0,
        200
    );
    assert!(h.queue_exists("tenant-a", "tj-ok").await && h.queue_exists("tenant-a", "tq-ok").await);
    assert!(!h.queue_exists("root", "tj-ok").await && !h.queue_exists("root", "tq-ok").await);
    let (st, body) = h
        .json(&h.tenant_scoped, "GetQueueUrl", existing.clone())
        .await;
    assert!(
        st == 200 && body.contains("tenant-a/existing"),
        "{st} {body}"
    );
    let (st, body) = h
        .query(
            &h.tenant_scoped,
            "/",
            "Action=GetQueueUrl&QueueName=existing",
        )
        .await;
    assert!(
        st == 200 && body.contains("tenant-a/existing"),
        "{st} {body}"
    );

    // 3. JSON & Query GetQueueUrl and SendMessage deny cross-namespace access.
    for (key, op, payload, expected) in [
        (&h.root_scoped, "GetQueueUrl", existing.clone(), 200),
        (
            &h.all,
            "GetQueueUrl",
            serde_json::json!({ "QueueName": "existing", "QueueOwnerAWSAccountId": "tenant-b" }),
            403,
        ),
        (&h.other_scoped, "GetQueueUrl", existing, 403),
        (&h.all, "SendMessage", send("/root/existing"), 200),
        (&h.all, "SendMessage", send("/tenant-b/existing"), 403),
        (&h.all, "SendMessage", send("/tenant-b/missing"), 403),
    ] {
        let (st, body) = h.json(key, op, payload).await;
        assert_eq!(st, expected, "JSON {op}: {body}");
    }
    for (key, path, form, expected) in [
        (
            &h.root_scoped,
            "/",
            "Action=GetQueueUrl&QueueName=existing",
            200,
        ),
        (
            &h.all,
            "/",
            "Action=GetQueueUrl&QueueName=existing&QueueOwnerAWSAccountId=tenant-b",
            403,
        ),
        (
            &h.all,
            "/root/existing",
            "Action=SendMessage&MessageBody=m",
            200,
        ),
        (
            &h.all,
            "/tenant-b/existing",
            "Action=SendMessage&MessageBody=m",
            403,
        ),
    ] {
        let (st, body) = h.query(key, path, form).await;
        assert_eq!(st, expected, "Query {path} {form}: {body}");
    }

    // 4. Queue policy Deny and lookup backend failures gate dispatch.
    let base_sends = h.backend.sends.load(Ordering::Relaxed);
    let sends = || h.backend.sends.load(Ordering::Relaxed) - base_sends;
    for (name, action) in [
        ("blocked", "sqs:SendMessage"),
        ("permitted", "sqs:DeleteQueue"),
    ] {
        let policy = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Principal": "*", "Action": action, "Resource": "*"}]
        });
        h.backend
            .create_queue(&CreateQueueReq {
                namespace: "root".into(),
                queue_name: name.into(),
                attributes: [("Policy".into(), policy.to_string())].into(),
                ..Default::default()
            })
            .await
            .unwrap();
    }
    for (err, status) in [
        (SqsError::internal("lookup failed"), 500),
        (SqsError::access_denied("lookup denied"), 403),
    ] {
        *h.backend.lookup_error.lock() = Some(err);
        assert_eq!(
            h.json(&h.all, "SendMessage", send("/root/permitted"))
                .await
                .0,
            status
        );
        assert_eq!(sends(), 0);
    }
    assert_eq!(
        h.json(&h.all, "SendMessage", send("/root/blocked")).await.0,
        403
    );
    assert_eq!(sends(), 0);
    let (st, body) = h.json(&h.all, "SendMessage", send("/root/missing")).await;
    assert!(
        st == 400 && body.contains("QueueDoesNotExist") && sends() == 1,
        "{st} {body}"
    );
    assert_eq!(
        h.json(&h.all, "SendMessage", send("/root/permitted"))
            .await
            .0,
        200
    );
    // 5. Dual-wire JSON + Query XML conformance and DeleteMessageBatch scoped IAM.
    let (st, body) = h
        .json(
            &h.all,
            "CreateQueue",
            serde_json::json!({"QueueName":"dual-wire-q","tags":{"env":"prod"}}),
        )
        .await;
    assert_eq!(st, 200, "{body}");
    let q_url = serde_json::from_str::<serde_json::Value>(&body).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        h.json(&h.all, "SendMessage", serde_json::json!({"QueueUrl": q_url, "MessageBody": "hello", "MessageAttributes": {"trace": {"DataType":"String","StringValue":"t1"}}})).await.0,
        200
    );
    let (st, xml_body) = h
        .query(&h.all, "/root/dual-wire-q", "Action=ReceiveMessage&Version=2012-11-05&MaxNumberOfMessages=1&MessageAttributeName.1=All")
        .await;
    assert_eq!(st, 200, "{xml_body}");
    let doc = xmltree::Element::parse(xml_body.as_bytes()).unwrap();
    assert_eq!(doc.name, "ReceiveMessageResponse");
    assert_eq!(
        doc.get_child("ReceiveMessageResult")
            .unwrap()
            .get_child("Message")
            .unwrap()
            .get_child("Body")
            .unwrap()
            .get_text()
            .as_deref(),
        Some("hello")
    );
    let (st, head, err_json) = h
        .json_full(
            &h.all,
            "GetQueueUrl",
            serde_json::json!({"QueueName":"no-such-q"}),
        )
        .await;
    assert!(
        st == 400
            && head.contains("AWS.SimpleQueueService.NonExistentQueue;Sender")
            && err_json.contains("QueueDoesNotExist")
    );
    let (st, err_xml) = h
        .query(
            &h.all,
            "/",
            "Action=GetQueueUrl&Version=2012-11-05&QueueName=no-such-q",
        )
        .await;
    assert_eq!(st, 400);
    let edoc = xmltree::Element::parse(err_xml.as_bytes()).unwrap();
    assert_eq!(
        (
            edoc.name.as_str(),
            edoc.get_child("Error")
                .unwrap()
                .get_child("Code")
                .unwrap()
                .get_text()
                .as_deref()
        ),
        (
            "ErrorResponse",
            Some("AWS.SimpleQueueService.NonExistentQueue")
        )
    );

    let orders = h
        .backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "orders".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    h.backend
        .send_message(&SendMessageReq {
            queue_url: orders.queue_url.clone(),
            message_body: "order-1".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let rh = h
        .backend
        .receive_message(&ReceiveMessageReq {
            queue_url: orders.queue_url.clone(),
            max_number_of_messages: Some(1),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages[0]
        .receipt_handle
        .clone();
    let sess = h
        .authority
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Test-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let del_payload = serde_json::json!({"QueueUrl": orders.queue_url, "Entries": [{"Id": "0", "ReceiptHandle": rh}]});
    for (name, action, want) in [
        ("sqs-delete-only", "sqs:DeleteMessage", 200),
        ("sqs-receive-only", "sqs:ReceiveMessage", 403),
    ] {
        let k = h.authority.create_static_key(&sess.cookie, &sess.csrf_token, auth::static_key::CreateStaticKeyRequest {
            name: name.into(), description: name.into(), namespace: None, role_arn: None,
            policy_json: Some(format!(r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{action}","Resource":"arn:aws:sqs:us-east-1:root:orders"}}]}}"#)),
            expires_at: None,
        }).await.unwrap();
        let key = Key {
            ak: k.access_key,
            sk: k.secret_access_key.expose_secret().to_owned(),
            token: None,
        };
        let (st, body) = h
            .json(&key, "DeleteMessageBatch", del_payload.clone())
            .await;
        assert_eq!(st, want, "{name}: {body}");
        if want == 200 {
            assert!(body.contains("\"Successful\""), "{body}");
        }
    }

    // 6. Authz backend failure returns retryable 500 InternalError without leaking detail;
    //    explicit policy deny remains 403 AccessDeniedException; healthy allowed succeeds.
    let calls = || h.backend.get_queue_url_calls.load(Ordering::Relaxed);
    let base_calls = calls();
    let secret = "injected-sqs-authz-rpc-saturation-detail";
    let capture = model::log::LogCapture::new(model::log::LogLevel::Error);
    let existing = serde_json::json!({ "QueueName": "existing" });
    *h.auth_table.fail_authz_detail.lock() = Some(secret);
    h.authority.authorizer().invalidate_cache();
    let (st, head, body) = h
        .json_full(&h.root_scoped, "GetQueueUrl", existing.clone())
        .await;
    assert!(
        st == 500
            && head
                .to_ascii_lowercase()
                .contains("x-amzn-query-error: internalerror;receiver")
            && body.contains("InternalError")
            && body.contains("SQS authorization temporarily unavailable")
            && !body.contains(secret)
            && calls() == base_calls,
        "JSON backend failure: {st} {head}\n{body}"
    );
    h.authority.authorizer().invalidate_cache();
    let (st, _, body) = h
        .query_full(&h.root_scoped, "/", "Action=GetQueueUrl&QueueName=existing")
        .await;
    assert!(
        st == 500
            && body.contains("<Type>Receiver</Type>")
            && body.contains("<Code>InternalError</Code>")
            && body.contains("SQS authorization temporarily unavailable")
            && !body.contains(secret)
            && capture.snapshot().contains(secret)
            && calls() == base_calls,
        "Query backend failure: {st} {body}"
    );
    *h.auth_table.fail_authz_detail.lock() = None;
    let (st, body) = h
        .json(
            &h.explicit_deny_get_queue_url,
            "GetQueueUrl",
            existing.clone(),
        )
        .await;
    assert!(
        st == 403 && body.contains("AccessDeniedException") && calls() == base_calls,
        "{st} {body}"
    );
    let (st, body) = h
        .query(
            &h.explicit_deny_get_queue_url,
            "/",
            "Action=GetQueueUrl&QueueName=existing",
        )
        .await;
    assert!(
        st == 403 && body.contains("<Code>AccessDeniedException</Code>") && calls() == base_calls,
        "{st} {body}"
    );
    assert_eq!(h.json(&h.root_scoped, "GetQueueUrl", existing).await.0, 200);
    assert_eq!(calls(), base_calls + 1);

    h.stop().await;
}

struct ControlledBody {
    rx: mpsc::UnboundedReceiver<Bytes>,
    exact_len: Option<u64>,
}

impl ControlledBody {
    fn channel(exact_len: Option<u64>) -> (mpsc::UnboundedSender<Bytes>, Self) {
        let (tx, rx) = mpsc::unbounded_channel();
        (tx, Self { rx, exact_len })
    }
}

impl Body for ControlledBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        if let Some(len) = self.exact_len {
            hint.set_exact(len);
        }
        hint
    }
}

fn signed_sqs_req(
    path: &str,
    action: Option<&str>,
    body: &[u8],
    ak: &str,
    sk: &str,
) -> Request<Full<Bytes>> {
    let target = action.map(|a| format!("AmazonSQS.{a}"));
    let dt = model::time::format_amz_date(model::time::now_secs());
    let az = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sqs",
        },
        "POST",
        path,
        "127.0.0.1",
        &dt,
        target.as_deref(),
        body,
    );
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, "127.0.0.1")
        .header(
            header::CONTENT_TYPE,
            if target.is_some() {
                SQS_JSON_CONTENT_TYPE
            } else {
                FORM
            },
        )
        .header("x-amz-date", dt)
        .header("x-amz-content-sha256", auth::sigv4::sha256_hex(body))
        .header(header::AUTHORIZATION, az);
    if let Some(t) = target {
        b = b.header("x-amz-target", t);
    }
    b.body(Full::new(Bytes::copy_from_slice(body))).unwrap()
}

fn signed_sqs_json_req(action: &str, body: &[u8], ak: &str, sk: &str) -> Request<Full<Bytes>> {
    signed_sqs_req("/", Some(action), body, ak, sk)
}

fn make_sqs_app(
    backend: Arc<dyn SqsPort>,
    authority: Arc<auth::Authority>,
    plane: Arc<PlaneIsolation>,
) -> Arc<SqsGatewayApp> {
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4 << 20,
            max_inflight_body_bytes: 16 << 20,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
        },
    )
}

async fn seed_queue(backend: &dyn SqsPort, name: &str) -> String {
    backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: name.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .queue_url
}

async fn make_shared_authorities() -> (
    Arc<auth::Authority>,
    Arc<auth::Authority>,
    String,
    String,
    String,
    String,
) {
    let mem = Arc::new(MemTable::new());
    let build = || async {
        let tables = contracts::table::PlatformTableClient::from_unified(Arc::clone(&mem));
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password = Some("GwSqs-Plane-Admin-1234!".to_owned().into());
        auth::Authority::new(tables, cfg).await.unwrap()
    };
    let admin = build().await;
    let gw = build().await;
    let sess = admin
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Plane-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let created = admin
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-sqs-plane-key".into(),
                description: "plane isolation test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:*"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    (
        admin,
        gw,
        sess.cookie,
        sess.csrf_token,
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

#[tokio::test]
async fn cp_dp_preauth_isolation_metrics_and_drain() {
    let (dp_gate, cp_gate) = (Arc::new(AsyncGate::new()), Arc::new(AsyncGate::new()));
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::with_gates(
        Arc::clone(&dp_gate),
        Arc::clone(&cp_gate),
    ));
    let q_url = seed_queue(backend.as_ref(), "orders").await;
    let (_admin, gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities().await;
    let lim = PlaneBudgetLimits {
        max_concurrent: 1,
        rate_limit_rps: 1_000,
        burst: 1_000,
    };
    let plane = PlaneIsolation::new(PlaneIsolationLimits {
        preauth: lim,
        control: lim,
        data: lim,
        concurrency_retry_after_secs: 2,
    })
    .unwrap();
    let app = make_sqs_app(backend, gw_auth, Arc::clone(&plane));
    let send_body =
        serde_json::to_vec(&serde_json::json!({"QueueUrl": q_url, "MessageBody": "hello"}))
            .unwrap();
    let call = |op: &str, body: &[u8]| {
        Arc::clone(&app).handle_http_body(signed_sqs_json_req(op, body, &ak, &sk))
    };

    // 1-2. Saturate DP then CP -> same plane gets 429 + Retry-After, opposite plane gets 200.
    for (gate, sat_op, sat_body, opp_op, opp_body) in [
        (
            &dp_gate,
            "SendMessage",
            send_body.as_slice(),
            "ListQueues",
            &b"{}"[..],
        ),
        (
            &cp_gate,
            "ListQueues",
            &b"{}"[..],
            "SendMessage",
            send_body.as_slice(),
        ),
    ] {
        let release = gate.arm();
        let req = signed_sqs_json_req(sat_op, sat_body, &ak, &sk);
        let app_bg = Arc::clone(&app);
        let task = tokio::spawn(async move { app_bg.handle_http_body(req).await });
        gate.wait_entered().await;
        let overflow = call(sat_op, sat_body).await;
        assert_eq!(
            (
                overflow.status(),
                overflow.headers()[header::RETRY_AFTER].as_bytes()
            ),
            (StatusCode::TOO_MANY_REQUESTS, b"2".as_slice())
        );
        assert_eq!(call(opp_op, opp_body).await.status(), StatusCode::OK);
        let _ = release.send(());
        assert_eq!(task.await.unwrap().status(), StatusCode::OK);
    }

    // 3. Unauthenticated pre-auth flood rejected by PreAuthGate while CP slots stay free.
    let (tx, body) = ControlledBody::channel(Some(16));
    let unauth_req = Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::CONTENT_LENGTH, "16")
        .header(header::CONTENT_TYPE, SQS_JSON_CONTENT_TYPE)
        .header("x-amz-target", "AmazonSQS.ListQueues")
        .body(body)
        .unwrap();
    let app_flood = Arc::clone(&app);
    let flood_task = tokio::spawn(async move { app_flood.handle_http_body(unauth_req).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while plane.snapshot().preauth.inflight == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("unauthenticated request should occupy preauth slot");
    let snap = plane.snapshot();
    assert_eq!((snap.preauth.inflight, snap.control.inflight), (1, 0));
    let flood_reject = Arc::clone(&app)
        .handle_http_body(
            Request::builder()
                .method(Method::POST)
                .uri("/")
                .header(header::CONTENT_TYPE, SQS_JSON_CONTENT_TYPE)
                .header("x-amz-target", "AmazonSQS.ListQueues")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap(),
        )
        .await;
    assert_eq!(
        (
            flood_reject.status(),
            flood_reject.headers()[header::RETRY_AFTER].as_bytes()
        ),
        (StatusCode::TOO_MANY_REQUESTS, b"2".as_slice())
    );
    flood_task.abort();
    let _ = flood_task.await;
    drop(tx);

    let s = plane.snapshot();
    assert_eq!(
        (
            s.control.admitted_total,
            s.data.admitted_total,
            s.preauth.rejected_concurrency_total,
            s.control.rejected_concurrency_total,
            s.data.rejected_concurrency_total
        ),
        (2, 2, 1, 1, 1)
    );
    plane.drain().await;
    let f = plane.snapshot();
    assert!(
        plane.is_draining()
            && (f.preauth.inflight, f.control.inflight, f.data.inflight) == (0, 0, 0)
    );
}

#[tokio::test]
async fn live_cp_revocation_and_plane_rate_exhaustion() {
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::new());
    let doomed_url = seed_queue(backend.as_ref(), "doomed-q").await;
    let rate_url = seed_queue(backend.as_ref(), "rate-orders").await;
    let send_body =
        serde_json::to_vec(&serde_json::json!({"QueueUrl": rate_url, "MessageBody": "hello"}))
            .unwrap();

    // 1. CP and DP rate exhaustion never starve the opposite plane.
    let (admin, gw_auth, cookie, csrf, ak, sk) = make_shared_authorities().await;
    for (dp_rps, dp_burst, cp_rps, cp_burst, exhaust_dp) in
        [(1, 1, 1_000, 1_000, true), (1_000, 1_000, 1, 1, false)]
    {
        let plane = PlaneIsolation::with_clock(
            PlaneIsolationLimits {
                preauth: PlaneBudgetLimits {
                    max_concurrent: 4,
                    rate_limit_rps: 1_000,
                    burst: 1_000,
                },
                control: PlaneBudgetLimits {
                    max_concurrent: 4,
                    rate_limit_rps: cp_rps,
                    burst: cp_burst,
                },
                data: PlaneBudgetLimits {
                    max_concurrent: 4,
                    rate_limit_rps: dp_rps,
                    burst: dp_burst,
                },
                concurrency_retry_after_secs: 3,
            },
            Arc::new(FixedClock(1_000)),
        )
        .unwrap();
        let app = make_sqs_app(
            Arc::clone(&backend),
            Arc::clone(&gw_auth),
            Arc::clone(&plane),
        );
        let (ex_op, ex_body, opp_op, opp_body) = if exhaust_dp {
            (
                "SendMessage",
                send_body.as_slice(),
                "ListQueues",
                &b"{}"[..],
            )
        } else {
            (
                "ListQueues",
                &b"{}"[..],
                "SendMessage",
                send_body.as_slice(),
            )
        };
        assert_eq!(
            Arc::clone(&app)
                .handle_http_body(signed_sqs_json_req(ex_op, ex_body, &ak, &sk))
                .await
                .status(),
            StatusCode::OK
        );
        let r2 = Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(ex_op, ex_body, &ak, &sk))
            .await;
        assert!(
            r2.status() == StatusCode::TOO_MANY_REQUESTS
                && r2.headers().contains_key(header::RETRY_AFTER)
        );
        assert_eq!(
            Arc::clone(&app)
                .handle_http_body(signed_sqs_json_req(opp_op, opp_body, &ak, &sk))
                .await
                .status(),
            StatusCode::OK
        );
        let snap = plane.snapshot();
        if exhaust_dp {
            assert_eq!(
                (
                    snap.data.rejected_rate_limit_total,
                    snap.control.admitted_total
                ),
                (1, 1)
            );
        } else {
            assert_eq!(
                (
                    snap.control.rejected_rate_limit_total,
                    snap.data.admitted_total
                ),
                (1, 1)
            );
        }
    }

    // 2. Live CP revocation rejects DeleteQueue immediately at t=0ms.
    let app = make_sqs_app(
        backend,
        gw_auth,
        PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
    );
    assert_eq!(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req("ListQueues", b"{}", &ak, &sk))
            .await
            .status(),
        StatusCode::OK
    );
    admin.revoke_static_key(&cookie, &csrf, &ak).await.unwrap();
    let del_body = serde_json::to_vec(&serde_json::json!({"QueueUrl": doomed_url})).unwrap();
    assert_eq!(
        app.handle_http_body(signed_sqs_json_req("DeleteQueue", &del_body, &ak, &sk))
            .await
            .status(),
        StatusCode::FORBIDDEN,
        "revoked key must fail DeleteQueue at t=0ms"
    );
}

struct FixedClock(u64);

impl model::time::Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

async fn resp_bytes(resp: http::Response<Full<Bytes>>) -> (StatusCode, Vec<u8>) {
    use http_body_util::BodyExt;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

#[tokio::test]
async fn fifo_receive_request_attempt_id_json_and_query_through_gateway() {
    let clock = model::time::ManualClock::arc(200_000_000);
    let backend = Arc::new(RealSqsBackend::with_clock(clock));
    backend.engine.shutdown().await;
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let app = make_sqs_app(
        Arc::clone(&backend) as Arc<dyn SqsPort>,
        authority,
        PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(32)).unwrap(),
    );
    let json_call = |op: &'static str, body: Vec<u8>| {
        let (app, ak, sk) = (Arc::clone(&app), ak.clone(), sk.clone());
        async move {
            resp_bytes(
                app.handle_http_body(signed_sqs_json_req(op, &body, &ak, &sk))
                    .await,
            )
            .await
        }
    };
    let query_call = |path: &'static str, body: &'static [u8]| {
        let (app, ak, sk) = (Arc::clone(&app), ak.clone(), sk.clone());
        async move {
            resp_bytes(
                app.handle_http_body(signed_sqs_req(path, None, body, &ak, &sk))
                    .await,
            )
            .await
        }
    };

    // Create one FIFO queue and one Standard queue via JSON.
    let (st, raw) = json_call(
        "CreateQueue",
        br#"{"QueueName":"gw-attempt.fifo","Attributes":{"FifoQueue":"true"}}"#.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let fifo_url = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, raw) = json_call("CreateQueue", br#"{"QueueName":"gw-attempt-std"}"#.to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let std_url = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();

    let send_payload = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": fifo_url,
        "MessageBody": "group1-body",
        "MessageGroupId": "g1",
        "MessageDeduplicationId": "d1",
    }))
    .unwrap();
    assert_eq!(
        json_call("SendMessage", send_payload).await.0,
        StatusCode::OK
    );

    // Receive via JSON with ReceiveRequestAttemptId and verify wire forwarding + JSON retry.
    let recv_json = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": fifo_url,
        "MaxNumberOfMessages": 1,
        "VisibilityTimeout": 30,
        "AttributeNames": ["All"],
        "ReceiveRequestAttemptId": "gw-attempt-1",
    }))
    .unwrap();
    let (st, raw) = json_call("ReceiveMessage", recv_json.clone()).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let first_json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let first_msg = &first_json["Messages"][0];
    let first_id = first_msg["MessageId"].as_str().unwrap().to_owned();
    let first_rh = first_msg["ReceiptHandle"].as_str().unwrap().to_owned();
    assert_eq!(first_msg["Attributes"]["ApproximateReceiveCount"], "1");

    let (st, raw) = json_call("ReceiveMessage", recv_json).await;
    assert_eq!(st, StatusCode::OK);
    let retry_json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(retry_json["Messages"].as_array().unwrap().len(), 1);
    assert_eq!(retry_json["Messages"][0]["MessageId"], first_id);
    assert_eq!(retry_json["Messages"][0]["ReceiptHandle"], first_rh);
    assert_eq!(
        retry_json["Messages"][0]["Attributes"]["ApproximateReceiveCount"],
        "1"
    );

    // Cross-protocol replay: retry the SAME engine-owned attempt via Query XML.
    let (st, raw) = query_call(
        "/000000000000/gw-attempt.fifo",
        b"Action=ReceiveMessage&Version=2012-11-05&MaxNumberOfMessages=1&VisibilityTimeout=30&AttributeName.1=All&ReceiveRequestAttemptId=gw-attempt-1",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let doc = xmltree::Element::parse(raw.as_slice()).unwrap();
    let xmsg = doc
        .get_child("ReceiveMessageResult")
        .unwrap()
        .get_child("Message")
        .unwrap();
    assert_eq!(
        xmsg.get_child("MessageId").unwrap().get_text().as_deref(),
        Some(first_id.as_str())
    );
    assert_eq!(
        xmsg.get_child("ReceiptHandle")
            .unwrap()
            .get_text()
            .as_deref(),
        Some(first_rh.as_str())
    );

    // Standard queue rejects ReceiveRequestAttemptId on both JSON and Query wire protocols.
    let std_json = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": std_url,
        "ReceiveRequestAttemptId": "not-allowed-on-std",
    }))
    .unwrap();
    let (st, raw) = json_call("ReceiveMessage", std_json).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&raw).contains("InvalidParameterValue"));

    let (st, raw) = query_call(
        "/000000000000/gw-attempt-std",
        b"Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId=not-allowed-on-std",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let edoc = xmltree::Element::parse(raw.as_slice()).unwrap();
    assert_eq!(
        edoc.get_child("Error")
            .unwrap()
            .get_child("Code")
            .unwrap()
            .get_text()
            .as_deref(),
        Some("InvalidParameterValue")
    );

    // Protocol-specific malformed values: empty string & non-string type on JSON; empty & URL-decoded space on Query.
    for bad_json in [
        serde_json::json!({"QueueUrl": fifo_url, "ReceiveRequestAttemptId": ""}),
        serde_json::json!({"QueueUrl": fifo_url, "ReceiveRequestAttemptId": 12345}),
    ] {
        let (st, raw) = json_call("ReceiveMessage", serde_json::to_vec(&bad_json).unwrap()).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_json}, got {}",
            String::from_utf8_lossy(&raw)
        );
        assert!(String::from_utf8_lossy(&raw).contains("InvalidParameterValue"));
    }

    for bad_q in [
        b"Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId=".as_slice(),
        b"Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId=bad%20id".as_slice(),
    ] {
        let (st, raw) = query_call("/000000000000/gw-attempt.fifo", bad_q).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let edoc = xmltree::Element::parse(raw.as_slice()).unwrap();
        assert_eq!(
            edoc.get_child("Error")
                .unwrap()
                .get_child("Code")
                .unwrap()
                .get_text()
                .as_deref(),
            Some("InvalidParameterValue")
        );
    }
}
