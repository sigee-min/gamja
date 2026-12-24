//! Stateful `gamja-gw-sqs` HTTP/1.1 + cluster HTTP/2 integration tests backed by the real
//! `sqs::SqsEngine` over `MemTable` + isolated `volume::Store` (retiring `StubSqsBackend`).

use auth::sigv4::SigV4Credentials;
use bytes::Bytes;
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
    ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp, ChangeMessageVisibilityReq,
    CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq, DeleteMessageBatchResp,
    DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq, GetQueueAttributesResp,
    GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp,
    ListMessageMoveTasksReq, ListMessageMoveTasksResp, ListQueueTagsReq, ListQueueTagsResp,
    ListQueuesReq, ListQueuesResp, PurgeQueueReq, QueueAuthzInfo, ReceiveMessageReq,
    ReceiveMessageResp, RemovePermissionReq, SendMessageBatchReq, SendMessageBatchResp,
    SendMessageReq, SendMessageResp, SetQueueAttributesReq, SqsError, SqsFuture, SqsPort,
    StartMessageMoveTaskReq, StartMessageMoveTaskResp, TagQueueReq, UntagQueueReq,
};
use contracts_test_support::{MemSlab, MemTable};
use gamja_gateway::sqs::{
    SqsGatewayConfig,
    auth_sigv4::SigV4Verifier,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits, serve_http},
};
use gateway_kit::{PlaneBudgetLimits, PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use parking_lot::Mutex;
use sqs::{SqsConfig, SqsEngine};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};

const SQS_JSON_CONTENT_TYPE: &str = "application/x-amz-json-1.0";
const FORM: &str = "application/x-www-form-urlencoded";

fn default_max_inflight_response_bytes() -> usize {
    SqsGatewayConfig::default().max_inflight_response_bytes
}

/// Real `sqs::SqsEngine` backed by `MemTable` + isolated `TempDir` volume image.
struct RealSqsBackend {
    _dir: tempfile::TempDir,
    engine: Arc<SqsEngine>,
    lookup_error: Mutex<Option<SqsError>>,
    sends: AtomicUsize,
    get_queue_url_calls: AtomicUsize,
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
        }
    }
}

macro_rules! fwd_sqs {
    ($($name:ident($req:ty) -> $resp:ty),* $(,)?) => {
        $(fn $name<'a>(&'a self, req: &'a $req) -> SqsFuture<'a, $resp> { self.engine.$name(req) })*
    };
}

impl SqsPort for RealSqsBackend {
    fwd_sqs!(
        create_queue(CreateQueueReq) -> CreateQueueResp,
        delete_queue(DeleteQueueReq) -> (),
        get_queue_attributes(GetQueueAttributesReq) -> GetQueueAttributesResp,
        set_queue_attributes(SetQueueAttributesReq) -> (),
        list_queues(ListQueuesReq) -> ListQueuesResp,
        purge_queue(PurgeQueueReq) -> (),
        send_message_batch(SendMessageBatchReq) -> SendMessageBatchResp,
        receive_message(ReceiveMessageReq) -> ReceiveMessageResp,
        delete_message(DeleteMessageReq) -> (),
        delete_message_batch(DeleteMessageBatchReq) -> DeleteMessageBatchResp,
        change_message_visibility(ChangeMessageVisibilityReq) -> (),
        change_message_visibility_batch(ChangeMessageVisibilityBatchReq) -> ChangeMessageVisibilityBatchResp,
        add_permission(AddPermissionReq) -> (),
        remove_permission(RemovePermissionReq) -> (),
        tag_queue(TagQueueReq) -> (),
        untag_queue(UntagQueueReq) -> (),
        list_queue_tags(ListQueueTagsReq) -> ListQueueTagsResp,
        list_dead_letter_source_queues(ListDeadLetterSourceQueuesReq) -> ListDeadLetterSourceQueuesResp,
        start_message_move_task(StartMessageMoveTaskReq) -> StartMessageMoveTaskResp,
        cancel_message_move_task(CancelMessageMoveTaskReq) -> CancelMessageMoveTaskResp,
        list_message_move_tasks(ListMessageMoveTasksReq) -> ListMessageMoveTasksResp,
    );
    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        self.get_queue_url_calls.fetch_add(1, Ordering::Relaxed);
        self.engine.get_queue_url(req)
    }
    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        self.sends.fetch_add(1, Ordering::Relaxed);
        self.engine.send_message(req)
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
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    auth::sigv4::sign_v4(
        credentials,
        method,
        path,
        query,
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
    let mut ext = (*authority.active_external_auth()).clone();
    ext.oidc = Some(auth::OidcConfig::new("https://idp.gamja.test", "gamja-sts"));
    authority.publish_registration(0, &ext).await.unwrap();
    let (ak, sk) = crate::common::auth_helpers::mint_akia_key_root(
        &authority,
        "gw-sqs-test-key",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}"#,
    )
    .await;
    (authority, ak, sk)
}

#[tokio::test]
async fn cluster_h2_listener_contract() {
    use gateway_kit::http::{
        PeerRole,
        test_support::{
            ClusterTestPki, SignedCall, assert_cluster_api_contract, signed_h2_request,
            static_key_authority,
        },
    };

    let (authority, ak, sk) = static_key_authority(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}"#,
    )
    .await;
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::new());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(8)).unwrap();
    let app = make_sqs_app(backend, authority, plane);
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
                directory: None,
                registration: serde_json::from_str(r#"{"domain":"interactive","generation":0}"#)
                    .ok(),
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
        contracts_test_support::HookedTable::new(self.inner.clone())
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
    let calls = || h.backend.get_queue_url_calls.load(Ordering::Relaxed);
    for (key, owner, status, path) in [
        (&h.root_scoped, "000000000000", 200, "000000000000/existing"),
        (&h.tenant_scoped, "", 200, "tenant-a/existing"),
        (&h.tenant_scoped, "tenant-a", 200, "tenant-a/existing"),
        (&h.tenant_scoped, "000000000000", 403, "AccessDenied"),
        (&h.root_scoped, " root ", 400, "InvalidParameterValue"),
    ] {
        let before = calls();
        let payload = serde_json::json!({"QueueName":"existing","QueueOwnerAWSAccountId":owner});
        let (st, body) = h.json(key, "GetQueueUrl", payload).await;
        assert!(st == status && body.contains(path), "{owner}: {st} {body}");
        assert_eq!(calls() - before, usize::from(status == 200));
    }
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
            model::time::ManualClock::arc(1_000),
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

#[tokio::test]
async fn sqs_json_checked_strings_and_lists_before_dispatch() {
    let backend = Arc::new(RealSqsBackend::new());
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let app = make_sqs_app(
        Arc::clone(&backend) as Arc<dyn SqsPort>,
        authority,
        PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(32)).unwrap(),
    );
    let call = |op: &'static str, body: serde_json::Value| {
        let (app, ak, sk) = (Arc::clone(&app), ak.clone(), sk.clone());
        async move {
            let bytes = serde_json::to_vec(&body).unwrap();
            let (st, raw) = resp_bytes(
                app.handle_http_body(signed_sqs_json_req(op, &bytes, &ak, &sk))
                    .await,
            )
            .await;
            let val: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_else(|_| {
                panic!(
                    "{op} non-JSON response ({st}): {}",
                    String::from_utf8_lossy(&raw)
                )
            });
            (st, val)
        }
    };
    let assert_invalid = |op: &str, st: StatusCode, val: &serde_json::Value| {
        assert_eq!(st, StatusCode::BAD_REQUEST, "{op}: {val}");
        assert!(
            val.to_string().contains("InvalidParameterValue"),
            "{op}: {val}"
        );
    };

    // 1. StartMessageMoveTask: invalid destination creates no task; omitted & explicit destinations succeed.
    let (st, v) = call("CreateQueue", serde_json::json!({"QueueName": "mv-dlq"})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let dlq_url = v["QueueUrl"].as_str().unwrap().to_owned();
    let (st, v) = call("CreateQueue", serde_json::json!({"QueueName": "mv-dlq-2"})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let dlq2_url = v["QueueUrl"].as_str().unwrap().to_owned();
    let (st, v) = call("CreateQueue", serde_json::json!({"QueueName": "mv-dest"})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let dest_url = v["QueueUrl"].as_str().unwrap().to_owned();

    let queue_arn = |url: String| async move {
        let (st, v) = call(
            "GetQueueAttributes",
            serde_json::json!({"QueueUrl": url, "AttributeNames": ["QueueArn"]}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["Attributes"]["QueueArn"].as_str().unwrap().to_owned()
    };
    let dlq_arn = queue_arn(dlq_url.clone()).await;
    let dlq2_arn = queue_arn(dlq2_url.clone()).await;
    let dest_arn = queue_arn(dest_url.clone()).await;

    let redrive =
        serde_json::json!({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 3}).to_string();
    let (st, v) = call(
        "CreateQueue",
        serde_json::json!({"QueueName": "mv-src", "Attributes": {"RedrivePolicy": redrive}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");

    let (st, v) = call(
        "StartMessageMoveTask",
        serde_json::json!({"SourceArn": dlq_arn, "DestinationArn": 12345}),
    )
    .await;
    assert_invalid("StartMessageMoveTask", st, &v);
    let (st, v) = call(
        "ListMessageMoveTasks",
        serde_json::json!({"SourceArn": dlq_arn}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["Results"].as_array().unwrap().len(), 0, "{v}");

    let (st, v) = call(
        "StartMessageMoveTask",
        serde_json::json!({"SourceArn": dlq_arn}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        v["TaskHandle"].as_str().is_some_and(|h| !h.is_empty()),
        "{v}"
    );
    let (st, v) = call(
        "ListMessageMoveTasks",
        serde_json::json!({"SourceArn": dlq_arn}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let results = v["Results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{v}");
    assert!(results[0].get("DestinationArn").is_none(), "{v}");

    let (st, v) = call(
        "StartMessageMoveTask",
        serde_json::json!({"SourceArn": dlq2_arn, "DestinationArn": dest_arn}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = call(
        "ListMessageMoveTasks",
        serde_json::json!({"SourceArn": dlq2_arn}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        v["Results"][0]["DestinationArn"].as_str(),
        Some(dest_arn.as_str())
    );

    // 2. UntagQueue: mixed or non-array TagKeys removes no tags; valid list removes only requested tag.
    let (st, v) = call(
        "CreateQueue",
        serde_json::json!({"QueueName": "tag-checked", "tags": {"keep": "1", "drop": "2"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let tag_url = v["QueueUrl"].as_str().unwrap().to_owned();
    for bad_keys in [serde_json::json!(["keep", 42]), serde_json::json!("keep")] {
        let (st, v) = call(
            "UntagQueue",
            serde_json::json!({"QueueUrl": tag_url, "TagKeys": bad_keys}),
        )
        .await;
        assert_invalid("UntagQueue", st, &v);
    }
    let (st, v) = call("ListQueueTags", serde_json::json!({"QueueUrl": tag_url})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["Tags"], serde_json::json!({"keep": "1", "drop": "2"}));
    let (st, v) = call(
        "UntagQueue",
        serde_json::json!({"QueueUrl": tag_url, "TagKeys": ["drop"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = call("ListQueueTags", serde_json::json!({"QueueUrl": tag_url})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["Tags"], serde_json::json!({"keep": "1"}));

    // 3. FIFO single & batch: malformed identifiers / nested attributes never enqueue or consume dedup state;
    //    legitimate content-based deduplication succeeds.
    let (st, v) = call(
        "CreateQueue",
        serde_json::json!({
            "QueueName": "fifo-checked.fifo",
            "Attributes": {"FifoQueue": "true", "ContentBasedDeduplication": "true"}
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let fifo_url = v["QueueUrl"].as_str().unwrap().to_owned();

    for bad_send in [
        serde_json::json!({"QueueUrl": fifo_url, "MessageBody": "single-body", "MessageGroupId": "g1", "MessageDeduplicationId": 123}),
        serde_json::json!({"QueueUrl": fifo_url, "MessageBody": "single-body", "MessageGroupId": 99}),
        serde_json::json!({
            "QueueUrl": fifo_url,
            "MessageBody": "single-body",
            "MessageGroupId": "g1",
            "MessageAttributes": {"b": {"DataType": "Binary", "BinaryListValues": ["YQ==", 7]}}
        }),
    ] {
        let (st, v) = call("SendMessage", bad_send).await;
        assert_invalid("SendMessage", st, &v);
    }
    let (st, v) = call(
        "ReceiveMessage",
        serde_json::json!({"QueueUrl": fifo_url, "MaxNumberOfMessages": 10}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        v.get("Messages")
            .and_then(|m| m.as_array())
            .is_none_or(Vec::is_empty),
        "{v}"
    );

    let valid_single = serde_json::json!({
        "QueueUrl": fifo_url,
        "MessageBody": "single-body",
        "MessageGroupId": "g1"
    });
    let (st, v1) = call("SendMessage", valid_single.clone()).await;
    assert_eq!(st, StatusCode::OK, "{v1}");
    let (st, v2) = call("SendMessage", valid_single).await;
    assert_eq!(st, StatusCode::OK, "{v2}");
    assert_eq!(v1["MessageId"], v2["MessageId"], "content-based dedup");
    let (st, v) = call(
        "ReceiveMessage",
        serde_json::json!({"QueueUrl": fifo_url, "MaxNumberOfMessages": 10}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let msgs = v["Messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1, "{v}");
    assert_eq!(msgs[0]["MessageId"], v1["MessageId"]);

    for bad_batch in [
        serde_json::json!({
            "QueueUrl": fifo_url,
            "Entries": [
                {"Id": "ok", "MessageBody": "batch-body", "MessageGroupId": "g2"},
                {"Id": "bad", "MessageBody": "bad-body", "MessageGroupId": "g2", "MessageDeduplicationId": 123}
            ]
        }),
        serde_json::json!({
            "QueueUrl": fifo_url,
            "Entries": [
                {"Id": "bad-attr", "MessageBody": "batch-body", "MessageGroupId": "g2", "MessageAttributes": {"b": {"DataType": "Binary", "BinaryListValues": ["YQ==", null]}}}
            ]
        }),
    ] {
        let (st, v) = call("SendMessageBatch", bad_batch).await;
        assert_invalid("SendMessageBatch", st, &v);
    }
    let (st, v) = call(
        "ReceiveMessage",
        serde_json::json!({"QueueUrl": fifo_url, "MaxNumberOfMessages": 10}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        v.get("Messages")
            .and_then(|m| m.as_array())
            .is_none_or(Vec::is_empty),
        "{v}"
    );

    let valid_batch = serde_json::json!({
        "QueueUrl": fifo_url,
        "Entries": [{"Id": "ok", "MessageBody": "batch-body", "MessageGroupId": "g2"}]
    });
    let (st, b1) = call("SendMessageBatch", valid_batch.clone()).await;
    assert_eq!(st, StatusCode::OK, "{b1}");
    let (st, b2) = call("SendMessageBatch", valid_batch).await;
    assert_eq!(st, StatusCode::OK, "{b2}");
    assert_eq!(
        b1["Successful"][0]["MessageId"],
        b2["Successful"][0]["MessageId"]
    );
    let (st, v) = call(
        "ReceiveMessage",
        serde_json::json!({"QueueUrl": fifo_url, "MaxNumberOfMessages": 10}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let msgs = v["Messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1, "{v}");
    assert_eq!(msgs[0]["MessageId"], b1["Successful"][0]["MessageId"]);

    backend.engine.shutdown().await;
}

#[tokio::test]
async fn receive_message_max_number_of_messages_bounds_json_and_query() {
    use http_body_util::BodyExt;

    let backend = Arc::new(RealSqsBackend::new());
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let app = make_sqs_app(
        Arc::clone(&backend) as Arc<dyn SqsPort>,
        authority,
        PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(32)).unwrap(),
    );
    let json_call = |op: &'static str, body: serde_json::Value| {
        let (app, ak, sk) = (Arc::clone(&app), ak.clone(), sk.clone());
        async move {
            let bytes = serde_json::to_vec(&body).unwrap();
            let resp = app
                .handle_http_body(signed_sqs_json_req(op, &bytes, &ak, &sk))
                .await;
            let status = resp.status();
            let query_error = resp
                .headers()
                .get("x-amzn-query-error")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let raw = resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec();
            (status, query_error, raw)
        }
    };
    let receive_wire = |is_json: bool,
                        queue_url: &str,
                        queue_path: &str,
                        max_msgs: Option<u32>,
                        vis_timeout: u32,
                        wait_secs: u32| {
        let (app, ak, sk) = (Arc::clone(&app), ak.clone(), sk.clone());
        let queue_url = queue_url.to_owned();
        let queue_path = queue_path.to_owned();
        async move {
            let req = if is_json {
                let mut body = serde_json::json!({
                    "QueueUrl": queue_url,
                    "VisibilityTimeout": vis_timeout,
                    "WaitTimeSeconds": wait_secs,
                    "AttributeNames": ["All"],
                });
                if let Some(m) = max_msgs {
                    body["MaxNumberOfMessages"] = serde_json::json!(m);
                }
                let bytes = serde_json::to_vec(&body).unwrap();
                signed_sqs_json_req("ReceiveMessage", &bytes, &ak, &sk)
            } else {
                let mut form = format!(
                    "Action=ReceiveMessage&Version=2012-11-05&VisibilityTimeout={vis_timeout}&WaitTimeSeconds={wait_secs}&AttributeName.1=All"
                );
                if let Some(m) = max_msgs {
                    form.push_str(&format!("&MaxNumberOfMessages={m}"));
                }
                signed_sqs_req(&queue_path, None, form.as_bytes(), &ak, &sk)
            };
            let start = std::time::Instant::now();
            let resp = tokio::time::timeout(Duration::from_secs(2), app.handle_http_body(req))
                .await
                .unwrap_or_else(|_| panic!("ReceiveMessage blocked instead of rejecting/returning immediately (json={is_json}, max={max_msgs:?}, wait={wait_secs})"));
            let elapsed = start.elapsed();
            let status = resp.status();
            let query_error = resp
                .headers()
                .get("x-amzn-query-error")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let raw = resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec();
            (status, query_error, raw, elapsed)
        }
    };
    let assert_invalid = |label: &str,
                          is_json: bool,
                          status: StatusCode,
                          query_error: Option<String>,
                          raw: &[u8]| {
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{label}: {}",
            String::from_utf8_lossy(raw)
        );
        if is_json {
            let v: serde_json::Value = serde_json::from_slice(raw).unwrap();
            assert_eq!(v["__type"], "InvalidParameterValue", "{label}: {v}");
            assert_eq!(
                query_error.as_deref(),
                Some("InvalidParameterValue;Sender"),
                "{label}"
            );
        } else {
            let doc = xmltree::Element::parse(raw).unwrap();
            assert_eq!(
                doc.get_child("Error")
                    .and_then(|e| e.get_child("Code"))
                    .and_then(|c| c.get_text())
                    .as_deref(),
                Some("InvalidParameterValue"),
                "{label}: {}",
                String::from_utf8_lossy(raw)
            );
        }
    };
    let count_messages = |is_json: bool, raw: &[u8]| -> usize {
        if is_json {
            let v: serde_json::Value = serde_json::from_slice(raw).unwrap();
            v["Messages"].as_array().map_or(0, Vec::len)
        } else {
            let doc = xmltree::Element::parse(raw).unwrap();
            doc.get_child("ReceiveMessageResult").map_or(0, |r| {
                r.children
                    .iter()
                    .filter(|c| c.as_element().is_some_and(|e| e.name == "Message"))
                    .count()
            })
        }
    };

    let (st, _, raw) = json_call(
        "CreateQueue",
        serde_json::json!({"QueueName": "recv-bound-empty"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let empty_url = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();
    let empty_path = "/000000000000/recv-bound-empty";

    // Empty queue with WaitTimeSeconds=20 must reject immediately without long polling.
    for (is_json, max_msgs) in [(true, 0), (true, 11), (false, 0), (false, 11)] {
        let label = format!("empty json={is_json} max={max_msgs}");
        let (st, qerr, raw, elapsed) =
            receive_wire(is_json, &empty_url, empty_path, Some(max_msgs), 30, 20).await;
        assert!(elapsed < Duration::from_secs(2), "{label} took {elapsed:?}");
        assert_invalid(&label, is_json, st, qerr, &raw);
    }

    // Populated queue: rejected calls leave the message immediately available with receive count 1.
    let (st, _, raw) = json_call(
        "CreateQueue",
        serde_json::json!({"QueueName": "recv-bound-one"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let one_url = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();
    let one_path = "/000000000000/recv-bound-one";
    let (st, _, raw) = json_call(
        "SendMessage",
        serde_json::json!({"QueueUrl": one_url, "MessageBody": "only-one"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let one_id = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["MessageId"]
        .as_str()
        .unwrap()
        .to_owned();

    for (is_json, max_msgs) in [(true, 0), (true, 11), (false, 0), (false, 11)] {
        let label = format!("populated json={is_json} max={max_msgs}");
        let (st, qerr, raw, elapsed) =
            receive_wire(is_json, &one_url, one_path, Some(max_msgs), 30, 20).await;
        assert!(elapsed < Duration::from_secs(2), "{label} took {elapsed:?}");
        assert_invalid(&label, is_json, st, qerr, &raw);
    }

    let (st, _, raw, _) = receive_wire(true, &one_url, one_path, None, 30, 0).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let msgs = v["Messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1, "{v}");
    assert_eq!(msgs[0]["MessageId"], one_id);
    assert_eq!(msgs[0]["Attributes"]["ApproximateReceiveCount"], "1");

    // Valid controls (omitted, 1, 10) over 11 available messages prove exact counts and the 10 cap.
    let (st, _, raw) = json_call(
        "CreateQueue",
        serde_json::json!({"QueueName": "recv-bound-many"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let many_url = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();
    let many_path = "/000000000000/recv-bound-many";
    let entries: Vec<_> = (0..10)
        .map(|i| serde_json::json!({"Id": format!("m{i}"), "MessageBody": format!("body-{i}")}))
        .collect();
    let (st, _, raw) = json_call(
        "SendMessageBatch",
        serde_json::json!({"QueueUrl": many_url, "Entries": entries}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let (st, _, raw) = json_call(
        "SendMessage",
        serde_json::json!({"QueueUrl": many_url, "MessageBody": "body-10"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));

    for (is_json, max_msgs, expected) in [
        (true, None, 1),
        (false, None, 1),
        (true, Some(1), 1),
        (false, Some(1), 1),
        (true, Some(10), 10),
        (false, Some(10), 10),
    ] {
        let label = format!("valid json={is_json} max={max_msgs:?}");
        let (st, _, raw, _) = receive_wire(is_json, &many_url, many_path, max_msgs, 0, 0).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "{label}: {}",
            String::from_utf8_lossy(&raw)
        );
        assert_eq!(
            count_messages(is_json, &raw),
            expected,
            "{label}: {}",
            String::from_utf8_lossy(&raw)
        );
    }

    backend.engine.shutdown().await;
}

#[tokio::test]
async fn sqs_list_limits_json_and_query_through_gateway() {
    use contracts::table::*;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    // Real TableEngine is required: MemTable returns string GSI keys, not binary DLQ positions.
    struct PageTable(Arc<table::engine::TableEngine>, Mutex<Option<TableKey>>);
    macro_rules! fwd { ($($m:ident($r:ty)->$o:ty),*) => { $(fn $m(&self, r: &$r) -> model::Result<$o> { self.0.$m(r) })* }; }
    impl TablePort for PageTable {
        fwd!(put_item(PutItemReq)->PutItemResp, get_item(GetItemReq)->GetItemResp, get_settled_item(GetItemReq)->GetItemResp, update_item(UpdateItemReq)->UpdateItemResp, delete_item(DeleteItemReq)->DeleteItemResp, query(QueryReq)->QueryResp, batch_get(BatchGetReq)->BatchGetResp, batch_write(BatchWriteReq)->BatchWriteResp, transact_write(TransactWriteReq)->TransactWriteResp, prepare_transact_item(PrepareTransactReq)->PrepareTransactResp, commit_transact(CommitTransactReq)->(), abort_transact(AbortTransactReq)->());
        fn query_settled(&self, req: &QueryReq) -> model::Result<QueryResp> {
            let mut r = self.0.query_settled(req)?;
            if let Some(k) = self.1.lock().clone() {
                r.last_evaluated_key = Some(k);
            }
            Ok(r)
        }
        fn table_metrics(&self, id: TableId) -> model::Result<TableMetricsSnapshot> {
            self.0.table_metrics(id)
        }
    }
    fn xtext(raw: &[u8], p1: &str, p2: &str) -> Option<String> {
        let d = xmltree::Element::parse(raw).unwrap();
        Some(d.get_child(p1)?.get_child(p2)?.get_text()?.into_owned())
    }
    fn jval(raw: &[u8]) -> Value {
        serde_json::from_slice(raw).unwrap()
    }
    fn jstrs(raw: &[u8], arr: &str, field: Option<&str>) -> Vec<String> {
        jval(raw)[arr]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| field.map_or(v, |f| &v[f]).as_str().unwrap().to_owned())
            .collect()
    }
    fn xlist(raw: &[u8], tag: &str, child: Option<&str>) -> Vec<String> {
        let d = xmltree::Element::parse(raw).unwrap();
        d.get_child(tag)
            .unwrap()
            .children
            .iter()
            .filter_map(|c| {
                let e = c.as_element()?;
                let leaf = match child {
                    Some(k) => e.get_child(k)?,
                    None if e.name == "QueueUrl" => e,
                    None => return None,
                };
                Some(leaf.get_text()?.into_owned())
            })
            .collect()
    }
    fn add_opt(b: &mut Value, q: &mut String, k: &str, v: impl std::fmt::Display + Into<Value>) {
        q.push_str(&format!("&{k}={v}"));
        b[k] = v.into();
    }

    let dir = tempfile::tempdir().unwrap();
    let img = volume::device::Group::create_image(dir.path().join("s.img"), 32 << 20).unwrap();
    let store = Arc::new(volume::Store::new(img, volume::Limits::default()).unwrap());
    let slab = Arc::new(MemSlab::default());
    let raw = Arc::new(table::engine::TableEngine::new(store.clone(), slab.clone()));
    let tables = Arc::new(PageTable(raw.clone(), Mutex::new(None)));
    let clock = model::time::ManualClock::arc(300_000_000);
    let eng = SqsEngine::open_with_clock(
        store,
        slab,
        tables.clone(),
        raw,
        SqsConfig::default(),
        clock.clone(),
    );
    let (auth, ak, sk) = make_sqs_test_authority().await;
    let iso = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(32)).unwrap();
    let app = make_sqs_app(eng.clone() as Arc<dyn SqsPort>, auth, iso);

    // Fixture setup via SqsEngine; wire checks below go through the gateway.
    let qreq = |name: &str, attributes| CreateQueueReq {
        queue_name: name.into(),
        attributes,
        ..Default::default()
    };
    let dlq = eng
        .create_queue(&qreq("lw-dlq", BTreeMap::new()))
        .await
        .unwrap();
    let dlq_wire = dlq.queue_arn.replace(":gamja:", ":aws:");
    let rp = json!({"deadLetterTargetArn": dlq_wire, "maxReceiveCount": 2}).to_string();
    let attrs = BTreeMap::from([("RedrivePolicy".into(), rp)]);
    let src_a = eng
        .create_queue(&qreq("lw-src-a", attrs.clone()))
        .await
        .unwrap();
    let _src_b = eng.create_queue(&qreq("lw-src-b", attrs)).await.unwrap();
    let sreq = StartMessageMoveTaskReq {
        source_arn: dlq.queue_arn.clone(),
        destination_arn: Some(src_a.queue_arn.clone()),
        max_number_of_messages_per_second: None,
    };
    let lreq = ListMessageMoveTasksReq {
        source_arn: dlq.queue_arn.clone(),
        max_results: Some(10),
    };
    let mut h = Vec::new();
    for step in 0..2 {
        if step > 0 {
            clock.advance_secs(10);
        }
        let th = eng
            .start_message_move_task(&sreq)
            .await
            .unwrap()
            .task_handle;
        let mut ok = false;
        for _ in 0..40 {
            let r = eng.list_message_move_tasks(&lreq).await.unwrap();
            if r.results
                .iter()
                .any(|t| t.task_handle.as_deref() == Some(&th) && t.status == "COMPLETED")
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ok, "move task {th} did not complete");
        h.push(th);
    }
    let (h1, h2) = (h[0].as_str(), h[1].as_str());
    assert!(h2 > h1);

    let send = |j: bool, op: &'static str, path: &str, b: Value, q: String| {
        let (app, ak, sk, path) = (app.clone(), ak.clone(), sk.clone(), path.to_owned());
        async move {
            let form = format!("Action={op}&Version=2012-11-05{q}");
            let req = if j {
                signed_sqs_json_req(op, &serde_json::to_vec(&b).unwrap(), &ak, &sk)
            } else {
                signed_sqs_req(&path, None, form.as_bytes(), &ak, &sk)
            };
            let resp = app.handle_http_body(req).await;
            let qe = resp
                .headers()
                .get("x-amzn-query-error")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let (st, raw) = resp_bytes(resp).await;
            (st, qe, raw)
        }
    };
    let chk_bad = |j: bool, (st, qe, raw): (StatusCode, Option<String>, Vec<u8>)| {
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&raw)
        );
        if j {
            let t = jval(&raw)["__type"].as_str().map(str::to_owned);
            assert_eq!(
                (t.as_deref(), qe.as_deref()),
                (
                    Some("InvalidParameterValue"),
                    Some("InvalidParameterValue;Sender")
                )
            );
        } else {
            assert_eq!(
                xtext(&raw, "Error", "Code").as_deref(),
                Some("InvalidParameterValue")
            );
        }
    };
    let tok_of = |j: bool, raw: &[u8], tag: &str| {
        if j {
            jval(raw)["NextToken"].as_str().map(str::to_owned)
        } else {
            xtext(raw, tag, "NextToken")
        }
    };

    // Move tasks: omitted, 1, 2, 10, 0, 11 across JSON and Query.
    let mv_rows = [
        (None, Some(vec![h2])),
        (Some(1), Some(vec![h2])),
        (Some(2), Some(vec![h2, h1])),
        (Some(10), Some(vec![h2, h1])),
        (Some(0), None),
        (Some(11), None),
    ];
    for j in [false, true] {
        for (max, exp) in &mv_rows {
            let (mut b, mut q) = (
                json!({"SourceArn": dlq_wire}),
                format!("&SourceArn={dlq_wire}"),
            );
            if let Some(m) = max {
                add_opt(&mut b, &mut q, "MaxResults", *m);
            }
            let resp = send(j, "ListMessageMoveTasks", "/", b, q).await;
            let Some(want) = exp else {
                chk_bad(j, resp);
                continue;
            };
            let got = if j {
                jstrs(&resp.2, "Results", Some("TaskHandle"))
            } else {
                xlist(&resp.2, "ListMessageMoveTasksResult", Some("TaskHandle"))
            };
            assert_eq!(
                (resp.0, got.iter().map(String::as_str).collect::<Vec<_>>()),
                (StatusCode::OK, want.clone()),
                "move j={j} max={max:?}"
            );
        }
    }

    // Both queue lists: pagination, controlled omission vs 1000, bounds, bad token.
    let ops = [
        (
            "ListQueues",
            "/",
            "ListQueuesResult",
            "QueueUrls",
            json!({}),
            2,
            false,
        ),
        (
            "ListDeadLetterSourceQueues",
            "/000000000000/lw-dlq",
            "ListDeadLetterSourceQueuesResult",
            "queueUrls",
            json!({"QueueUrl": dlq.queue_url}),
            1,
            true,
        ),
    ];
    for (op, path, tag, key, base, rest, is_dlq) in ops {
        for j in [false, true] {
            let hit = |max: Option<u32>, tok: Option<&str>| {
                let (mut b, mut q) = (base.clone(), String::new());
                if let Some(m) = max {
                    add_opt(&mut b, &mut q, "MaxResults", m);
                }
                if let Some(t) = tok {
                    add_opt(&mut b, &mut q, "NextToken", t);
                }
                send(j, op, path, b, q)
            };
            let cnt = |r: &[u8]| {
                if j {
                    jstrs(r, key, None).len()
                } else {
                    xlist(r, tag, None).len()
                }
            };
            let (st, _, raw) = hit(Some(1), None).await;
            assert_eq!((st, cnt(&raw)), (StatusCode::OK, 1));
            let tok = tok_of(j, &raw, tag).expect("max=1 NextToken");
            let (st, _, raw) = hit(Some(1000), Some(&tok)).await;
            assert_eq!(
                (st, cnt(&raw), tok_of(j, &raw, tag)),
                (StatusCode::OK, rest, None)
            );
            let (pk, sk, wt) = if is_dlq {
                (
                    dlq.queue_arn.clone(),
                    KeyScalar::Binary(model::hex::decode_vec(&tok).unwrap()),
                    tok,
                )
            } else {
                (
                    "root".into(),
                    KeyScalar::String("lw-dlq".into()),
                    "lw-dlq".into(),
                )
            };
            *tables.1.lock() = Some(TableKey {
                pk: KeyScalar::String(pk),
                sk: Some(sk),
            });
            for (max, want) in [(None, None), (Some(1000), Some(wt.as_str()))] {
                let (st, _, raw) = hit(max, None).await;
                assert_eq!(
                    (st, tok_of(j, &raw, tag)),
                    (StatusCode::OK, want.map(str::to_owned))
                );
            }
            *tables.1.lock() = None;
            for m in [0, 1001] {
                chk_bad(j, hit(Some(m), None).await);
            }
            if is_dlq {
                chk_bad(j, hit(None, Some("not-hex")).await);
            }
        }
    }
    eng.shutdown().await;
}

#[tokio::test]
async fn paired_json_and_query_all_23_actions_and_errors() {
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let backend = Arc::new(RealSqsBackend::new());
    let (auth, ak, sk) = make_sqs_test_authority().await;
    let iso = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(32)).unwrap();
    let app = make_sqs_app(backend.clone() as Arc<dyn SqsPort>, auth, iso);
    const OPS: &str = "\
CreateQueue|/|{\"QueueName\":\"{n}\",\"Attributes\":{\"DelaySeconds\":\"0\"},\"tags\":{\"c\":\"1\"}}|&QueueName={n}&Attribute.1.Name=DelaySeconds&Attribute.1.Value=0&Tag.1.Key=c&Tag.1.Value=1|200|QueueUrl
GetQueueUrl|/|{\"QueueName\":\"{n}\"}|&QueueName={n}|200|{u}
SetQueueAttributes|/root/{n}|{\"QueueUrl\":\"{u}\",\"Attributes\":{\"VisibilityTimeout\":\"45\"}}|&Attribute.1.Name=VisibilityTimeout&Attribute.1.Value=45|200|
GetQueueAttributes|/root/{n}|{\"QueueUrl\":\"{u}\",\"AttributeNames\":[\"All\"]}|&AttributeName.1=All|200|45
ListQueues|/|{\"QueueNamePrefix\":\"{n}\"}|&QueueNamePrefix={n}|200|{n}
TagQueue|/root/{n}|{\"QueueUrl\":\"{u}\",\"Tags\":{\"tk\":\"tv\"}}|&Tag.1.Key=tk&Tag.1.Value=tv|200|
ListQueueTags|/root/{n}|{\"QueueUrl\":\"{u}\"}||200|tv
UntagQueue|/root/{n}|{\"QueueUrl\":\"{u}\",\"TagKeys\":[\"tk\"]}|&TagKey.1=tk|200|
AddPermission|/root/{n}|{\"QueueUrl\":\"{u}\",\"Label\":\"l\",\"AWSAccountIds\":[\"111122223333\"],\"Actions\":[\"SendMessage\"]}|&Label=l&AWSAccountId.1=111122223333&ActionName.1=SendMessage|200|
RemovePermission|/root/{n}|{\"QueueUrl\":\"{u}\",\"Label\":\"l\"}|&Label=l|200|
SendMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"MessageBody\":\"m\",\"MessageAttributes\":{\"b\":{\"DataType\":\"Binary\",\"BinaryValue\":\"YWJj\"}}}|&MessageBody=m&MessageAttribute.1.Name=b&MessageAttribute.1.Value.DataType=Binary&MessageAttribute.1.Value.BinaryValue=YWJj|200|
SendMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"MessageBody\":\"x\",\"MessageAttributes\":{\"b\":{\"DataType\":\"Binary\",\"BinaryValue\":\"%%%\"}}}|&MessageBody=x&MessageAttribute.1.Name=b&MessageAttribute.1.Value.DataType=Binary&MessageAttribute.1.Value.BinaryValue=%25%25%25|400|InvalidParameterValue
ReceiveMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"MaxNumberOfMessages\":1,\"MessageAttributeNames\":[\"All\"],\"MessageSystemAttributeNames\":[\"All\"]}|&MaxNumberOfMessages=1&MessageAttributeName.1=All&MessageSystemAttributeName.1=All|200|YWJj
ChangeMessageVisibility|/root/{n}|{\"QueueUrl\":\"{u}\",\"ReceiptHandle\":\"{h}\"}|&ReceiptHandle={hq}|400|MissingParameter
ChangeMessageVisibility|/root/{n}|{\"QueueUrl\":\"{u}\",\"ReceiptHandle\":\"{h}\",\"VisibilityTimeout\":5}|&ReceiptHandle={hq}&VisibilityTimeout=5|200|
DeleteMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"ReceiptHandle\":\"{h}\"}|&ReceiptHandle={hq}|200|
SendMessageBatch|/root/{n}|{\"QueueUrl\":\"{u}\",\"Entries\":[{\"Id\":\"x\",\"MessageBody\":\"1\"},{\"Id\":\"x\",\"MessageBody\":\"2\"}]}|&SendMessageBatchRequestEntry.1.Id=x&SendMessageBatchRequestEntry.1.MessageBody=1&SendMessageBatchRequestEntry.2.Id=x&SendMessageBatchRequestEntry.2.MessageBody=2|400|BatchEntryIdsNotDistinct
SendMessageBatch|/root/{n}|{\"QueueUrl\":\"{u}\",\"Entries\":[{\"Id\":\"a\",\"MessageBody\":\"1\"},{\"Id\":\"b\",\"MessageBody\":\"2\"}]}|&SendMessageBatchRequestEntry.1.Id=a&SendMessageBatchRequestEntry.1.MessageBody=1&SendMessageBatchRequestEntry.2.Id=b&SendMessageBatchRequestEntry.2.MessageBody=2|200|
ReceiveMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"MaxNumberOfMessages\":2}|&MaxNumberOfMessages=2|200|MessageId
ChangeMessageVisibilityBatch|/root/{n}|{\"QueueUrl\":\"{u}\",\"Entries\":[{\"Id\":\"ok\",\"ReceiptHandle\":\"{h}\",\"VisibilityTimeout\":10},{\"Id\":\"bad\",\"ReceiptHandle\":\"x\",\"VisibilityTimeout\":10}]}|&ChangeMessageVisibilityBatchRequestEntry.1.Id=ok&ChangeMessageVisibilityBatchRequestEntry.1.ReceiptHandle={hq}&ChangeMessageVisibilityBatchRequestEntry.1.VisibilityTimeout=10&ChangeMessageVisibilityBatchRequestEntry.2.Id=bad&ChangeMessageVisibilityBatchRequestEntry.2.ReceiptHandle=x&ChangeMessageVisibilityBatchRequestEntry.2.VisibilityTimeout=10|200|bad
DeleteMessageBatch|/root/{n}|{\"QueueUrl\":\"{u}\",\"Entries\":[{\"Id\":\"ok\",\"ReceiptHandle\":\"{h}\"},{\"Id\":\"bad\",\"ReceiptHandle\":\"x\"}]}|&DeleteMessageBatchRequestEntry.1.Id=ok&DeleteMessageBatchRequestEntry.1.ReceiptHandle={hq}&DeleteMessageBatchRequestEntry.2.Id=bad&DeleteMessageBatchRequestEntry.2.ReceiptHandle=x|200|bad
PurgeQueue|/root/{n}|{\"QueueUrl\":\"{u}\"}||200|
ListQueues|/|{\"QueueNamePrefix\":\"none-\"}|&QueueNamePrefix=none-|200|{}~<ListQueuesResult></ListQueuesResult>
ListDeadLetterSourceQueues|/root/{n}|{\"QueueUrl\":\"{u}\"}||200|{\"queueUrls\":[]}~<ListDeadLetterSourceQueuesResult></ListDeadLetterSourceQueuesResult>
ReceiveMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"MaxNumberOfMessages\":1,\"MessageAttributeNames\":[\"All\"]}|&MaxNumberOfMessages=1&MessageAttributeName.1=All|200|{\"Messages\":[]}~<ReceiveMessageResult></ReceiveMessageResult>
SendMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"MessageBody\":\"a<&>\\\"'b\",\"MessageAttributes\":{\"a\":{\"DataType\":\"String\",\"StringValue\":\"v<&>\",\"StringListValues\":[\"s1\"]},\"b\":{\"DataType\":\"Binary\",\"BinaryValue\":\"YWJj\",\"BinaryListValues\":[\"YQ==\"]}}}|&MessageBody=a%3C%26%3E%22%27b&MessageAttribute.1.Name=a&MessageAttribute.1.Value.DataType=String&MessageAttribute.1.Value.StringValue=v%3C%26%3E&MessageAttribute.2.Name=b&MessageAttribute.2.Value.DataType=Binary&MessageAttribute.2.Value.BinaryValue=YWJj|200|
ReceiveMessage|/root/{n}|{\"QueueUrl\":\"{u}\",\"MaxNumberOfMessages\":1,\"MessageAttributeNames\":[\"All\"]}|&MaxNumberOfMessages=1&MessageAttributeName.1=All|200|\"BinaryListValues\":[\"YQ==\"]~<Body>a&lt;&amp;&gt;&quot;&apos;b</Body>
CreateQueue|/|{\"QueueName\":\"d-{n}\"}|&QueueName=d-{n}|200|
SetQueueAttributes|/root/{n}|{\"QueueUrl\":\"{u}\",\"Attributes\":{\"RedrivePolicy\":\"{\\\"deadLetterTargetArn\\\":\\\"arn:gamja:sqs:us-east-1:root:d-{n}\\\",\\\"maxReceiveCount\\\":2}\"}}|&Attribute.1.Name=RedrivePolicy&Attribute.1.Value=%7B%22deadLetterTargetArn%22%3A%22arn%3Agamja%3Asqs%3Aus-east-1%3Aroot%3Ad-{n}%22%2C%22maxReceiveCount%22%3A2%7D|200|
ListDeadLetterSourceQueues|/root/d-{n}|{\"QueueUrl\":\"https://sqs.local/root/d-{n}\"}||200|
StartMessageMoveTask|/|{\"SourceArn\":\"arn:gamja:sqs:us-east-1:root:d-{n}\",\"DestinationArn\":\"arn:gamja:sqs:us-east-1:root:{n}\"}|&SourceArn=arn:gamja:sqs:us-east-1:root:d-{n}&DestinationArn=arn:gamja:sqs:us-east-1:root:{n}|200|TaskHandle
ListMessageMoveTasks|/|{\"SourceArn\":\"arn:gamja:sqs:us-east-1:root:d-{n}\"}|&SourceArn=arn:gamja:sqs:us-east-1:root:d-{n}|200|
CancelMessageMoveTask|/|{\"TaskHandle\":\"{th}\"}|&TaskHandle={th}|0|
DeleteQueue|/root/{n}|{\"QueueUrl\":\"{u}\"}||200|
NoSuchOp|/|{}||400|{unk}";
    for (j, n) in [(true, "p-j"), (false, "p-q")] {
        let unk = ["InvalidAction", "UnsupportedOperation"][usize::from(j)];
        let (mut u, mut h, mut th) = (String::new(), String::new(), String::new());
        for line in OPS.lines() {
            let f: Vec<&str> = line.split('|').collect();
            let hq = enc(&h);
            let sub = |s: &str| {
                let mut o = s.replace("{n}", n).replace("{u}", &u).replace("{h}", &h);
                o = o.replace("{hq}", &hq).replace("{th}", &th);
                o.replace("{unk}", unk)
            };
            let body = if j {
                sub(f[2])
            } else {
                format!("Action={}&Version=2012-11-05{}", f[0], sub(f[3]))
            };
            let req = signed_sqs_req(&sub(f[1]), j.then_some(f[0]), body.as_bytes(), &ak, &sk);
            let resp = app.clone().handle_http_body(req).await;
            let rid = resp
                .headers()
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let (st, raw) = resp_bytes(resp).await;
            let s = String::from_utf8_lossy(&raw);
            if st == StatusCode::OK {
                let rid = rid.as_deref().expect("x-amzn-requestid");
                assert!(j || s.contains(&format!("<RequestId>{rid}</RequestId>")));
            }
            let code: u16 = f[4].parse().unwrap();
            let want = f[5]
                .split_once('~')
                .map_or(f[5], |(a, b)| if j { a } else { b });
            let ok = (code == 0
                && (st == StatusCode::OK || s.contains("ResourceNotFoundException")))
                || (st.as_u16() == code && s.contains(&sub(want)));
            assert!(ok, "{} j={j}: {st} {s}", f[0]);
            let pick = |k: &str| {
                let (o, c) = if j {
                    (format!(r#""{k}":""#), r#"""#.into())
                } else {
                    (format!("<{k}>"), format!("</{k}>"))
                };
                s.split_once(&o)
                    .unwrap()
                    .1
                    .split(&c)
                    .next()
                    .unwrap()
                    .to_owned()
            };
            match f[0] {
                "CreateQueue" if u.is_empty() => u = pick("QueueUrl"),
                "GetQueueAttributes" => assert_eq!(
                    (s.contains("GamjaGeneration"), s.contains("GamjaRevision")),
                    (j, j)
                ),
                "ReceiveMessage" if f[5].starts_with('"') => assert_eq!(
                    (
                        s.contains(r#""StringListValues":["s1"]"#),
                        s.contains("ListValues"),
                    ),
                    (j, j),
                    "{s}"
                ),
                "ReceiveMessage" if !f[5].starts_with('{') => h = pick("ReceiptHandle"),
                "StartMessageMoveTask" => th = pick("TaskHandle"),
                "PurgeQueue" if !j => {
                    let pad = |r: std::ops::Range<usize>| {
                        r.map(|i| format!("&A{i}=0")).collect::<String>()
                    };
                    let call = |p: &str, body: &str| {
                        let req = signed_sqs_req(p, None, body.as_bytes(), &ak, &sk);
                        let app = app.clone();
                        async move {
                            let (st, raw) = resp_bytes(app.handle_http_body(req).await).await;
                            (st, String::from_utf8_lossy(&raw).into_owned())
                        }
                    };
                    let e1 = "&SendMessageBatchRequestEntry.1.Id=e1&SendMessageBatchRequestEntry.1.MessageBody=m1";
                    let e2 = "&SendMessageBatchRequestEntry.2.Id=e2&SendMessageBatchRequestEntry.2.MessageBody=m2";
                    let b = format!("Action=SendMessageBatch&Version=2012-11-05{e1}");
                    let q = format!("/root/{n}");
                    let rx = "Action=ReceiveMessage&Version=2012-11-05&MaxNumberOfMessages=10";
                    let cases = [
                        (
                            "over_cap",
                            q.clone(),
                            format!("{b}{}{e2}", pad(0..508)),
                            false,
                        ),
                        (
                            "split_overflow",
                            format!("{q}?{b}{}", pad(0..254)),
                            format!(
                                "{}{}",
                                pad(254..508),
                                "&SendMessageBatchRequestEntry.2.Id=e2"
                            )[1..]
                                .into(),
                            false,
                        ),
                        (
                            "dup_overflow",
                            q.clone(),
                            format!("{b}{}", "&dup=1".repeat(509)),
                            false,
                        ),
                        (
                            "exact_512",
                            format!("{q}?{}", b.replace("=m1", "=old")),
                            format!("{}{e1}{e2}", pad(0..504))[1..].into(),
                            true,
                        ),
                    ];
                    let mut fails = Vec::new();
                    for (name, p, body, ok) in cases {
                        let (st, s) = call(&p, &body).await;
                        let (_, rs) = call(&q, rx).await;
                        let good = if ok {
                            st == 200
                                && s.contains("<Id>e1</Id>")
                                && s.contains("<Id>e2</Id>")
                                && rs.contains("<Body>m1</Body>")
                                && rs.contains("<Body>m2</Body>")
                                && !rs.contains("<Body>old</Body>")
                        } else {
                            st == 400
                                && s.contains("InvalidParameterValue")
                                && !rs.contains("<Message>")
                        };
                        if !good {
                            fails.push(format!("{name}: {st} {s} | rx={rs}"));
                        }
                    }
                    assert!(fails.is_empty(), "{}", fails.join("\n"));
                }
                _ => {}
            }
        }
    }
    backend.engine.shutdown().await;
}
