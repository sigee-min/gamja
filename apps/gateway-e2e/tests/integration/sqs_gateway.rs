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
use gamja_gw_sqs::{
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
async fn dual_wire_json_and_query_xml_conformance_over_http() {
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::new());
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(32)).unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4 * 1024 * 1024,
            max_inflight_body_bytes: 16 * 1024 * 1024,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http(
        listener,
        None,
        app,
        16,
        Duration::from_secs(5),
        Duration::from_secs(1),
        stop_rx,
    ));

    // 1. awsJson1_0: CreateQueue -> SendMessage -> ReceiveMessage -> Missing Queue error
    let (st, _, body) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.CreateQueue"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        br#"{"QueueName":"dual-wire-q","tags":{"env":"prod"}}"#,
    )
    .await;
    assert_eq!(st, 200, "body={body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let q_url = created["QueueUrl"].as_str().unwrap().to_owned();

    let (st, _, body) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.SendMessage"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        serde_json::json!({
            "QueueUrl": q_url,
            "MessageBody": "hello",
            "MessageAttributes": {
                "trace": { "DataType": "String", "StringValue": "t1" }
            }
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(st, 200, "body={body}");

    // 2. Legacy 2012-11-05 Query XML: ReceiveMessage via QueueUrl inferred from URL path
    let (st, _, xml_body) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/000000000000/dual-wire-q",
        &[("Content-Type", FORM)],
        b"Action=ReceiveMessage&Version=2012-11-05&MaxNumberOfMessages=1&MessageAttributeName.1=All",
    )
    .await;
    assert_eq!(st, 200, "xml={xml_body}");
    let doc = xmltree::Element::parse(xml_body.as_bytes()).unwrap();
    assert_eq!(doc.name, "ReceiveMessageResponse");
    let rec_res = doc.get_child("ReceiveMessageResult").unwrap();
    let msg = rec_res.get_child("Message").unwrap();
    assert_eq!(
        msg.get_child("Body").unwrap().get_text().as_deref(),
        Some("hello")
    );

    // 3. Exact AWS error code on both protocols
    let (st, head, err_json) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.GetQueueUrl"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        br#"{"QueueName":"no-such-q"}"#,
    )
    .await;
    assert_eq!(st, 400);
    assert!(head.contains("AWS.SimpleQueueService.NonExistentQueue;Sender"));
    assert!(err_json.contains("QueueDoesNotExist"));

    let (st, _, err_xml) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[("Content-Type", FORM)],
        b"Action=GetQueueUrl&Version=2012-11-05&QueueName=no-such-q",
    )
    .await;
    assert_eq!(st, 400);
    let edoc = xmltree::Element::parse(err_xml.as_bytes()).unwrap();
    assert_eq!(edoc.name, "ErrorResponse");
    assert_eq!(
        edoc.get_child("Error")
            .unwrap()
            .get_child("Code")
            .unwrap()
            .get_text()
            .as_deref(),
        Some("AWS.SimpleQueueService.NonExistentQueue")
    );

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn delete_message_batch_authorized_with_sqs_delete_message_only() {
    let backend = Arc::new(RealSqsBackend::new());
    let created = backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "orders".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    backend
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "order-1".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let received = backend
        .receive_message(&ReceiveMessageReq {
            queue_url: created.queue_url.clone(),
            max_number_of_messages: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    let receipt_handle = received.messages[0].receipt_handle.clone();

    let (authority, _, _) = make_sqs_test_authority().await;
    let sess = authority
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            "GwSqs-Test-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let allow_key = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "sqs-delete-only".into(),
                description: "scoped DeleteMessage grant".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:DeleteMessage","Resource":"arn:aws:sqs:us-east-1:root:orders"}]}"#
                        .to_owned(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let deny_key = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "sqs-receive-only".into(),
                description: "no DeleteMessage grant".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:ReceiveMessage","Resource":"arn:aws:sqs:us-east-1:root:orders"}]}"#
                        .to_owned(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();

    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(8)).unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http(
        listener,
        None,
        Arc::clone(&app),
        16,
        Duration::from_secs(5),
        Duration::from_secs(1),
        stop_rx,
    ));

    let payload = serde_json::json!({
        "QueueUrl": created.queue_url,
        "Entries": [{"Id": "0", "ReceiptHandle": receipt_handle}],
    })
    .to_string();
    let (st_ok, _, body_ok) = send_signed_http(
        addr,
        &allow_key.access_key,
        allow_key.secret_access_key.expose_secret(),
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.DeleteMessageBatch"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        payload.as_bytes(),
    )
    .await;
    assert_eq!(
        st_ok, 200,
        "expected 200 with sqs:DeleteMessage grant: {body_ok}"
    );
    assert!(body_ok.contains("\"Successful\""), "body={body_ok}");

    let (st_denied, _, body_denied) = send_signed_http(
        addr,
        &deny_key.access_key,
        deny_key.secret_access_key.expose_secret(),
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.DeleteMessageBatch"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        payload.as_bytes(),
    )
    .await;
    assert_eq!(
        st_denied, 403,
        "expected 403 without sqs:DeleteMessage grant: {body_denied}"
    );

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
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

impl contracts::test_support::TestTablePort for FaultableAuthTable {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(self.inner.as_ref())
    }

    fn get_item(
        &self,
        req: &contracts::table::GetItemReq,
    ) -> model::Result<contracts::table::GetItemResp> {
        if let Some(detail) = *self.fail_authz_detail.lock()
            && *self.sessions_table.lock() != Some(req.table_id)
        {
            return Err(model::Error::ResourceExhausted(detail.into()));
        }
        contracts::table::TablePort::get_item(self.inner.as_ref(), req)
    }
}
contracts::impl_table_port!(FaultableAuthTable);
contracts::reject_vector_search!(FaultableAuthTable);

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
        let tables = contracts::table::PlatformTableClient::new(auth_table.clone(), inner.clone())
            .with_directory(inner);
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
async fn json_create_queue_authorizes_caller_namespace_arn() {
    let h = AuthzHarness::start().await;
    let create = |name: &str| serde_json::json!({ "QueueName": name });

    let (st, body) = h
        .json(&h.other_scoped, "CreateQueue", create("j-other"))
        .await;
    assert_eq!(st, 403, "other-namespace grant must be denied: {body}");
    assert!(!h.queue_exists("root", "j-other").await);
    assert!(!h.queue_exists("tenant-b", "j-other").await);

    let (st, body) = h.json(&h.root_scoped, "CreateQueue", create("j-ok")).await;
    assert_eq!(st, 200, "caller-namespace grant must be allowed: {body}");
    assert!(h.queue_exists("root", "j-ok").await);
    h.stop().await;
}

#[tokio::test]
async fn query_create_queue_authorizes_caller_namespace_arn() {
    let h = AuthzHarness::start().await;
    let (st, body) = h
        .query(&h.other_scoped, "/", "Action=CreateQueue&QueueName=q-other")
        .await;
    assert_eq!(st, 403, "other-namespace grant must be denied: {body}");
    assert!(!h.queue_exists("root", "q-other").await);
    assert!(!h.queue_exists("tenant-b", "q-other").await);

    let (st, body) = h
        .query(&h.root_scoped, "/", "Action=CreateQueue&QueueName=q-ok")
        .await;
    assert_eq!(st, 200, "caller-namespace grant must be allowed: {body}");
    assert!(h.queue_exists("root", "q-ok").await);
    h.stop().await;
}

#[tokio::test]
async fn tenant_sts_session_create_and_get_queue_url_authorize_tenant_arn() {
    let h = AuthzHarness::start().await;
    let create = |name: &str| serde_json::json!({ "QueueName": name });
    let existing = serde_json::json!({ "QueueName": "existing" });

    let (st, body) = h
        .json(&h.tenant_root_scoped, "CreateQueue", create("tj-root"))
        .await;
    assert_eq!(st, 403, "JSON CreateQueue root-scoped grant: {body}");
    let (st, body) = h
        .query(
            &h.tenant_root_scoped,
            "/",
            "Action=CreateQueue&QueueName=tq-root",
        )
        .await;
    assert_eq!(st, 403, "Query CreateQueue root-scoped grant: {body}");
    for (ns, name) in [
        ("root", "tj-root"),
        ("tenant-a", "tj-root"),
        ("root", "tq-root"),
        ("tenant-a", "tq-root"),
    ] {
        assert!(
            !h.queue_exists(ns, name).await,
            "{ns}/{name} must not exist"
        );
    }
    let (st, body) = h
        .json(&h.tenant_root_scoped, "GetQueueUrl", existing.clone())
        .await;
    assert_eq!(st, 403, "JSON GetQueueUrl root-scoped grant: {body}");
    let (st, body) = h
        .query(
            &h.tenant_root_scoped,
            "/",
            "Action=GetQueueUrl&QueueName=existing",
        )
        .await;
    assert_eq!(st, 403, "Query GetQueueUrl root-scoped grant: {body}");

    let (st, body) = h
        .json(&h.tenant_scoped, "CreateQueue", create("tj-ok"))
        .await;
    assert_eq!(st, 200, "JSON CreateQueue tenant grant: {body}");
    let (st, body) = h
        .query(&h.tenant_scoped, "/", "Action=CreateQueue&QueueName=tq-ok")
        .await;
    assert_eq!(st, 200, "Query CreateQueue tenant grant: {body}");
    assert!(h.queue_exists("tenant-a", "tj-ok").await);
    assert!(h.queue_exists("tenant-a", "tq-ok").await);
    assert!(!h.queue_exists("root", "tj-ok").await);
    assert!(!h.queue_exists("root", "tq-ok").await);
    let (st, body) = h.json(&h.tenant_scoped, "GetQueueUrl", existing).await;
    assert_eq!(st, 200, "JSON GetQueueUrl tenant grant: {body}");
    assert!(body.contains("tenant-a/existing"), "{body}");
    let (st, body) = h
        .query(
            &h.tenant_scoped,
            "/",
            "Action=GetQueueUrl&QueueName=existing",
        )
        .await;
    assert_eq!(st, 200, "Query GetQueueUrl tenant grant: {body}");
    assert!(body.contains("tenant-a/existing"), "{body}");
    h.stop().await;
}

#[tokio::test]
async fn json_get_queue_url_and_send_message_deny_cross_namespace() {
    let h = AuthzHarness::start().await;
    let get = |owner: Option<&str>| match owner {
        Some(owner) => {
            serde_json::json!({ "QueueName": "existing", "QueueOwnerAWSAccountId": owner })
        }
        None => serde_json::json!({ "QueueName": "existing" }),
    };
    let (st, body) = h.json(&h.root_scoped, "GetQueueUrl", get(None)).await;
    assert_eq!(st, 200, "same-namespace GetQueueUrl: {body}");
    let (st, body) = h.json(&h.all, "GetQueueUrl", get(Some("tenant-b"))).await;
    assert_eq!(
        st, 403,
        "cross-namespace GetQueueUrl must be denied: {body}"
    );
    let (st, body) = h.json(&h.other_scoped, "GetQueueUrl", get(None)).await;
    assert_eq!(
        st, 403,
        "other-namespace grant must not resolve caller queue: {body}"
    );

    let send = |url: &str| serde_json::json!({ "QueueUrl": url, "MessageBody": "m" });
    let (st, body) = h.json(&h.all, "SendMessage", send("/root/existing")).await;
    assert_eq!(st, 200, "same-namespace SendMessage: {body}");
    let (st, body) = h
        .json(&h.all, "SendMessage", send("/tenant-b/existing"))
        .await;
    assert_eq!(
        st, 403,
        "cross-namespace SendMessage must be denied: {body}"
    );
    let (st, body) = h
        .json(&h.all, "SendMessage", send("/tenant-b/missing"))
        .await;
    assert_eq!(
        st, 403,
        "cross-namespace missing queue must be denied: {body}"
    );
    h.stop().await;
}

#[tokio::test]
async fn query_get_queue_url_and_send_message_deny_cross_namespace() {
    let h = AuthzHarness::start().await;
    let (st, body) = h
        .query(&h.root_scoped, "/", "Action=GetQueueUrl&QueueName=existing")
        .await;
    assert_eq!(st, 200, "same-namespace GetQueueUrl: {body}");
    let (st, body) = h
        .query(
            &h.all,
            "/",
            "Action=GetQueueUrl&QueueName=existing&QueueOwnerAWSAccountId=tenant-b",
        )
        .await;
    assert_eq!(
        st, 403,
        "cross-namespace GetQueueUrl must be denied: {body}"
    );

    let send = "Action=SendMessage&MessageBody=m";
    let (st, body) = h.query(&h.all, "/root/existing", send).await;
    assert_eq!(st, 200, "same-namespace SendMessage: {body}");
    let (st, body) = h.query(&h.all, "/tenant-b/existing", send).await;
    assert_eq!(
        st, 403,
        "cross-namespace SendMessage must be denied: {body}"
    );
    h.stop().await;
}

#[tokio::test]
async fn queue_policy_and_lookup_failures_gate_dispatch() {
    let h = AuthzHarness::start().await;
    let sends = || h.backend.sends.load(Ordering::Relaxed);
    let send = |name: &str| serde_json::json!({"QueueUrl": format!("/root/{name}"), "MessageBody": "test"});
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
        let (st, body) = h.json(&h.all, "SendMessage", send("permitted")).await;
        assert_eq!(st, status, "{body}");
        assert_eq!(sends(), 0);
    }
    let (st, body) = h.json(&h.all, "SendMessage", send("blocked")).await;
    assert_eq!(st, 403, "{body}");
    assert_eq!(sends(), 0);
    let (st, body) = h.json(&h.all, "SendMessage", send("missing")).await;
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("QueueDoesNotExist"), "{body}");
    assert_eq!(sends(), 1);
    let (st, body) = h.json(&h.all, "SendMessage", send("permitted")).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(sends(), 2);
    h.stop().await;
}

#[tokio::test]
async fn get_queue_url_reports_retryable_5xx_on_authz_backend_failure_and_keeps_explicit_deny() {
    let h = AuthzHarness::start().await;
    let calls = || h.backend.get_queue_url_calls.load(Ordering::Relaxed);
    let secret = "injected-sqs-authz-rpc-saturation-detail";
    let capture = model::log::LogCapture::new(model::log::LogLevel::Error);

    // 1. Authorization backend failure on GetQueueUrl returns retryable 500 InternalError
    //    (Receiver fault) with a fixed safe message and never executes the SQS backend.
    *h.auth_table.fail_authz_detail.lock() = Some(secret);
    h.authority.authorizer().invalidate_cache();
    let (st, head, body) = h
        .json_full(
            &h.root_scoped,
            "GetQueueUrl",
            serde_json::json!({ "QueueName": "existing" }),
        )
        .await;
    assert_eq!(st, 500, "JSON GetQueueUrl backend failure: {head}\n{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("x-amzn-query-error: internalerror;receiver"),
        "expected retryable Receiver header, got: {head}"
    );
    assert!(body.contains("InternalError"), "{body}");
    assert!(
        body.contains("SQS authorization temporarily unavailable"),
        "{body}"
    );
    assert!(
        !body.contains(secret),
        "wire response must not leak internal detail: {body}"
    );
    assert_eq!(calls(), 0);

    h.authority.authorizer().invalidate_cache();
    let (st, _, body) = h
        .query_full(&h.root_scoped, "/", "Action=GetQueueUrl&QueueName=existing")
        .await;
    assert_eq!(st, 500, "Query GetQueueUrl backend failure: {body}");
    assert!(body.contains("<Type>Receiver</Type>"), "{body}");
    assert!(body.contains("<Code>InternalError</Code>"), "{body}");
    assert!(
        body.contains("SQS authorization temporarily unavailable"),
        "{body}"
    );
    assert!(
        !body.contains(secret),
        "wire response must not leak internal detail: {body}"
    );
    assert!(
        capture.snapshot().contains(secret),
        "internal backend error detail must be logged"
    );
    assert_eq!(calls(), 0);

    // 2. With backend healthy, explicit policy denial remains 403 AccessDeniedException (no work),
    //    while an allowed caller succeeds with 200.
    *h.auth_table.fail_authz_detail.lock() = None;
    let (st, body) = h
        .json(
            &h.explicit_deny_get_queue_url,
            "GetQueueUrl",
            serde_json::json!({ "QueueName": "existing" }),
        )
        .await;
    assert_eq!(st, 403, "JSON explicit deny GetQueueUrl: {body}");
    assert!(body.contains("AccessDeniedException"), "{body}");
    assert_eq!(calls(), 0);

    let (st, body) = h
        .query(
            &h.explicit_deny_get_queue_url,
            "/",
            "Action=GetQueueUrl&QueueName=existing",
        )
        .await;
    assert_eq!(st, 403, "Query explicit deny GetQueueUrl: {body}");
    assert!(
        body.contains("<Code>AccessDeniedException</Code>"),
        "{body}"
    );
    assert_eq!(calls(), 0);

    let (st, body) = h
        .json(
            &h.root_scoped,
            "GetQueueUrl",
            serde_json::json!({ "QueueName": "existing" }),
        )
        .await;
    assert_eq!(st, 200, "healthy allowed GetQueueUrl: {body}");
    assert_eq!(calls(), 1);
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

fn signed_sqs_json_req(action: &str, body: &[u8], ak: &str, sk: &str) -> Request<Full<Bytes>> {
    let target = format!("AmazonSQS.{action}");
    let dt = model::time::format_amz_date(model::time::now_secs());
    let az = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sqs",
        },
        "POST",
        "/",
        "127.0.0.1",
        &dt,
        Some(&target),
        body,
    );
    Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, SQS_JSON_CONTENT_TYPE)
        .header("x-amz-target", target)
        .header("x-amz-date", dt)
        .header("x-amz-content-sha256", auth::sigv4::sha256_hex(body))
        .header(header::AUTHORIZATION, az)
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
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
    let dp_gate = Arc::new(AsyncGate::new());
    let cp_gate = Arc::new(AsyncGate::new());
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::with_gates(
        Arc::clone(&dp_gate),
        Arc::clone(&cp_gate),
    ));
    let created_q = backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "orders".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let (_admin, gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(gw_auth)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits {
        preauth: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 1_000,
            burst: 1_000,
        },
        control: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 1_000,
            burst: 1_000,
        },
        data: PlaneBudgetLimits {
            max_concurrent: 1,
            rate_limit_rps: 1_000,
            burst: 1_000,
        },
        concurrency_retry_after_secs: 2,
    })
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        Arc::clone(&plane),
        SqsGatewayLimits {
            max_body_bytes: 1 << 20,
            max_inflight_body_bytes: 4 << 20,
            max_inflight_response_bytes: 4 << 20,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    let send_body = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": created_q.queue_url,
        "MessageBody": "hello",
    }))
    .unwrap();

    // 1. Saturate DP -> second DP gets 429 + Retry-After, CP gets 200.
    let dp_release = dp_gate.arm();
    let app_dp = Arc::clone(&app);
    let dp_req = signed_sqs_json_req("SendMessage", &send_body, &ak, &sk);
    let dp_task = tokio::spawn(async move { app_dp.handle_http_body(dp_req).await });
    dp_gate.wait_entered().await;

    let dp_overflow = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("SendMessage", &send_body, &ak, &sk))
        .await;
    assert_eq!(dp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(dp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    let cp_during_dp = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("ListQueues", b"{}", &ak, &sk))
        .await;
    assert_eq!(cp_during_dp.status(), StatusCode::OK);

    let _ = dp_release.send(());
    assert_eq!(dp_task.await.unwrap().status(), StatusCode::OK);

    // 2. Saturate CP -> second CP gets 429 + Retry-After, DP gets 200.
    let cp_release = cp_gate.arm();
    let app_cp = Arc::clone(&app);
    let cp_req = signed_sqs_json_req("ListQueues", b"{}", &ak, &sk);
    let cp_task = tokio::spawn(async move { app_cp.handle_http_body(cp_req).await });
    cp_gate.wait_entered().await;

    let cp_overflow = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("ListQueues", b"{}", &ak, &sk))
        .await;
    assert_eq!(cp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    let dp_during_cp = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("SendMessage", &send_body, &ak, &sk))
        .await;
    assert_eq!(dp_during_cp.status(), StatusCode::OK);

    let _ = cp_release.send(());
    assert_eq!(cp_task.await.unwrap().status(), StatusCode::OK);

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
    assert_eq!(snap.preauth.inflight, 1);
    assert_eq!(snap.control.inflight, 0);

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
    assert_eq!(flood_reject.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        flood_reject.headers().get(header::RETRY_AFTER).unwrap(),
        "2"
    );

    flood_task.abort();
    let _ = flood_task.await;
    drop(tx);

    let snap = plane.snapshot();
    assert_eq!(snap.control.admitted_total, 2);
    assert_eq!(snap.data.admitted_total, 2);
    assert_eq!(snap.preauth.rejected_concurrency_total, 1);
    assert_eq!(snap.control.rejected_concurrency_total, 1);
    assert_eq!(snap.data.rejected_concurrency_total, 1);

    plane.drain().await;
    assert!(plane.is_draining());
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
}

#[tokio::test]
async fn live_cp_revocation_rejects_delete_queue_immediately_at_t0() {
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::new());
    let created_q = backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "doomed-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let (admin, gw_auth, cookie, csrf, ak, sk) = make_shared_authorities().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(gw_auth)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 1 << 20,
            max_inflight_body_bytes: 4 << 20,
            max_inflight_response_bytes: 4 << 20,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    let warm = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("ListQueues", b"{}", &ak, &sk))
        .await;
    assert_eq!(warm.status(), StatusCode::OK);

    admin.revoke_static_key(&cookie, &csrf, &ak).await.unwrap();

    let del_body = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": created_q.queue_url,
    }))
    .unwrap();
    let del = Arc::clone(&app)
        .handle_http_body(signed_sqs_json_req("DeleteQueue", &del_body, &ak, &sk))
        .await;
    assert_eq!(
        del.status(),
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

#[tokio::test]
async fn cp_and_dp_rate_exhaustion_never_starve_opposite_plane() {
    let backend: Arc<dyn SqsPort> = Arc::new(RealSqsBackend::new());
    let created_q = backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "rate-orders".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let send_body = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": created_q.queue_url,
        "MessageBody": "hello",
    }))
    .unwrap();

    let (_admin, gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities().await;

    for (dp_rps, dp_burst, cp_rps, cp_burst, exhaust_dp) in
        [(1, 1, 1_000, 1_000, true), (1_000, 1_000, 1, 1, false)]
    {
        let verifier =
            Arc::new(SigV4Verifier::new("us-east-1", 300, Some(Arc::clone(&gw_auth))).unwrap());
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
        let app = SqsGatewayApp::new(
            Arc::clone(&backend),
            verifier,
            Arc::clone(&plane),
            SqsGatewayLimits {
                max_body_bytes: 1 << 20,
                max_inflight_body_bytes: 4 << 20,
                max_inflight_response_bytes: 4 << 20,
                body_read_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(5),
            },
        );

        let (exhaust_op, exhaust_body, opp_op, opp_body) = if exhaust_dp {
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

        let r1 = Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(exhaust_op, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(exhaust_op, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r2.headers().contains_key(header::RETRY_AFTER));

        let opp = Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(opp_op, opp_body, &ak, &sk))
            .await;
        assert_eq!(opp.status(), StatusCode::OK);

        let snap = plane.snapshot();
        if exhaust_dp {
            assert_eq!(snap.data.rejected_rate_limit_total, 1);
            assert_eq!(snap.control.admitted_total, 1);
        } else {
            assert_eq!(snap.control.rejected_rate_limit_total, 1);
            assert_eq!(snap.data.admitted_total, 1);
        }
    }
}

struct GatewayManualClock(std::sync::atomic::AtomicU64);

impl GatewayManualClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(std::sync::atomic::AtomicU64::new(now_ms)))
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl model::time::Clock for GatewayManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn signed_sqs_query_req(path: &str, body: &[u8], ak: &str, sk: &str) -> Request<Full<Bytes>> {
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
        None,
        body,
    );
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, "127.0.0.1")
        .header(header::CONTENT_TYPE, FORM)
        .header("x-amz-date", dt)
        .header("x-amz-content-sha256", auth::sigv4::sha256_hex(body))
        .header(header::AUTHORIZATION, az)
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
}

async fn resp_bytes(resp: http::Response<Full<Bytes>>) -> (StatusCode, Vec<u8>) {
    use http_body_util::BodyExt;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

#[tokio::test(start_paused = true)]
async fn fifo_receive_request_attempt_id_json_and_query_through_gateway() {
    let clock = GatewayManualClock::new(200_000_000);
    let backend = Arc::new(RealSqsBackend::with_clock(clock.clone()));
    backend.engine.shutdown().await;

    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(32)).unwrap();
    let app = SqsGatewayApp::new(
        Arc::clone(&backend) as Arc<dyn SqsPort>,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4 * 1024 * 1024,
            max_inflight_body_bytes: 16 * 1024 * 1024,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
        },
    );

    // Create one FIFO queue and one Standard queue via JSON.
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(
                "CreateQueue",
                br#"{"QueueName":"gw-attempt.fifo","Attributes":{"FifoQueue":"true"}}"#,
                &ak,
                &sk,
            ))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let fifo_url = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(
                "CreateQueue",
                br#"{"QueueName":"gw-attempt-std"}"#,
                &ak,
                &sk,
            ))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let std_url = serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["QueueUrl"]
        .as_str()
        .unwrap()
        .to_owned();

    // Empty long poll via JSON with ReceiveRequestAttemptId returns empty without caching.
    let empty_lp_json = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": fifo_url,
        "WaitTimeSeconds": 2,
        "ReceiveRequestAttemptId": "gw-lp-json",
    }))
    .unwrap();
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(
                "ReceiveMessage",
                &empty_lp_json,
                &ak,
                &sk,
            ))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert!(v["Messages"].as_array().unwrap().is_empty());

    // Empty long poll via Query with ReceiveRequestAttemptId returns empty without caching.
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_query_req(
                "/000000000000/gw-attempt.fifo",
                b"Action=ReceiveMessage&Version=2012-11-05&WaitTimeSeconds=2&ReceiveRequestAttemptId=gw-lp-xml",
                &ak,
                &sk,
            ))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let doc = xmltree::Element::parse(raw.as_slice()).unwrap();
    assert!(
        doc.get_child("ReceiveMessageResult")
            .unwrap()
            .get_child("Message")
            .is_none()
    );

    // Send messages to two independent FIFO groups.
    for (group, dedup, body) in [("g1", "d1", "group1-body"), ("g2", "d2", "group2-body")] {
        let send_payload = serde_json::to_vec(&serde_json::json!({
            "QueueUrl": fifo_url,
            "MessageBody": body,
            "MessageGroupId": group,
            "MessageDeduplicationId": dedup,
        }))
        .unwrap();
        let (st, _) = resp_bytes(
            Arc::clone(&app)
                .handle_http_body(signed_sqs_json_req("SendMessage", &send_payload, &ak, &sk))
                .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Receive via JSON with ReceiveRequestAttemptId="gw-lp-json" (reusing the earlier empty-LP ID).
    let recv_json = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": fifo_url,
        "MaxNumberOfMessages": 1,
        "VisibilityTimeout": 30,
        "AttributeNames": ["All"],
        "ReceiveRequestAttemptId": "gw-lp-json",
    }))
    .unwrap();
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req("ReceiveMessage", &recv_json, &ak, &sk))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let first_json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let first_msg = &first_json["Messages"][0];
    let first_id = first_msg["MessageId"].as_str().unwrap().to_owned();
    let first_rh = first_msg["ReceiptHandle"].as_str().unwrap().to_owned();
    let first_group = first_msg["Attributes"]["MessageGroupId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        first_msg["Attributes"]["ApproximateReceiveCount"]
            .as_str()
            .unwrap(),
        "1"
    );

    // Retry via JSON after +15s -> identical message, receipt, receive count=1, visibility reset to +45s.
    clock.advance_ms(15_000);
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req("ReceiveMessage", &recv_json, &ak, &sk))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let retry_json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(retry_json["Messages"].as_array().unwrap().len(), 1);
    assert_eq!(retry_json["Messages"][0]["MessageId"], first_id);
    assert_eq!(retry_json["Messages"][0]["ReceiptHandle"], first_rh);
    assert_eq!(
        retry_json["Messages"][0]["Attributes"]["ApproximateReceiveCount"],
        "1"
    );

    // Retry the SAME engine-owned attempt via Query XML -> identical message and receipt handle!
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_query_req(
                "/000000000000/gw-attempt.fifo",
                b"Action=ReceiveMessage&Version=2012-11-05&MaxNumberOfMessages=1&VisibilityTimeout=30&AttributeName.1=All&ReceiveRequestAttemptId=gw-lp-json",
                &ak,
                &sk,
            ))
            .await,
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

    // Unrelated FIFO group progresses normally when receiving without ReceiveRequestAttemptId (Query).
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_query_req(
                "/000000000000/gw-attempt.fifo",
                b"Action=ReceiveMessage&Version=2012-11-05&MaxNumberOfMessages=1&VisibilityTimeout=30&AttributeName.1=All",
                &ak,
                &sk,
            ))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let doc2 = xmltree::Element::parse(raw.as_slice()).unwrap();
    let xmsg2 = doc2
        .get_child("ReceiveMessageResult")
        .unwrap()
        .get_child("Message")
        .unwrap();
    let second_id = xmsg2
        .get_child("MessageId")
        .unwrap()
        .get_text()
        .unwrap()
        .into_owned();
    assert_ne!(second_id, first_id);
    let second_group = xmsg2
        .children
        .iter()
        .filter_map(|n| n.as_element())
        .filter(|e| e.name == "Attribute")
        .find(|e| {
            e.get_child("Name").and_then(|n| n.get_text()).as_deref() == Some("MessageGroupId")
        })
        .and_then(|e| e.get_child("Value").and_then(|v| v.get_text()))
        .unwrap()
        .into_owned();
    assert_ne!(second_group, first_group);

    // Past original 30s deadline (t=+35s), first message is still invisible because retry reset visibility to +45s.
    clock.advance_ms(20_000);
    backend.engine.drive_wheel_once();
    let omitted_json = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": fifo_url,
        "MaxNumberOfMessages": 1,
        "VisibilityTimeout": 30,
    }))
    .unwrap();
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(
                "ReceiveMessage",
                &omitted_json,
                &ak,
                &sk,
            ))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["Messages"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Standard queue rejects ReceiveRequestAttemptId on both JSON and Query.
    let std_json = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": std_url,
        "ReceiveRequestAttemptId": "not-allowed-on-std",
    }))
    .unwrap();
    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req("ReceiveMessage", &std_json, &ak, &sk))
            .await,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&raw).contains("InvalidParameterValue"));

    let (st, raw) = resp_bytes(
        Arc::clone(&app)
            .handle_http_body(signed_sqs_query_req(
                "/000000000000/gw-attempt-std",
                b"Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId=not-allowed-on-std",
                &ak,
                &sk,
            ))
            .await,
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

    // Invalid values on FIFO queue fail consistently on JSON (empty, space, too long, non-string)
    // and Query (empty, space, too long).
    let long_id = "z".repeat(129);
    for bad_json in [
        serde_json::json!({"QueueUrl": fifo_url, "ReceiveRequestAttemptId": ""}),
        serde_json::json!({"QueueUrl": fifo_url, "ReceiveRequestAttemptId": "bad id"}),
        serde_json::json!({"QueueUrl": fifo_url, "ReceiveRequestAttemptId": long_id}),
        serde_json::json!({"QueueUrl": fifo_url, "ReceiveRequestAttemptId": 12345}),
    ] {
        let payload = serde_json::to_vec(&bad_json).unwrap();
        let (st, raw) = resp_bytes(
            Arc::clone(&app)
                .handle_http_body(signed_sqs_json_req("ReceiveMessage", &payload, &ak, &sk))
                .await,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_json}, got {}",
            String::from_utf8_lossy(&raw)
        );
        assert!(String::from_utf8_lossy(&raw).contains("InvalidParameterValue"));
    }

    let long_query = format!(
        "Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId={}",
        "z".repeat(129)
    );
    for bad_q in [
        "Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId=",
        "Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId=bad%20id",
        long_query.as_str(),
    ] {
        let (st, raw) = resp_bytes(
            Arc::clone(&app)
                .handle_http_body(signed_sqs_query_req(
                    "/000000000000/gw-attempt.fifo",
                    bad_q.as_bytes(),
                    &ak,
                    &sk,
                ))
                .await,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_q}");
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
