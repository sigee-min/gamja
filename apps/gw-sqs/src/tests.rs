//! Dual wire (`awsJson1_0` + `2012-11-05` Query XML), SigV4 `"sqs"`, and HTTP/1.1 conformance
//! tests for `gamja-gw-sqs`.

use crate::{
    auth_sigv4::{
        SigV4Credentials, SigV4Request, SigV4Verifier, SqsAuthContext, SqsCaller, sign_v4,
    },
    config::{
        MAX_BODY_BYTES_CEILING, MAX_INFLIGHT_BODY_BYTES_CEILING,
        MAX_INFLIGHT_RESPONSE_BYTES_CEILING, MIN_BODY_BYTES, MIN_INFLIGHT_RESPONSE_BYTES,
        SqsGatewayConfig, default_max_inflight_response_bytes,
    },
    error::{SQS_JSON_CONTENT_TYPE, SqsWireFormat},
    gateway::router::{SqsGatewayApp, SqsGatewayLimits, serve_http},
};
use contracts::sqs::{
    ListQueuesReq, ListQueuesResp, ReceiveMessageReq, ReceiveMessageResp, SqsError, SqsFuture,
    SqsMessage, SqsPort, SqsRpcRequest,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use std::{collections::VecDeque, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
};

/// Minimal non-storing `SqsPort` for pre-auth HTTP body-budget tests that only exercise `ListQueues`.
#[derive(Default)]
struct EmptyListSqs;

impl SqsPort for EmptyListSqs {
    fn list_queues<'a>(&'a self, _: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async { Ok(ListQueuesResp::default()) })
    }
    contracts::reject_sqs_ops! {
        create_queue(contracts::sqs::CreateQueueReq) -> contracts::sqs::CreateQueueResp,
        delete_queue(contracts::sqs::DeleteQueueReq) -> (),
        get_queue_url(contracts::sqs::GetQueueUrlReq) -> contracts::sqs::GetQueueUrlResp,
        get_queue_attributes(contracts::sqs::GetQueueAttributesReq) -> contracts::sqs::GetQueueAttributesResp,
        set_queue_attributes(contracts::sqs::SetQueueAttributesReq) -> (),
        purge_queue(contracts::sqs::PurgeQueueReq) -> (),
        send_message(contracts::sqs::SendMessageReq) -> contracts::sqs::SendMessageResp,
        send_message_batch(contracts::sqs::SendMessageBatchReq) -> contracts::sqs::SendMessageBatchResp,
        receive_message(ReceiveMessageReq) -> ReceiveMessageResp,
        delete_message(contracts::sqs::DeleteMessageReq) -> (),
        delete_message_batch(contracts::sqs::DeleteMessageBatchReq) -> contracts::sqs::DeleteMessageBatchResp,
        change_message_visibility(contracts::sqs::ChangeMessageVisibilityReq) -> (),
        change_message_visibility_batch(contracts::sqs::ChangeMessageVisibilityBatchReq) -> contracts::sqs::ChangeMessageVisibilityBatchResp,
        add_permission(contracts::sqs::AddPermissionReq) -> (),
        remove_permission(contracts::sqs::RemovePermissionReq) -> (),
        tag_queue(contracts::sqs::TagQueueReq) -> (),
        untag_queue(contracts::sqs::UntagQueueReq) -> (),
        list_queue_tags(contracts::sqs::ListQueueTagsReq) -> contracts::sqs::ListQueueTagsResp,
        list_dead_letter_source_queues(contracts::sqs::ListDeadLetterSourceQueuesReq) -> contracts::sqs::ListDeadLetterSourceQueuesResp,
        start_message_move_task(contracts::sqs::StartMessageMoveTaskReq) -> contracts::sqs::StartMessageMoveTaskResp,
        cancel_message_move_task(contracts::sqs::CancelMessageMoveTaskReq) -> contracts::sqs::CancelMessageMoveTaskResp,
        list_message_move_tasks(contracts::sqs::ListMessageMoveTasksReq) -> contracts::sqs::ListMessageMoveTasksResp,
        get_queue_authz_info(str) -> contracts::sqs::QueueAuthzInfo,
    }
}

/// Fault-only receive feeder for response-byte budget accounting on oversized multi-MiB frames.
struct PausedReceiveSqs {
    msgs: Mutex<VecDeque<SqsMessage>>,
    pause: Mutex<Option<oneshot::Receiver<()>>>,
}

impl SqsPort for PausedReceiveSqs {
    fn receive_message<'a>(
        &'a self,
        _: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            let pause = self.pause.lock().take();
            if let Some(pause) = pause {
                pause.await.unwrap();
            }
            let messages = self.msgs.lock().pop_front().into_iter().collect();
            Ok(ReceiveMessageResp { messages })
        })
    }
    contracts::reject_sqs_ops! {
        create_queue(contracts::sqs::CreateQueueReq) -> contracts::sqs::CreateQueueResp,
        delete_queue(contracts::sqs::DeleteQueueReq) -> (),
        get_queue_url(contracts::sqs::GetQueueUrlReq) -> contracts::sqs::GetQueueUrlResp,
        get_queue_attributes(contracts::sqs::GetQueueAttributesReq) -> contracts::sqs::GetQueueAttributesResp,
        set_queue_attributes(contracts::sqs::SetQueueAttributesReq) -> (),
        list_queues(ListQueuesReq) -> ListQueuesResp,
        purge_queue(contracts::sqs::PurgeQueueReq) -> (),
        send_message(contracts::sqs::SendMessageReq) -> contracts::sqs::SendMessageResp,
        send_message_batch(contracts::sqs::SendMessageBatchReq) -> contracts::sqs::SendMessageBatchResp,
        delete_message(contracts::sqs::DeleteMessageReq) -> (),
        delete_message_batch(contracts::sqs::DeleteMessageBatchReq) -> contracts::sqs::DeleteMessageBatchResp,
        change_message_visibility(contracts::sqs::ChangeMessageVisibilityReq) -> (),
        change_message_visibility_batch(contracts::sqs::ChangeMessageVisibilityBatchReq) -> contracts::sqs::ChangeMessageVisibilityBatchResp,
        add_permission(contracts::sqs::AddPermissionReq) -> (),
        remove_permission(contracts::sqs::RemovePermissionReq) -> (),
        tag_queue(contracts::sqs::TagQueueReq) -> (),
        untag_queue(contracts::sqs::UntagQueueReq) -> (),
        list_queue_tags(contracts::sqs::ListQueueTagsReq) -> contracts::sqs::ListQueueTagsResp,
        list_dead_letter_source_queues(contracts::sqs::ListDeadLetterSourceQueuesReq) -> contracts::sqs::ListDeadLetterSourceQueuesResp,
        start_message_move_task(contracts::sqs::StartMessageMoveTaskReq) -> contracts::sqs::StartMessageMoveTaskResp,
        cancel_message_move_task(contracts::sqs::CancelMessageMoveTaskReq) -> contracts::sqs::CancelMessageMoveTaskResp,
        list_message_move_tasks(contracts::sqs::ListMessageMoveTasksReq) -> contracts::sqs::ListMessageMoveTasksResp,
        get_queue_authz_info(str) -> contracts::sqs::QueueAuthzInfo,
    }
}

async fn send_raw_http(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
    read_http_response(&mut stream).await
}

fn format_amz_date(secs: u64) -> String {
    let (sec, rem) = (secs % 60, secs / 60);
    let (min, rem) = (rem % 60, rem / 60);
    let (hr, z) = (rem % 24, (rem / 24) as i64 + 719_468);
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097) as u64);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    format!(
        "{:04}{m:02}{d:02}T{hr:02}{min:02}{sec:02}Z",
        yoe as i64 + era * 400 + i64::from(m <= 2)
    )
}

pub(crate) async fn make_sqs_test_authority() -> (Arc<auth::Authority>, String, String) {
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        contracts::test_support::MemTable::new(),
    ));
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
                description: "gw-sqs unit test".into(),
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
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();
    (authority, ak, sk)
}

pub(crate) async fn send_signed_http(
    addr: std::net::SocketAddr,
    ak: &str,
    sk: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let host = addr.to_string();
    let amz_date = format_amz_date(model::time::now_secs());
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
    let mut all_headers: Vec<(&str, &str)> = headers.to_vec();
    all_headers.push(("X-Amz-Date", &amz_date));
    all_headers.push(("X-Amz-Content-Sha256", &payload_hash));
    all_headers.push(("Authorization", &auth_header));
    send_raw_http(addr, path, &all_headers, body).await
}

#[test]
fn config_env_overrides_and_validation() {
    use gateway_kit::GatewayConfigSpec as _;
    let cfg = SqsGatewayConfig::from_env_with(|k| match k {
        "GAMJA_SQS_BIND" => Some("127.0.0.1:8085".into()),
        "GAMJA_SQS_REGION" => Some("ap-northeast-2".into()),
        "GAMJA_SQS_MAX_BODY_BYTES" => Some("65536".into()),
        "GAMJA_SQS_MAX_INFLIGHT_BODY_BYTES" => Some("131072".into()),
        model::env::SQS_MAX_INFLIGHT_RESPONSE_BYTES => {
            Some(MIN_INFLIGHT_RESPONSE_BYTES.to_string())
        }
        "GAMJA_SQS_BODY_READ_TIMEOUT_SECONDS" => Some("5".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg.base.bind.port(), 8085);
    assert_eq!(cfg.region, "ap-northeast-2");
    assert_eq!(cfg.max_body_bytes, 65_536);
    assert_eq!(cfg.max_inflight_body_bytes, 131_072);
    assert_eq!(cfg.max_inflight_response_bytes, MIN_INFLIGHT_RESPONSE_BYTES);
    assert_eq!(cfg.body_read_timeout_seconds, 5);

    // Reject below minimum single-request body limit.
    let bad = SqsGatewayConfig {
        max_body_bytes: MIN_BODY_BYTES - 1,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    // Reject above maximum single-request body limit.
    let bad = SqsGatewayConfig {
        max_body_bytes: MAX_BODY_BYTES_CEILING + 1,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    // Reject aggregate in-flight body ceiling smaller than max_body_bytes.
    let bad = SqsGatewayConfig {
        max_body_bytes: 8 * 1024 * 1024,
        max_inflight_body_bytes: 4 * 1024 * 1024,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    // Reject aggregate in-flight body ceiling exceeding safe hard ceiling.
    let bad = SqsGatewayConfig {
        max_inflight_body_bytes: MAX_INFLIGHT_BODY_BYTES_CEILING + 1,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    for max_inflight_response_bytes in [
        MIN_INFLIGHT_RESPONSE_BYTES - 1,
        MAX_INFLIGHT_RESPONSE_BYTES_CEILING + 1,
    ] {
        assert!(
            SqsGatewayConfig {
                max_inflight_response_bytes,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    // Reject zero body-read timeout or body-read timeout exceeding request timeout.
    let bad = SqsGatewayConfig {
        body_read_timeout_seconds: 0,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    let bad = SqsGatewayConfig {
        request_timeout_seconds: 10,
        body_read_timeout_seconds: 11,
        ..Default::default()
    };
    assert!(bad.validate().is_err());
}

#[tokio::test]
async fn receive_budget_admits_before_backend_and_tracks_emitted_bytes() {
    let (resume, pause) = oneshot::channel();
    let messages = ['"', 'x', 'y']
        .into_iter()
        .map(|ch| SqsMessage {
            body: ch.to_string().repeat(if ch == '"' {
                3 * 1024 * 1024
            } else {
                8 * 1024 * 1024
            }),
            ..Default::default()
        })
        .collect();
    let backend = Arc::new(PausedReceiveSqs {
        msgs: Mutex::new(messages),
        pause: Mutex::new(Some(pause)),
    });
    let queue_url = "https://sqs.us-east-1.gamja.local/000000000000/receive-budget".to_owned();

    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, None).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(4),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend.clone(),
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 4096,
            max_inflight_response_bytes: MIN_INFLIGHT_RESPONSE_BYTES,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let receive = |fmt| {
        app.execute_request(
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: queue_url.clone(),
                ..Default::default()
            }),
            "ReceiveMessage",
            fmt,
            "budget-test",
        )
    };
    let first = receive(SqsWireFormat::QueryXml);
    tokio::pin!(first);
    let rejected = tokio::select! {
        biased;
        _ = &mut first => panic!("first receive must wait for the backend"),
        rejected = receive(SqsWireFormat::Json10) => rejected,
    };
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(backend.msgs.lock().len(), 3);

    resume.send(()).unwrap();
    let xml = first.await;
    assert_eq!(xml.status(), StatusCode::OK);
    let bytes = xml
        .into_body()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(bytes.len() > 18 * 1024 * 1024);

    let rejected = receive(SqsWireFormat::QueryXml).await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    let err_xml = rejected
        .into_body()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(
        std::str::from_utf8(&err_xml)
            .unwrap()
            .contains("<Code>OverLimit</Code>")
    );
    // Rejection happened before calling the backend, so both remaining messages are preserved.
    assert_eq!(backend.msgs.lock().len(), 2);

    drop(bytes);
    let json = receive(SqsWireFormat::Json10).await;
    assert_eq!(json.status(), StatusCode::OK);
    let bytes = json
        .into_body()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(bytes.len() > 8 * 1024 * 1024);
    assert_eq!(backend.msgs.lock().len(), 1);
}

#[tokio::test]
async fn sigv4_sqs_service_rejects_missing_or_wrong_scope() {
    let verifier = SigV4Verifier::new("us-east-1", 300, None).unwrap();
    let headers = HeaderMap::new();
    let err = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:ListQueues",
        false,
        SqsAuthContext {
            resource_arn: "*".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, contracts::sqs::SqsErrorCode::AccessDenied);

    let mut bad_headers = HeaderMap::new();
    let sig = sign_v4(
        SigV4Credentials {
            access_key: "AKIAEXAMPLENOTREAL",
            secret_key: "secret",
            region: "us-east-1",
            service: "s3",
        },
        "POST",
        "/",
        "127.0.0.1:8085",
        "20261207T000000Z",
        Some("AmazonSQS.ListQueues"),
        b"{}",
    );
    bad_headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&sig).unwrap(),
    );
    let err2 = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &bad_headers,
            body: b"{}",
        },
        "sqs:ListQueues",
        false,
        SqsAuthContext {
            resource_arn: "*".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err2.code, contracts::sqs::SqsErrorCode::AccessDenied);
}

#[tokio::test]
async fn unsigned_sqs_request_enforces_anonymous_authorizer_and_staleness() {
    let (authority, _ak, _sk) = make_sqs_test_authority().await;
    let queue_arn = "arn:aws:sqs:us-east-1:root:public-q".to_owned();
    let tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(
        model::time::now_ms(),
        60_000,
    ));
    let verifier = SigV4Verifier::new("us-east-1", 300, Some(authority))
        .unwrap()
        .with_sync_tracker(Arc::clone(&tracker));
    let headers = HeaderMap::new();

    // 1. No resource policy -> default-deny for anonymous caller.
    let denied = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn.clone(),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(denied.code, contracts::sqs::SqsErrorCode::AccessDenied);

    // 2. Wildcard Principal "*" must still deny anonymous callers; explicit {"Gamja":"anonymous"} permits.
    let star_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"sqs:SendMessage","Resource":"{queue_arn}"}}]}}"#
    );
    let star_denied = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn.clone(),
            resource_policy_json: Some(star_policy),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(star_denied.code, contracts::sqs::SqsErrorCode::AccessDenied);

    let public_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Gamja":"anonymous"}},"Action":"sqs:SendMessage","Resource":"{queue_arn}"}}]}}"#
    );
    let allowed = authenticate_and_authorize(
        &verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn.clone(),
            resource_policy_json: Some(public_policy.clone()),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .expect("explicit queue resource policy must allow Principal::anonymous()");
    assert!(matches!(allowed, SqsCaller::Anonymous));

    // 3. Stale SecuritySyncTracker rejects unsigned requests even with allow-all queue policy.
    let stale_tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(1, 1_000));
    let stale_verifier = verifier.with_sync_tracker(stale_tracker);
    let stale_err = authenticate_and_authorize(
        &stale_verifier,
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: b"{}",
        },
        "sqs:SendMessage",
        true,
        SqsAuthContext {
            resource_arn: queue_arn,
            resource_policy_json: Some(public_policy),
            resource_policy_namespace: Some("root".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(stale_err.code, contracts::sqs::SqsErrorCode::AccessDenied);
}

/// Authenticate then authorize, mirroring the router's caller-bound authorization order.
async fn authenticate_and_authorize(
    verifier: &SigV4Verifier,
    request: SigV4Request<'_>,
    action: &str,
    is_write: bool,
    ctx: SqsAuthContext,
) -> Result<SqsCaller, SqsError> {
    let caller = verifier.authenticate(request, is_write).await?;
    verifier.authorize(&caller, action, ctx).await?;
    Ok(caller)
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

async fn wait_for_app_state(
    app: &SqsGatewayApp,
    expected_inflight: usize,
    expected_permits: usize,
) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let preauth = app.plane().snapshot().preauth;
            let avail = preauth.capacity.saturating_sub(preauth.inflight);
            if app.inflight_body_bytes() == expected_inflight && avail == expected_permits as u64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for expected gateway permit/budget state");
}

#[tokio::test]
async fn pre_auth_slow_and_chunked_incomplete_bodies_timeout_and_release_resources() {
    let backend: Arc<dyn SqsPort> = Arc::new(EmptyListSqs);
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(4),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_millis(120),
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

    // 1. Content-Length declared incomplete body stalls -> 408 Request Timeout, zero leaks.
    let mut slow_cl = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n{{\"partial\":true"
    );
    slow_cl.write_all(req.as_bytes()).await.unwrap();
    let (status, _, body) = read_http_response(&mut slow_cl).await;
    assert_eq!(status, 408);
    assert!(body.contains("RequestTimeout"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    // 2. Fragmented chunked incomplete body stalls -> 408 Request Timeout, zero leaks.
    let mut slow_chunked = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
    );
    slow_chunked.write_all(req.as_bytes()).await.unwrap();
    let (status, _, body) = read_http_response(&mut slow_chunked).await;
    assert_eq!(status, 408);
    assert!(body.contains("RequestTimeout"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    // 3. Subsequent normal signed request succeeds immediately.
    let (st, _, _) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st, 200);
    wait_for_app_state(&app, 0, 4).await;

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn pre_auth_max_size_body_succeeds_and_oversized_rejected_without_leaking_budget() {
    let backend: Arc<dyn SqsPort> = Arc::new(EmptyListSqs);
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let max_body = 4096;
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(4),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: max_body,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_secs(2),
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

    // Exact max_body_bytes JSON payload succeeds (whitespace-padded JSON object).
    let mut exact_payload = Vec::with_capacity(max_body);
    exact_payload.extend_from_slice(b"{");
    exact_payload.resize(max_body - 1, b' ');
    exact_payload.push(b'}');
    assert_eq!(exact_payload.len(), max_body);
    let (st, _, _) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        &exact_payload,
    )
    .await;
    assert_eq!(st, 200);
    wait_for_app_state(&app, 0, 4).await;

    // Oversized by 1 byte with Content-Length -> 413 Payload Too Large, zero budget leaked.
    let oversized = vec![b' '; max_body + 1];
    let (st, _, body) = send_raw_http(
        addr,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        &oversized,
    )
    .await;
    assert_eq!(st, 413);
    assert!(body.contains("OverLimit"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    // Oversized chunked body -> 413 Payload Too Large, zero budget leaked.
    let mut chunked_stream = TcpStream::connect(addr).await.unwrap();
    let chunk_data = vec![b'a'; max_body + 1];
    let head = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
        chunk_data.len()
    );
    chunked_stream.write_all(head.as_bytes()).await.unwrap();
    let _ = chunked_stream.write_all(&chunk_data).await;
    let _ = chunked_stream.write_all(b"\r\n0\r\n\r\n").await;
    let (st, _, body) = read_http_response(&mut chunked_stream).await;
    assert_eq!(st, 413);
    assert!(body.contains("OverLimit"), "body={body}");
    wait_for_app_state(&app, 0, 4).await;

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn concurrent_aggregate_body_budget_enforces_ceiling_across_cancel_and_timeout() {
    let backend: Arc<dyn SqsPort> = Arc::new(EmptyListSqs);
    let (authority, ak, sk) = make_sqs_test_authority().await;
    let verifier = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(8),
    )
    .unwrap();
    let app = SqsGatewayApp::new(
        backend,
        verifier,
        plane,
        SqsGatewayLimits {
            max_body_bytes: 4096,
            max_inflight_body_bytes: 8192,
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout: Duration::from_millis(250),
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

    // Two concurrent stalled 4096-byte bodies saturate the 8192-byte aggregate budget
    // while 6 active-request permits are still available.
    let partial_req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Target: AmazonSQS.ListQueues\r\nContent-Type: {SQS_JSON_CONTENT_TYPE}\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{{"
    );
    let mut s1 = TcpStream::connect(addr).await.unwrap();
    s1.write_all(partial_req.as_bytes()).await.unwrap();
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(partial_req.as_bytes()).await.unwrap();

    wait_for_app_state(&app, 8192, 6).await;

    // A 3rd request needing 64 bytes must be rejected immediately with 429 without exceeding ceiling.
    let (st, _, body) = send_raw_http(
        addr,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        &[b' '; 64],
    )
    .await;
    assert_eq!(st, 429);
    assert!(body.contains("OverLimit"), "body={body}");
    assert_eq!(app.inflight_body_bytes(), 8192);

    // Abruptly disconnect client 1 (cancellation) and let client 2 hit the body-read timeout.
    drop(s1);
    let (st2, _, body2) = read_http_response(&mut s2).await;
    assert_eq!(st2, 408);
    assert!(body2.contains("RequestTimeout"), "body={body2}");

    wait_for_app_state(&app, 0, 8).await;

    // After both release, a normal signed request is admitted and succeeds cleanly.
    let (st3, _, _) = send_signed_http(
        addr,
        &ak,
        &sk,
        "/",
        &[
            ("X-Amz-Target", "AmazonSQS.ListQueues"),
            ("Content-Type", SQS_JSON_CONTENT_TYPE),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st3, 200);
    wait_for_app_state(&app, 0, 8).await;

    let _ = stop_tx.send(true);
    srv.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stack_create_reauthorizes_at_each_attempt() -> model::Result<()> {
    struct CreateOnlySqs;
    impl SqsPort for CreateOnlySqs {
        fn create_queue<'a>(
            &'a self,
            req: &'a contracts::sqs::CreateQueueReq,
        ) -> SqsFuture<'a, contracts::sqs::CreateQueueResp> {
            Box::pin(async move {
                Ok(contracts::sqs::CreateQueueResp {
                    queue_url: format!(
                        "https://sqs.us-east-1.gamja.local/000000000000/{}",
                        req.queue_name
                    ),
                    queue_arn: format!("arn:aws:sqs:us-east-1:root:{}", req.queue_name),
                })
            })
        }
        contracts::reject_sqs_ops! {
            delete_queue(contracts::sqs::DeleteQueueReq) -> (),
            get_queue_url(contracts::sqs::GetQueueUrlReq) -> contracts::sqs::GetQueueUrlResp,
            get_queue_attributes(contracts::sqs::GetQueueAttributesReq) -> contracts::sqs::GetQueueAttributesResp,
            set_queue_attributes(contracts::sqs::SetQueueAttributesReq) -> (),
            list_queues(ListQueuesReq) -> ListQueuesResp,
            purge_queue(contracts::sqs::PurgeQueueReq) -> (),
            send_message(contracts::sqs::SendMessageReq) -> contracts::sqs::SendMessageResp,
            send_message_batch(contracts::sqs::SendMessageBatchReq) -> contracts::sqs::SendMessageBatchResp,
            receive_message(ReceiveMessageReq) -> ReceiveMessageResp,
            delete_message(contracts::sqs::DeleteMessageReq) -> (),
            delete_message_batch(contracts::sqs::DeleteMessageBatchReq) -> contracts::sqs::DeleteMessageBatchResp,
            change_message_visibility(contracts::sqs::ChangeMessageVisibilityReq) -> (),
            change_message_visibility_batch(contracts::sqs::ChangeMessageVisibilityBatchReq) -> contracts::sqs::ChangeMessageVisibilityBatchResp,
            add_permission(contracts::sqs::AddPermissionReq) -> (),
            remove_permission(contracts::sqs::RemovePermissionReq) -> (),
            tag_queue(contracts::sqs::TagQueueReq) -> (),
            untag_queue(contracts::sqs::UntagQueueReq) -> (),
            list_queue_tags(contracts::sqs::ListQueueTagsReq) -> contracts::sqs::ListQueueTagsResp,
            list_dead_letter_source_queues(contracts::sqs::ListDeadLetterSourceQueuesReq) -> contracts::sqs::ListDeadLetterSourceQueuesResp,
            start_message_move_task(contracts::sqs::StartMessageMoveTaskReq) -> contracts::sqs::StartMessageMoveTaskResp,
            cancel_message_move_task(contracts::sqs::CancelMessageMoveTaskReq) -> contracts::sqs::CancelMessageMoveTaskResp,
            list_message_move_tasks(contracts::sqs::ListMessageMoveTasksReq) -> contracts::sqs::ListMessageMoveTasksResp,
            get_queue_authz_info(str) -> contracts::sqs::QueueAuthzInfo,
        }
    }

    gateway_kit::http::test_support::stack::exercise_json_gateway(
        pki::PeerRole::GatewaySqs,
        [(
            contracts::stack_rpc::mutation::Action::Create,
            "AmazonSQS.CreateQueue",
            br#"{"QueueName":"orders"}"#,
        )],
        |authority, pool| {
            let backend: Arc<dyn SqsPort> = Arc::new(CreateOnlySqs);
            let verifier = Arc::new(
                SigV4Verifier::new("us-east-1", 300, Some(authority))
                    .unwrap()
                    .with_stack_pool(pool),
            );
            let plane = gateway_kit::PlaneIsolation::new(
                gateway_kit::PlaneIsolationLimits::default_for_max_active(8),
            )
            .unwrap();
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
            move |request| app.clone().handle_http_body(request)
        },
    )
    .await
}

#[test]
fn wire_parsers_decode_and_reject_non_string_receive_request_attempt_id() {
    let ok_json = crate::wire_json::decode_json_request(
        "ReceiveMessage",
        br#"{"QueueUrl":"https://sqs.local/000000000000/q.fifo","ReceiveRequestAttemptId":"att-1"}"#,
    )
    .unwrap();
    assert!(matches!(
        ok_json,
        SqsRpcRequest::ReceiveMessage(ref r)
            if r.receive_request_attempt_id.as_deref() == Some("att-1")
    ));

    let null_json = crate::wire_json::decode_json_request(
        "ReceiveMessage",
        br#"{"QueueUrl":"https://sqs.local/000000000000/q.fifo","ReceiveRequestAttemptId":null}"#,
    )
    .unwrap();
    assert!(matches!(
        null_json,
        SqsRpcRequest::ReceiveMessage(ref r) if r.receive_request_attempt_id.is_none()
    ));

    let empty_json = crate::wire_json::decode_json_request(
        "ReceiveMessage",
        br#"{"QueueUrl":"https://sqs.local/000000000000/q.fifo","ReceiveRequestAttemptId":""}"#,
    )
    .unwrap();
    assert!(matches!(
        empty_json,
        SqsRpcRequest::ReceiveMessage(ref r) if r.receive_request_attempt_id.as_deref() == Some("")
    ));

    for bad in [
        br#"{"QueueUrl":"https://sqs.local/000000000000/q.fifo","ReceiveRequestAttemptId":123}"#
            .as_slice(),
        br#"{"QueueUrl":"https://sqs.local/000000000000/q.fifo","ReceiveRequestAttemptId":true}"#,
        br#"{"QueueUrl":"https://sqs.local/000000000000/q.fifo","ReceiveRequestAttemptId":[]}"#,
    ] {
        let err = crate::wire_json::decode_json_request("ReceiveMessage", bad).unwrap_err();
        assert_eq!(
            err.code,
            contracts::sqs::SqsErrorCode::InvalidParameterValue
        );
    }

    let (_, ok_xml) = crate::wire_xml::decode_query_request(
        "/000000000000/q.fifo",
        "",
        b"Action=ReceiveMessage&Version=2012-11-05&ReceiveRequestAttemptId=att-xml",
    )
    .unwrap();
    assert!(matches!(
        ok_xml,
        SqsRpcRequest::ReceiveMessage(ref r)
            if r.receive_request_attempt_id.as_deref() == Some("att-xml")
    ));
}
