use super::{
    CREATED, OK, SIMPLE, X_AMZ_FUNCTION_ERROR, X_AMZN_ERROR_TYPE,
    support::{FUNCTIONS, Fixture, PassRole, ROLE, assert_status, json_body, zip},
};
use function::aws::wire::X_AMZN_REQUEST_ID;
use http::{Method, header::AUTHORIZATION};
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{sleep, timeout},
};
use transport::http_client::HttpRequest;

#[tokio::test]
async fn memory_failures_leave_http_gateway_ready_for_healthy_invocations() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    for (name, source) in [
        (
            "heap",
            "exports.handler = () => { const a = new Array(1e7).fill(1.5); globalThis.b = a.concat(a,a,a,a,a,a,a,a,a,a,a); const k = []; for (;;) k.push({}); };",
        ),
        (
            "typed-array",
            "exports.handler = () => new Uint8Array(512 * 1024 * 1024).length;",
        ),
        (
            "wasm",
            "exports.handler = () => new WebAssembly.Memory({initial: 8192});",
        ),
        ("healthy", SIMPLE),
    ] {
        let created = fixture
            .request(
                Method::POST,
                FUNCTIONS,
                Some(json!({
                    "FunctionName": name, "Runtime": "nodejs22.x", "Handler": "index.handler",
                    "Role": ROLE, "MemorySize": 128, "Timeout": 10,
                    "Code": {"ZipFile": zip(&[("index.js", source)])},
                })),
                &[],
            )
            .await;
        assert_status(&created, CREATED);
        let outcome = fixture
            .request(
                Method::POST,
                &format!("{FUNCTIONS}/{name}/invocations"),
                Some(json!({})),
                &[],
            )
            .await;
        assert_status(&outcome, OK);
        if name == "healthy" {
            assert!(!outcome.headers.contains_key(X_AMZ_FUNCTION_ERROR));
            assert_eq!(json_body(&outcome), true);
        } else {
            assert_eq!(outcome.headers[X_AMZ_FUNCTION_ERROR], "Unhandled");
            let error = json_body(&outcome);
            assert_ne!(error["errorType"], "Sandbox.Timedout", "{name}: {error}");
            if name == "heap" {
                assert_eq!(error["errorType"], "Sandbox.OutOfMemory");
            }
        }
    }
}

/// Send only headers. Hyper sends 100 Continue when the gateway first polls the body.
pub(super) async fn begin_body(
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

pub(super) async fn read_head(stream: &mut BufReader<TcpStream>) -> (String, http::HeaderMap) {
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

async fn assert_early_error(
    mut stream: BufReader<TcpStream>,
    status: u16,
    error: &str,
) -> contracts::RequestId {
    let (line, headers) = read_head(&mut stream).await;
    assert_eq!(
        line.split_ascii_whitespace().nth(1).unwrap(),
        status.to_string()
    );
    assert_eq!(headers[X_AMZN_ERROR_TYPE], error);
    headers[X_AMZN_REQUEST_ID]
        .to_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// Sign invalid JSON of exactly the allowed size. A 400 proves it reached
/// parsing after verification. Overflow must instead stop at the HTTP reader.
async fn assert_wire_limit(
    fixture: &Fixture,
    method: Method,
    path: &str,
    kind: Option<&str>,
    limit: usize,
) {
    let mut request = fixture.prepare(method, path, None);
    if let Some(kind) = kind {
        request.headers.insert(
            function::aws::wire::X_AMZ_INVOCATION_TYPE,
            kind.parse().unwrap(),
        );
    }
    request.body = vec![b'x'; limit].into();
    fixture.sign(&mut request, path);
    let overflow = begin_body(fixture, &request, path, Some(limit + 1)).await;
    assert_early_error(overflow, 413, "RequestTooLargeException").await;
    for (declared, extra) in [(Some(limit), false), (None, false), (None, true)] {
        let mut stream = begin_body(fixture, &request, path, declared).await;
        let (status, _) = read_head(&mut stream).await;
        assert!(status.starts_with("HTTP/1.1 100 "), "{status}");
        let writer = stream.get_mut();
        if declared.is_none() {
            writer
                .write_all(format!("{limit:x}\r\n").as_bytes())
                .await
                .unwrap();
        }
        writer.write_all(&request.body).await.unwrap();
        if extra {
            // No terminal chunk. The gateway must stop at the first excess byte.
            writer.write_all(b"\r\n1\r\nx\r\n").await.unwrap();
            assert_early_error(stream, 413, "RequestTooLargeException").await;
        } else {
            if declared.is_none() {
                writer.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            }
            let (status, _) = read_head(&mut stream).await;
            assert!(status.starts_with("HTTP/1.1 400 "), "{status}");
        }
    }
}

#[tokio::test]
async fn event_sync_and_small_global_limits_apply_before_continue_and_during_streaming() {
    use function::aws::validation::MAX_ASYNC_PAYLOAD_BYTES;
    use gamja_gateway::function::FunctionGatewayConfig;
    let invoke = format!("{FUNCTIONS}/fn/%69nvocations");
    let mut config = FunctionGatewayConfig::default();
    config.max_payload_bytes = MAX_ASYNC_PAYLOAD_BYTES * 2;
    let sync_limit = config.max_payload_bytes;
    let fixture = Fixture::start_with_config(config).await;
    assert_wire_limit(
        &fixture,
        Method::POST,
        &invoke,
        Some("Event"),
        MAX_ASYNC_PAYLOAD_BYTES,
    )
    .await;
    assert_wire_limit(
        &fixture,
        Method::POST,
        &invoke,
        Some("RequestResponse"),
        sync_limit,
    )
    .await;
    drop(fixture);

    let mut config = FunctionGatewayConfig::default();
    config.max_body_bytes = 4096;
    config.max_payload_bytes = 1024;
    let fixture = Fixture::start_with_config(config).await;
    assert_wire_limit(
        &fixture,
        Method::PUT,
        &format!("{FUNCTIONS}/fn/configuration"),
        None,
        4096,
    )
    .await;
    assert_wire_limit(&fixture, Method::POST, &invoke, Some("Event"), 1024).await;
    assert_wire_limit(&fixture, Method::POST, &invoke, None, 1024).await;
}

#[tokio::test]
async fn pre_body_auth_route_limit_and_shared_budget_reject_before_continue() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let large = 70 * 1024 * 1024;
    let mut request = fixture.prepare(Method::POST, FUNCTIONS, None);
    let unsigned = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    let unsigned_id = assert_early_error(unsigned, 403, "AccessDeniedException").await;

    request.headers.insert(
        AUTHORIZATION,
        "AWS4-HMAC-SHA256 Credential=bad".parse().unwrap(),
    );
    let malformed = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    assert_early_error(malformed, 403, "AccessDeniedException").await;

    fixture.sign(&mut request, FUNCTIONS);
    let signed = request.headers[AUTHORIZATION].clone();
    let authorization = signed.to_str().unwrap();
    let (algorithm, scope) = authorization.split_once("Credential=").unwrap();
    let (_, scope) = scope.split_once('/').unwrap();
    request.headers.insert(
        AUTHORIZATION,
        format!("{algorithm}Credential=ASIA0000000000000000/{scope}")
            .parse()
            .unwrap(),
    );
    let unknown = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    let unknown_id = assert_early_error(unknown, 403, "AccessDeniedException").await;
    assert_ne!(unsigned_id, unknown_id);

    let configuration = format!("{FUNCTIONS}/fn/configuration");
    let mut update = fixture.prepare(Method::PUT, &configuration, None);
    fixture.sign(&mut update, &configuration);
    let oversized = begin_body(&fixture, &update, &configuration, Some(262_145)).await;
    assert_early_error(oversized, 413, "RequestTooLargeException").await;

    let mut streamed = begin_body(&fixture, &update, &configuration, None).await;
    let (status, _) = read_head(&mut streamed).await;
    assert!(status.starts_with("HTTP/1.1 100 "), "{status}");
    let mut frame = Vec::from(b"40000\r\n".as_slice());
    frame.resize(frame.len() + 262_144, b'x');
    frame.extend_from_slice(b"\r\n1\r\nx\r\n0\r\n\r\n");
    streamed.get_mut().write_all(&frame).await.unwrap();
    assert_early_error(streamed, 413, "RequestTooLargeException").await;

    let invoke = format!("{FUNCTIONS}/fn/invocations");
    let mut invocation = fixture.prepare(Method::POST, &invoke, None);
    fixture.sign(&mut invocation, &invoke);
    let oversized = begin_body(&fixture, &invocation, &invoke, Some(6 * 1024 * 1024 + 1)).await;
    assert_early_error(oversized, 413, "RequestTooLargeException").await;

    request.headers.insert(AUTHORIZATION, signed);
    let mut held = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    let (status, _) = read_head(&mut held).await;
    assert!(status.starts_with("HTTP/1.1 100 "), "{status}");
    let rejected = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
    assert_early_error(rejected, 429, "TooManyRequestsException").await;

    // Disconnecting releases the budget even though the client never completed the body.
    drop(held);
    timeout(Duration::from_secs(3), async {
        loop {
            let mut retried = begin_body(&fixture, &request, FUNCTIONS, Some(large)).await;
            let (status, _) = read_head(&mut retried).await;
            if status.starts_with("HTTP/1.1 100 ") {
                break;
            }
            assert!(status.starts_with("HTTP/1.1 429 "), "{status}");
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_status(
        &fixture.request(Method::GET, FUNCTIONS, None, &[]).await,
        OK,
    );
}

#[tokio::test]
async fn service_invocation_rejects_query_qualifier_tampering_and_enforces_source_policy() {
    use auth::authz::{ServiceInvocationClaims, sign_service_invocation_headers};
    use http::{HeaderName, HeaderValue, StatusCode};

    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "s3-target",
                ROLE,
                3,
                &[("index.js", "exports.handler = () => true;")],
            )
            .await,
        StatusCode::CREATED,
    );
    let pub_resp = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/s3-target/versions"),
            Some(serde_json::json!({})),
            &[],
        )
        .await;
    assert_status(&pub_resp, StatusCode::CREATED);
    let alias_resp = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/s3-target/aliases"),
            Some(serde_json::json!({ "Name": "prod", "FunctionVersion": "1" })),
            &[],
        )
        .await;
    assert_status(&alias_resp, StatusCode::CREATED);

    // Grant s3.amazonaws.com permission for bucket `allowed-bucket` in namespace `root` on unqualified target.
    let add_perm = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/s3-target/policy"),
            Some(serde_json::json!({
                "StatementId": "s3-allow",
                "Action": "lambda:InvokeFunction",
                "Principal": "s3.amazonaws.com",
                "SourceArn": "arn:aws:s3:::allowed-bucket",
                "SourceAccount": "root"
            })),
            &[],
        )
        .await;
    assert_status(&add_perm, StatusCode::CREATED);

    let fn_arn = "arn:aws:lambda:us-east-1:root:function:s3-target";
    let encoded_arn = model::encoding::uri_encode(fn_arn.as_bytes());
    let path = format!("{FUNCTIONS}/{encoded_arn}/invocations");
    let send_signed = |request_path: &str,
                       signed_path: &str,
                       invocation_type: &str,
                       source_arn: &str,
                       source_account: &str,
                       body: serde_json::Value| {
        let claims = ServiceInvocationClaims {
            service_principal: "s3.amazonaws.com".to_owned(),
            source_arn: source_arn.to_owned(),
            source_account: source_account.to_owned(),
        };
        let mut req = fixture.prepare(Method::POST, request_path, Some(body));
        req.headers.insert(
            HeaderName::from_static("x-amz-invocation-type"),
            HeaderValue::from_str(invocation_type).unwrap(),
        );
        let signed = sign_service_invocation_headers(
            fixture.authority(),
            "POST",
            signed_path,
            invocation_type,
            &claims,
            &req.body,
            model::time::now_secs(),
        )
        .unwrap();
        for (k, v) in signed {
            req.headers.insert(
                HeaderName::from_static(k),
                HeaderValue::from_str(&v).unwrap(),
            );
        }
        fixture.send(req)
    };

    // 1. Valid same-namespace DryRun succeeds (204 No Content).
    let ok_dry_run = send_signed(
        &path,
        &path,
        "DryRun",
        "arn:aws:s3:::allowed-bucket",
        "root",
        serde_json::json!({}),
    )
    .await;
    assert_status(&ok_dry_run, StatusCode::NO_CONTENT);

    // 2. Appending an unsigned ?Qualifier=prod query parameter to a validly signed request MUST fail closed (403).
    let tampered_path = format!("{path}?Qualifier=prod");
    let tampered = send_signed(
        &tampered_path,
        &path,
        "DryRun",
        "arn:aws:s3:::allowed-bucket",
        "root",
        serde_json::json!({}),
    )
    .await;
    assert_status(&tampered, StatusCode::FORBIDDEN);

    // 3. Mismatched SourceArn is denied (403).
    let wrong_bucket = send_signed(
        &path,
        &path,
        "DryRun",
        "arn:aws:s3:::other-bucket",
        "root",
        serde_json::json!({}),
    )
    .await;
    assert_status(&wrong_bucket, StatusCode::FORBIDDEN);

    // 4. Mismatched SourceAccount/namespace is denied (403).
    let wrong_ns = send_signed(
        &path,
        &path,
        "DryRun",
        "arn:aws:s3:::allowed-bucket",
        "other-ns",
        serde_json::json!({}),
    )
    .await;
    assert_status(&wrong_ns, StatusCode::FORBIDDEN);

    // 5. Valid asynchronous Event invocation succeeds (202 Accepted) and reaches the Function invocation queue.
    let ok_event = send_signed(
        &path,
        &path,
        "Event",
        "arn:aws:s3:::allowed-bucket",
        "root",
        serde_json::json!({"Records": [{"eventVersion": "2.1", "eventName": "ObjectCreated:Put"}]}),
    )
    .await;
    assert_status(&ok_event, StatusCode::ACCEPTED);
}
