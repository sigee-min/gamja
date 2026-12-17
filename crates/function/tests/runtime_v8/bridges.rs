use super::support::{
    IdVaultSessions, TEST_SECRET, TEST_TOKEN, authority, credentials, default_runtime, request,
    runtime, runtime_with_assumer, runtime_with_bridge, value,
};
use auth::sigv4::{SigV4Request, SigV4Verifier};
use bytes::Bytes;
use function::{
    FunctionError,
    ports::{FunctionRuntime, InternalCallRequest, InternalPlatformBridge, InternalService},
    runtime::{HttpInternalPlatformBridge, InternalGatewayEndpoint},
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use transport::http_client::{HttpClient, HttpClientConfig};

#[tokio::test]
async fn external_egress_rejects_plaintext_private_hosts_and_other_ports() {
    let (runtime, bridge) = runtime_with_bridge(true);
    let outcome = runtime
        .invoke(request(
            r#"
        exports.handler = async () => {
          const destinations = [
            "http://example.com/", "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://gamja-agent:7000/", "https://example.com:8443/"
          ];
          return Promise.all(destinations.map(async (url) => {
            try { await fetch(url); return false; } catch (error) { return Boolean(error.message); }
          }));
        };
    "#,
        ))
        .await
        .unwrap();
    assert_eq!(outcome.function_error, None);
    assert_eq!(value(&outcome), json!([true, true, true, true, true]));
    assert!(bridge.calls.lock().is_empty());
}

#[tokio::test]
async fn disabled_egress_rejects_before_request_construction() {
    let runtime = default_runtime();
    let outcome = runtime.invoke(request(r#"
        exports.handler = async () => {
          try { await fetch("https://example.com/", {get headers() { throw Error("unexpected"); }}); }
          catch (error) { return error.message; }
        };
    "#)).await.unwrap();
    assert_eq!(outcome.function_error, None);
    assert_eq!(value(&outcome), "External egress is disabled");
}

#[tokio::test]
async fn internal_bridge_passes_role_target_and_fetch_like_response() {
    let (runtime, bridge) = runtime_with_assumer(Arc::new(IdVaultSessions(authority().await)));
    let outcome = runtime.invoke(request(r#"
        exports.handler = async () => {
          const response = await gamja.fetchInternal("s3", "/bucket/file?x=1&x=%2F", {
            method:"PUT", headers:{"content-type":"application/json"}, body:"{}"
          });
          const {ok, status, statusText, headers} = response;
          const text = await (await gamja.fetchInternal("s3", "/bucket/file")).text();
          const binary = await (await gamja.fetchInternal("s3", "/bucket/file")).arrayBuffer();
          return {ok, status, statusText, header:headers.get("X-Test"), body:await response.json(),
                  text, decoded:new TextDecoder().decode(binary), access:process.env.AWS_ACCESS_KEY_ID};
        };
    "#)).await.unwrap();
    assert_eq!(outcome.function_error, None, "{}", value(&outcome));
    let output = value(&outcome);
    assert_eq!(output["body"], json!({"data":"✓"}));
    assert_eq!(output["text"], r#"{"data":"✓"}"#);
    assert_eq!(output["decoded"], output["text"]);
    assert_eq!(output["status"], 201);
    assert_eq!(output["statusText"], "Created");
    assert_eq!(output["header"], "mock");
    assert_eq!(output["ok"], true);
    let calls = bridge.calls.lock();
    assert_eq!(calls.len(), 3);
    let call = &calls[0];
    assert_eq!(call.service, InternalService::S3);
    assert_eq!(call.path, "/bucket/file");
    assert_eq!(call.query, "x=1&x=%2F");
    assert_eq!(call.method, Method::PUT);
    assert_eq!(call.body, "{}");
    assert_eq!(call.headers["content-type"], "application/json");
    assert_eq!(
        call.credentials.access_key_id,
        output["access"].as_str().unwrap()
    );
    assert!(auth::sts::is_sts_access_key(
        &call.credentials.access_key_id
    ));
    assert!(!call.credentials.session_token.is_empty());
    assert!(call.timeout <= Duration::from_secs(5) && !call.timeout.is_zero());
}

#[tokio::test]
async fn internal_rejects_unknown_services_and_non_origin_form_targets() {
    let (runtime, bridge) = runtime_with_bridge(false);
    let outcome = runtime
        .invoke(request(
            r#"
        exports.handler = async () => Promise.all([
          ["controller","/"], ["http://10.0.0.1","/"], ["s3","bucket/key"],
          ["s3","https://example.com/"], ["s3","//example.com/"], ["s3","/bucket/../secret"],
          ["s3","/bucket/%2e%2e/secret"], ["s3","/bucket%2F..%2Fsecret"],
          ["s3","/foo#bar"], ["s3","/foo?bad=\n"]
        ].map(async ([service,path]) => {
          try { await gamja.fetchInternal(service, path); return false; } catch { return true; }
        }));
    "#,
        ))
        .await
        .unwrap();
    assert_eq!(outcome.function_error, None);
    assert_eq!(value(&outcome), json!(vec![true; 10]));
    assert!(bridge.calls.lock().is_empty());
}

fn internal_request() -> InternalCallRequest {
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("host", "wrong.example"),
        ("authorization", "Bearer caller"),
        ("x-amz-date", "fake"),
        ("x-amz-content-sha256", "fake"),
        ("x-amz-security-token", "fake"),
        ("connection", "x-nominated"),
        ("x-nominated", "strip me"),
        ("transfer-encoding", "chunked"),
        ("proxy-authorization", "fake"),
        ("content-length", "999"),
        ("x-forwarded-for", "10.0.0.1"),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "spoofed.example"),
        ("x-forwarded-anything", "spoofed"),
        ("forwarded", "for=10.0.0.1;proto=https"),
        ("x-real-ip", "10.0.0.1"),
        ("x-keep", "preserved"),
    ] {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    InternalCallRequest {
        service: InternalService::S3,
        method: Method::GET,
        path: "/bucket/key".into(),
        query: "key=%2F".into(),
        headers,
        body: Bytes::new(),
        credentials: Arc::new(credentials()),
        timeout: Duration::from_secs(2),
    }
}

// The fixture serves exactly one connection and has no server accept loop.
#[allow(clippy::disallowed_methods)]
async fn mock_http(listener: TcpListener, status: &str) -> String {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") && data.len() < (16 << 10) {
            data.push(conn.read_u8().await.unwrap());
        }
        let response =
            format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
        conn.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(data).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn concrete_bridge_signs_wire_request_and_strips_caller_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let receiver = tokio::spawn(mock_http(listener, "201 Created"));
    let bridge = HttpInternalPlatformBridge::new(
        "us-east-1".into(),
        Some(InternalGatewayEndpoint::new(
            format!("http://{address}"),
            Arc::new(HttpClient::new(HttpClientConfig::default()).unwrap()),
        )),
        None,
        None,
        4096,
    )
    .unwrap();
    let called = bridge.call(internal_request()).await.unwrap();
    assert_eq!(called.status.as_u16(), 201);
    assert_eq!(called.body, "{}");
    let wire = receiver.await.unwrap();
    let mut lines = wire.lines();
    assert_eq!(lines.next(), Some("GET /bucket/key?key=%2F HTTP/1.1"));
    let mut headers = HeaderMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, val) = line.split_once(':').unwrap();
        headers.append(
            name.parse::<HeaderName>().unwrap(),
            val.trim().parse::<HeaderValue>().unwrap(),
        );
    }
    assert_eq!(headers["host"], address.to_string());
    assert_eq!(headers["x-amz-security-token"], TEST_TOKEN);
    assert_eq!(headers["x-keep"], "preserved");
    for stripped in [
        "transfer-encoding",
        "proxy-authorization",
        "x-nominated",
        "content-length",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-forwarded-anything",
        "forwarded",
        "x-real-ip",
    ] {
        assert!(!headers.contains_key(stripped), "{wire}");
    }
    assert!(
        headers["authorization"]
            .to_str()
            .unwrap()
            .starts_with("AWS4-HMAC-SHA256 Credential=ASIA")
    );
    let date = headers["x-amz-date"].to_str().unwrap();
    assert_eq!(date.len(), 16);
    let verifier = SigV4Verifier::new("us-east-1", &["s3"], 60);
    let request = SigV4Request {
        method: "GET",
        path: "/bucket/key",
        query: "key=%2F",
        headers: &headers,
        body: &[],
    };
    verifier
        .parse_and_validate(request)
        .unwrap()
        .verify_signature(TEST_SECRET)
        .unwrap();
}

#[tokio::test]
async fn concrete_bridge_requires_configured_origin_and_caps_body() {
    let client = HttpClient::new(HttpClientConfig::default()).unwrap();
    assert!(
        HttpInternalPlatformBridge::new(
            "us-east-1".into(),
            Some(InternalGatewayEndpoint::new(
                "http://127.0.0.1/base",
                Arc::new(client.clone()),
            )),
            None,
            None,
            1
        )
        .is_err()
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let receiver = tokio::spawn(mock_http(listener, "200 OK"));
    let bridge = HttpInternalPlatformBridge::new(
        "us-east-1".into(),
        Some(InternalGatewayEndpoint::new(
            format!("http://{address}"),
            Arc::new(client),
        )),
        None,
        None,
        1,
    )
    .unwrap();
    let mut missing = internal_request();
    missing.service = InternalService::Sqs;
    let Err(err) = bridge.call(missing).await else {
        panic!("unexpected SQS response")
    };
    assert!(matches!(err, FunctionError::InvalidParameterValue(_)));
    assert!(
        err.detail()
            .contains("internal gateway sqs is not configured")
    );
    assert!(bridge.call(internal_request()).await.is_err());
    receiver.await.unwrap();
}

#[tokio::test]
async fn function_cannot_spoof_forwarding_headers_at_an_internal_gateway() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let receiver = tokio::spawn(mock_http(listener, "200 OK"));
    let client = HttpClient::new(HttpClientConfig::default()).unwrap();
    let bridge = HttpInternalPlatformBridge::new(
        "us-east-1".into(),
        Some(InternalGatewayEndpoint::new(endpoint, Arc::new(client))),
        None,
        None,
        4096,
    )
    .unwrap();
    let runtime = runtime(
        function::ports::RuntimePolicyConfig::default(),
        Arc::new(bridge),
    );
    let outcome = runtime
        .invoke(request(
            r#"exports.handler = async () => (await gamja.fetchInternal("s3", "/bucket/key", {headers: {
              "X-Forwarded-For": "10.0.0.1", "X-Forwarded-Proto": "https",
              "Forwarded": "for=10.0.0.1", "X-Real-Ip": "10.0.0.1", "X-Keep": "preserved",
            }})).status;"#,
        ))
        .await
        .unwrap();
    assert_eq!(value(&outcome), 200);
    let wire = receiver.await.unwrap().to_ascii_lowercase();
    assert!(wire.contains("x-keep: preserved"), "{wire}");
    assert!(
        !wire.contains("forwarded") && !wire.contains("x-real-ip"),
        "{wire}"
    );
}
