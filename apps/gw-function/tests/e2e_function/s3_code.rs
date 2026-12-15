use super::defenses::{begin_body, read_head};
use crate::support::{
    FUNCTIONS, Fixture, PassRole, ROLE, assert_status, json_body, spawn_chunked_oversized_s3,
    spawn_oversized_content_length_s3, zip_bytes,
};
use function::aws::{validation::MAX_ZIP_BYTES, wire::X_AMZN_ERROR_TYPE};
use http::{Method, StatusCode};
use serde_json::json;
use std::sync::atomic::Ordering;
use tokio::io::AsyncWriteExt;

async fn assert_chunked_code_request(
    fixture: &Fixture,
    method: Method,
    path: &str,
    payload: serde_json::Value,
    expected: StatusCode,
) {
    let mut request = fixture.prepare(method, path, Some(payload));
    fixture.sign(&mut request, path);
    let mut stream = begin_body(fixture, &request, path, None).await;
    let (status, _) = read_head(&mut stream).await;
    assert!(status.starts_with("HTTP/1.1 100 "), "{status}");
    let mut chunk = format!("{:x}\r\n", request.body.len()).into_bytes();
    chunk.extend_from_slice(&request.body);
    chunk.extend_from_slice(b"\r\n0\r\n\r\n");
    stream.get_mut().write_all(&chunk).await.unwrap();
    let (status, _) = read_head(&mut stream).await;
    assert_eq!(
        status.split_ascii_whitespace().nth(1),
        Some(expected.as_str())
    );
}

#[tokio::test]
async fn s3_code_requires_caller_get_object_permission_before_any_bundle_write() {
    // Execution role HAS s3:GetObject on allowed-bucket/*, but the caller does NOT.
    let fixture = Fixture::start(PassRole::Lambda).await;
    fixture.register_bucket_owner("allowed-bucket", "root");
    fixture
        .put_s3_plaintext(
            "allowed-bucket",
            "fn.zip",
            zip_bytes(&[("index.js", "exports.handler = () => 'ok';")]),
        )
        .await;

    let response = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "denied-s3",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "allowed-bucket", "S3Key": "fn.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&response, StatusCode::FORBIDDEN);
    assert_eq!(response.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    assert_eq!(
        fixture.s3_get_count(),
        0,
        "denied caller must not trigger any S3 fetch"
    );
    fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_rejects_cross_namespace_bucket_access_even_with_wildcard_caller_policy() {
    // Caller is in namespace `team-a` with wildcard `s3:GetObject` on `*/*` and NO restrictive
    // namespace boundary, so policy evaluation alone would allow reading any bucket.
    let fixture = Fixture::start_in_namespace("team-a", None, &["arn:aws:s3:::*/*"]).await;
    // Persistent bucket ownership with NO resource policies attached.
    fixture.register_bucket_owner("team-a-bucket", "team-a");
    fixture.register_bucket_owner("team-b-bucket", "team-b");
    fixture.register_bucket_owner("root-bucket", "root");

    let bundle = zip_bytes(&[("index.js", "exports.handler = () => 'ok';")]);
    fixture
        .put_s3_plaintext("team-a-bucket", "fn.zip", bundle.clone())
        .await;
    fixture
        .put_s3_plaintext("team-b-bucket", "fn.zip", bundle.clone())
        .await;
    fixture
        .put_s3_plaintext("root-bucket", "fn.zip", bundle.clone())
        .await;
    // Bucket with no persistent ownership record must fail closed.
    fixture
        .put_s3_plaintext("unowned-bucket", "fn.zip", bundle.clone())
        .await;

    for (name, bucket) in [
        ("cross-ns-team-b", "team-b-bucket"),
        ("cross-ns-root", "root-bucket"),
        ("unowned-fail-closed", "unowned-bucket"),
    ] {
        let response = fixture
            .request(
                Method::POST,
                FUNCTIONS,
                Some(json!({
                    "FunctionName": name,
                    "Runtime": "nodejs22.x",
                    "Handler": "index.handler",
                    "Role": "arn:gamja:iam::team-a:role/lambda-exec",
                    "Code": { "S3Bucket": bucket, "S3Key": "fn.zip" },
                })),
                &[],
            )
            .await;
        assert_status(&response, StatusCode::FORBIDDEN);
        assert_eq!(response.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    }
    assert_eq!(fixture.s3_get_count(), 0);
    fixture.assert_no_lambda_rows_or_blobs();

    // Non-root bucket with NO resource policy succeeds for its owning namespace (`team-a`).
    let response = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "same-ns-no-policy",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": "arn:gamja:iam::team-a:role/lambda-exec",
                "Code": { "S3Bucket": "team-a-bucket", "S3Key": "fn.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&response, StatusCode::CREATED);
    assert_eq!(fixture.s3_get_count(), 1);

    // Mutating and then deleting a bucket resource policy (even authored by `root`) must NOT
    // alter persistent bucket ownership.
    fixture.put_bucket_policy("team-a-bucket", "root");
    let response = fixture
        .request(
            Method::PUT,
            &format!("{FUNCTIONS}/same-ns-no-policy/code"),
            Some(json!({ "S3Bucket": "team-a-bucket", "S3Key": "fn.zip" })),
            &[],
        )
        .await;
    assert_status(&response, StatusCode::OK);
    fixture.delete_bucket_policy("team-a-bucket");
    let response = fixture
        .request(
            Method::PUT,
            &format!("{FUNCTIONS}/same-ns-no-policy/code"),
            Some(json!({ "S3Bucket": "team-a-bucket", "S3Key": "fn.zip" })),
            &[],
        )
        .await;
    assert_status(&response, StatusCode::OK);

    // Root caller with wildcard policy is rejected for a `team-b` bucket (with no policy, with a
    // root-authored wildcard policy, and after deleting that policy) AND for an unowned bucket.
    let root_fixture = Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::*/*"]).await;
    root_fixture.register_bucket_owner("team-b-bucket", "team-b");
    root_fixture
        .put_s3_plaintext("team-b-bucket", "fn.zip", bundle.clone())
        .await;
    root_fixture
        .put_s3_plaintext("unowned-bucket", "fn.zip", bundle)
        .await;

    for (name, bucket, mutate_policy) in [
        ("root-to-team-b-no-policy", "team-b-bucket", None),
        ("root-to-team-b-root-policy", "team-b-bucket", Some(true)),
        (
            "root-to-team-b-deleted-policy",
            "team-b-bucket",
            Some(false),
        ),
        ("root-to-unowned", "unowned-bucket", None),
    ] {
        match mutate_policy {
            Some(true) => root_fixture.put_bucket_policy(bucket, "root"),
            Some(false) => root_fixture.delete_bucket_policy(bucket),
            None => {}
        }
        let response = root_fixture
            .request(
                Method::POST,
                FUNCTIONS,
                Some(json!({
                    "FunctionName": name,
                    "Runtime": "nodejs22.x",
                    "Handler": "index.handler",
                    "Role": ROLE,
                    "Code": { "S3Bucket": bucket, "S3Key": "fn.zip" },
                })),
                &[],
            )
            .await;
        assert_status(&response, StatusCode::FORBIDDEN);
        assert_eq!(response.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    }
    assert_eq!(root_fixture.s3_get_count(), 0);
    root_fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_plaintext_and_sse_kms_create_update_invoke_and_snapshot_isolation() {
    let fixture =
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/*"]).await;
    fixture.register_bucket_owner("deploy-bucket", "root");

    let v1_zip = zip_bytes(&[(
        "index.js",
        "exports.handler = e => ({ mode: 'plaintext', version: 1, input: e.v });",
    )]);
    let kms_zip = zip_bytes(&[(
        "index.js",
        "exports.handler = e => ({ mode: 'sse-kms', version: 2, input: e.v });",
    )]);
    let overwritten_zip = zip_bytes(&[(
        "index.js",
        "exports.handler = () => ({ mode: 'overwritten' });",
    )]);

    // Use a key containing spaces and '+' to verify per-segment URL encoding + SigV4 signing.
    let plain_key = "releases/v1/my fn+1.zip";
    let kms_key = "releases/v2/encrypted.zip";
    fixture
        .put_s3_plaintext("deploy-bucket", plain_key, v1_zip)
        .await;
    fixture
        .put_s3_sse_kms("deploy-bucket", kms_key, kms_zip)
        .await;

    // 1. CreateFunction from plaintext S3 object (with S3ObjectVersion: "null").
    let resp = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "s3-fn",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": {
                    "S3Bucket": "deploy-bucket",
                    "S3Key": plain_key,
                    "S3ObjectVersion": "null",
                },
                "Publish": true,
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::CREATED);
    assert_eq!(json_body(&resp)["Version"], "1");

    // 2. Overwrite and then delete the source S3 object; deployed snapshot must be unaffected.
    fixture
        .put_s3_plaintext("deploy-bucket", plain_key, overwritten_zip)
        .await;
    let invoke_latest = format!("{FUNCTIONS}/s3-fn/invocations");
    let invoke_v1 = format!("{FUNCTIONS}/s3-fn/invocations?Qualifier=1");
    let resp = fixture
        .request(Method::POST, &invoke_latest, Some(json!({"v": 7})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "plaintext", "version": 1, "input": 7})
    );

    fixture.delete_s3_object("deploy-bucket", plain_key).await;
    let resp = fixture
        .request(Method::POST, &invoke_v1, Some(json!({"v": 8})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "plaintext", "version": 1, "input": 8})
    );

    // 3. UpdateFunctionCode from SSE-KMS encrypted S3 object, then delete source S3 object.
    let resp = fixture
        .request(
            Method::PUT,
            &format!("{FUNCTIONS}/s3-fn/code"),
            Some(json!({
                "S3Bucket": "deploy-bucket",
                "S3Key": kms_key,
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::OK);
    fixture.delete_s3_object("deploy-bucket", kms_key).await;

    // $LATEST runs the decrypted SSE-KMS code; version 1 still runs the v1 snapshot.
    let resp = fixture
        .request(Method::POST, &invoke_latest, Some(json!({"v": 9})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "sse-kms", "version": 2, "input": 9})
    );
    let resp = fixture
        .request(Method::POST, &invoke_v1, Some(json!({"v": 10})), &[])
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(
        json_body(&resp),
        json!({"mode": "plaintext", "version": 1, "input": 10})
    );

    // 4. CreateFunction directly from SSE-KMS object also executes identically.
    let direct_kms_zip = zip_bytes(&[("index.js", "exports.handler = () => 'direct-kms';")]);
    fixture
        .put_s3_sse_kms("deploy-bucket", "direct.zip", direct_kms_zip)
        .await;
    let resp = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "kms-direct",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "direct.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::CREATED);
    let resp = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/kms-direct/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::OK);
    assert_eq!(json_body(&resp), json!("direct-kms"));

    // 5. Deleting both functions leaves exact zero residual rows and blobs.
    for name in ["s3-fn", "kms-direct"] {
        let resp = fixture
            .request(Method::DELETE, &format!("{FUNCTIONS}/{name}"), None, &[])
            .await;
        assert_status(&resp, StatusCode::NO_CONTENT);
    }
    fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_aborts_oversized_objects_with_413_and_maps_missing_to_400() {
    let fixture =
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/*"]).await;
    fixture.register_bucket_owner("deploy-bucket", "root");

    // Missing S3 object maps to 400 InvalidParameterValueException.
    let resp = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "missing-s3",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "does-not-exist.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers[X_AMZN_ERROR_TYPE],
        "InvalidParameterValueException"
    );

    // Content-Length > 50 MiB aborts immediately with 413 RequestTooLargeException.
    let (cl_origin, cl_task) = spawn_oversized_content_length_s3(MAX_ZIP_BYTES as u64 + 1).await;
    let cl_fixture =
        Fixture::start_with_custom_s3_endpoint(&["arn:aws:s3:::deploy-bucket/*"], cl_origin).await;
    cl_fixture.register_bucket_owner("deploy-bucket", "root");
    let resp = cl_fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "huge-header",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "huge-header.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "RequestTooLargeException");
    cl_task.abort();
    cl_fixture.assert_no_lambda_rows_or_blobs();

    // Chunked stream > 50 MiB (128 MiB total in 1 MiB chunks) aborts during streaming with 413.
    let total_stream_bytes = 128 * 1024 * 1024;
    let (chunked_origin, streamed, chunked_task) =
        spawn_chunked_oversized_s3(total_stream_bytes, 1024 * 1024).await;
    let chunked_fixture =
        Fixture::start_with_custom_s3_endpoint(&["arn:aws:s3:::deploy-bucket/*"], chunked_origin)
            .await;
    chunked_fixture.register_bucket_owner("deploy-bucket", "root");
    let resp = chunked_fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(json!({
                "FunctionName": "huge-chunked",
                "Runtime": "nodejs22.x",
                "Handler": "index.handler",
                "Role": ROLE,
                "Code": { "S3Bucket": "deploy-bucket", "S3Key": "huge-chunked.zip" },
            })),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "RequestTooLargeException");
    chunked_task.abort();
    let written = streamed.load(Ordering::Relaxed);
    assert!(
        written < total_stream_bytes,
        "stream must abort well before sending the full 128 MiB payload (streamed {written})"
    );
    fixture.assert_no_lambda_rows_or_blobs();
    chunked_fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_concurrent_downloads_respect_shared_body_budget_and_release_permits() {
    use gateway_kit::http::{Http1ServerConfig, serve_http1};
    use http::Response;
    use http_body_util::Full;
    use std::{
        sync::{Arc, atomic::AtomicUsize},
        time::Duration,
    };
    use tokio::{
        net::TcpListener,
        sync::{Notify, watch},
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let arrived = Arc::new(AtomicUsize::new(0));
    let two_arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let valid_zip = zip_bytes(&[("index.js", "exports.handler = () => 'ok';")]);
    let (stop, stopping) = watch::channel(false);

    let s3_arrived = Arc::clone(&arrived);
    let s3_two_arrived = Arc::clone(&two_arrived);
    let s3_release = Arc::clone(&release);
    let s3_zip = valid_zip.clone();
    let server = tokio::spawn(serve_http1(
        listener,
        Http1ServerConfig {
            max_connections: 8,
            header_timeout: Duration::from_secs(5),
            drain_timeout: Duration::from_secs(5),
        },
        stopping,
        move |req, _| {
            let arrived = Arc::clone(&s3_arrived);
            let two_arrived = Arc::clone(&s3_two_arrived);
            let release = Arc::clone(&s3_release);
            let zip = s3_zip.clone();
            async move {
                let path = req.uri().path().to_owned();
                if path.ends_with("/held-ok.zip") || path.ends_with("/held-404.zip") {
                    let released = release.notified();
                    let count = arrived.fetch_add(1, Ordering::SeqCst) + 1;
                    if count == 2 {
                        two_arrived.notify_one();
                    }
                    released.await;
                } else {
                    arrived.fetch_add(1, Ordering::SeqCst);
                }
                if path.ends_with("/held-404.zip") {
                    let mut resp =
                        Response::new(Full::new(bytes::Bytes::from_static(b"NoSuchKey")));
                    *resp.status_mut() = StatusCode::NOT_FOUND;
                    resp
                } else {
                    Response::new(Full::new(zip))
                }
            }
        },
    ));

    let fixture = Arc::new(
        Fixture::start_with_custom_s3_endpoint(
            &["arn:aws:s3:::deploy-bucket/*"],
            format!("http://{addr}"),
        )
        .await,
    );
    fixture.register_bucket_owner("deploy-bucket", "root");

    let create_payload = |name, key| {
        json!({
            "FunctionName": name,
            "Runtime": "nodejs22.x",
            "Handler": "index.handler",
            "Role": ROLE,
            "Code": { "S3Bucket": "deploy-bucket", "S3Key": key },
        })
    };
    let create_req = |fixture: Arc<Fixture>, name, key| {
        let payload = create_payload(name, key);
        tokio::spawn(async move {
            fixture
                .request(Method::POST, FUNCTIONS, Some(payload), &[])
                .await
        })
    };

    // Two concurrent 50 MiB S3 reservations consume 100 MiB of the 128 MiB gateway body budget.
    let first = create_req(Arc::clone(&fixture), "budget-1", "held-ok.zip");
    let second = create_req(Arc::clone(&fixture), "budget-2", "held-404.zip");
    tokio::time::timeout(Duration::from_secs(5), two_arrived.notified())
        .await
        .expect("both in-flight S3 downloads must reach gw-s3");

    // A third concurrent S3 download exceeds the 128 MiB aggregate budget -> 429 before hitting S3.
    let third = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(create_payload("budget-3", "fast.zip")),
            &[],
        )
        .await;
    assert_status(&third, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(third.headers[X_AMZN_ERROR_TYPE], "TooManyRequestsException");

    // An unknown-length ingress body still needs the full route limit before it can be read.
    let mut chunked = fixture.prepare(
        Method::POST,
        FUNCTIONS,
        Some(create_payload("chunked", "fast.zip")),
    );
    fixture.sign(&mut chunked, FUNCTIONS);
    let mut stream = begin_body(&fixture, &chunked, FUNCTIONS, None).await;
    let (status, headers) = read_head(&mut stream).await;
    assert!(status.starts_with("HTTP/1.1 429 "), "{status}");
    assert_eq!(headers[X_AMZN_ERROR_TYPE], "TooManyRequestsException");
    assert_eq!(
        arrived.load(Ordering::SeqCst),
        2,
        "budget-rejected download must not reach gw-s3"
    );

    // Release both in-flight downloads (one succeeds with 201, one fails with 400).
    release.notify_waiters();
    assert_status(&first.await.unwrap(), StatusCode::CREATED);
    assert_status(&second.await.unwrap(), StatusCode::BAD_REQUEST);

    // Each chunked request needs the entire 128 MiB budget at admission. This also verifies
    // that every permit from the previous successful and failed downloads was released.
    assert_chunked_code_request(
        &fixture,
        Method::POST,
        FUNCTIONS,
        create_payload("chunked", "fast.zip"),
        StatusCode::CREATED,
    )
    .await;
    assert_chunked_code_request(
        &fixture,
        Method::PUT,
        &format!("{FUNCTIONS}/chunked/code"),
        json!({ "S3Bucket": "deploy-bucket", "S3Key": "fast.zip" }),
        StatusCode::OK,
    )
    .await;
    assert_eq!(arrived.load(Ordering::SeqCst), 4);

    let _ = stop.send(true);
    server.abort();
}

#[tokio::test]
async fn create_metadata_limits_guard_signed_s3_requests() {
    let fixture =
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/*"]).await;
    fixture.register_bucket_owner("deploy-bucket", "root");
    fixture
        .put_s3_plaintext(
            "deploy-bucket",
            "fn.zip",
            zip_bytes(&[("index.js", "exports.handler = () => true;")]),
        )
        .await;

    for (count, bytes, status) in [
        (51, 4096, StatusCode::BAD_REQUEST),
        (4096, 4096, StatusCode::BAD_REQUEST),
        (50, 4097, StatusCode::BAD_REQUEST),
        (50, 4096, StatusCode::CREATED),
    ] {
        let tags: serde_json::Map<_, _> = (0..count)
            .map(|i| (format!("tag{i}"), json!("ok")))
            .collect();
        let response = fixture
            .request(
                Method::POST,
                FUNCTIONS,
                Some(json!({
                    "FunctionName": "s3-metadata",
                    "Runtime": "nodejs22.x",
                    "Handler": "index.handler",
                    "Role": ROLE,
                    "Code": {"S3Bucket":"deploy-bucket","S3Key":"fn.zip"},
                    "Tags": tags,
                    "Environment": {"Variables": {"AA": "x".repeat(bytes-2)}},
                })),
                &[],
            )
            .await;
        assert_status(&response, status);
        if status == StatusCode::BAD_REQUEST {
            assert_eq!(
                response.headers[X_AMZN_ERROR_TYPE],
                "InvalidParameterValueException"
            );
            assert_eq!(fixture.s3_get_count(), 0);
            fixture.assert_no_lambda_rows_or_blobs();
        } else {
            assert_eq!(fixture.s3_get_count(), 1);
        }
    }
}

#[tokio::test]
async fn signed_session_and_code_lookup_read_current_bucket_owner() {
    use auth::sigv4::SigV4Request;
    use gateway_kit::sigv4::{GatewaySigV4Authorizer, QuarantineMode, bucket_owner_namespace};

    let fixture = Fixture::start(PassRole::Lambda).await;
    let bucket = "deploy-bucket";
    fixture.register_bucket_owner(bucket, "root");
    let mut request = fixture.prepare(Method::GET, FUNCTIONS, None);
    fixture.sign(&mut request, FUNCTIONS);
    let verifier = GatewaySigV4Authorizer::new(
        "us-east-1",
        &["lambda"],
        300,
        Some(fixture.authority().clone()),
    );
    let session = verifier
        .verify_session_at(
            SigV4Request {
                method: "GET",
                path: FUNCTIONS,
                query: "",
                headers: &request.headers,
                body: &request.body,
            },
            QuarantineMode::AlwaysBlock,
            model::time::now_secs(),
        )
        .await
        .unwrap();
    let first = session.bucket_owner_namespace(bucket).await.unwrap();
    assert_eq!(first.as_deref(), Some(session.namespace()));
    assert_eq!(
        bucket_owner_namespace(session.authz_store(), bucket)
            .await
            .unwrap(),
        first
    );
    fixture.register_bucket_owner(bucket, "team-b");
    assert_eq!(
        bucket_owner_namespace(session.authz_store(), bucket)
            .await
            .unwrap()
            .as_deref(),
        Some("team-b")
    );
    assert!(session.bucket_owner_namespace("INVALID").await.is_err());
    assert!(
        bucket_owner_namespace(session.authz_store(), "INVALID")
            .await
            .is_err()
    );
    assert_eq!(fixture.s3_get_count(), 0);
}

#[tokio::test]
async fn signed_artifacts_are_pinned_before_staging_and_replayed_without_refetch() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use contracts::stack_rpc::{
        self,
        function::{CODE_SHA256, INSPECT},
        mutation::{Action, Kind, ServiceReply},
    };
    use gateway_kit::http::test_support::stack::{Change, context};

    let mut fixture =
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/releases/*"])
            .await;
    let (_server, owner) = fixture.connect_stack().await;
    let f = &fixture;
    super::bind_execution_role(f);
    let bucket = "deploy-bucket";
    f.register_bucket_owner(bucket, "root");
    let path = format!("{FUNCTIONS}/orders");
    let update_path = format!("{path}/code");
    let send = async |key: &str, pin: Option<&str>, update: Option<(&str, &str)>, op: u8| {
        let (method, target, kind, action, body) = match update {
            None => (
                Method::POST,
                FUNCTIONS,
                Kind::Function,
                Action::Create,
                json!({
                    "FunctionName":"orders","Role":ROLE,"Runtime":"nodejs22.x","Handler":"index.handler",
                    "Code":{"S3Bucket":bucket,"S3Key":key}
                }),
            ),
            Some((id, revision)) => (
                Method::PUT,
                update_path.as_str(),
                Kind::FunctionCode,
                Action::Update(id.into()),
                json!({"S3Bucket":bucket,"S3Key":key,"RevisionId":revision}),
            ),
        };
        let mut req = f.prepare(method, target, Some(body));
        let mut c = context(kind, action, &req.body);
        c.operation_id = format!("{op:064x}");
        c.expected_revision = None;
        c.dependencies.insert(ROLE.into(), format!("{ROLE}/1"));
        if let Some((_, revision)) = update {
            c.dependencies.insert("RevisionId".into(), revision.into());
        }
        if let Some(digest) = pin {
            c.dependencies.insert(CODE_SHA256.into(), digest.into());
        }
        req.headers.insert(
            contracts::headers::STACK_MUTATION,
            c.encode(&req.body).unwrap().parse().unwrap(),
        );
        f.sign(&mut req, target);
        f.send(req).await
    };

    let direct = "releases/current.zip";
    let a = zip_bytes(&[("index.js", "exports.handler = () => 1;")]);
    let b = zip_bytes(&[("index.js", "exports.handler = () => 2;")]);
    let first = STANDARD.encode(model::crypto::sha256(&a));
    let second = STANDARD.encode(model::crypto::sha256(&b));
    let packaged = format!(
        "releases/{}.zip",
        model::hex::encode(&model::crypto::sha256(&b))
    );
    for pin in [INSPECT, &first] {
        assert_status(
            &send("private.zip", Some(pin), None, 1).await,
            StatusCode::FORBIDDEN,
        );
    }
    assert_eq!(f.s3_get_count(), 0);
    f.put_s3_object(bucket, direct, crate::support::MockS3Object::DecryptDenied)
        .await;
    assert_status(
        &send(direct, Some(INSPECT), None, 1).await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        &send(direct, Some(&first), None, 1).await,
        StatusCode::FORBIDDEN,
    );
    f.put_s3_plaintext(bucket, direct, a.clone()).await;
    let plan = send(direct, Some(INSPECT), None, 1).await;
    assert_status(&plan, StatusCode::OK);
    assert!(
        matches!(stack_rpc::decode(&plan.body).unwrap(),ServiceReply::FunctionCodeDigest(d) if d==first)
    );
    assert_status(&send(direct, None, None, 1).await, StatusCode::BAD_REQUEST);
    f.put_s3_plaintext(bucket, direct, b.clone()).await;
    assert_status(
        &send(direct, Some(&first), None, 1).await,
        StatusCode::PRECONDITION_FAILED,
    );
    f.put_s3_plaintext(bucket, direct, a.clone()).await;
    owner.arm(Change::Policy);
    assert_status(
        &send(direct, Some(&first), None, 1).await,
        StatusCode::CONFLICT,
    );
    owner.deny(false).unwrap();
    f.assert_no_lambda_rows_or_blobs();
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);

    let stored = async |digest: &str| {
        let resp = f.request(Method::GET, &path, None, &[]).await;
        assert_status(&resp, StatusCode::OK);
        let row = &json_body(&resp)["Configuration"];
        assert_eq!(row["CodeSha256"], digest);
        row["RevisionId"].as_str().unwrap().to_owned()
    };
    let created = send(direct, Some(&first), None, 1).await;
    assert_status(&created, StatusCode::OK);
    let rev = stored(&first).await;
    f.put_s3_plaintext(bucket, direct, b.clone()).await;
    let gets = f.s3_get_count();
    let retry = send(direct, Some(&first), None, 1).await;
    assert_eq!(retry.body, created.body);
    let ServiceReply::PublishedFunction {
        incarnation: id,
        code_sha256,
    } = stack_rpc::decode(&retry.body).unwrap()
    else {
        panic!("missing create receipt")
    };
    assert_eq!(code_sha256, first);
    assert_eq!(stored(&first).await, rev);
    assert_eq!(f.s3_get_count(), gets);
    assert_status(
        &send(direct, Some(&second), None, 1).await,
        StatusCode::CONFLICT,
    );
    assert_status(
        &send(&packaged, Some(&first), None, 1).await,
        StatusCode::CONFLICT,
    );

    let update = Some((id.as_str(), rev.as_str()));
    f.put_s3_plaintext(bucket, &packaged, a.clone()).await;
    assert_status(
        &send(&packaged, Some(&second), Some((&id, "stale")), 2).await,
        StatusCode::PRECONDITION_FAILED,
    );
    assert_status(
        &send(&packaged, Some(&second), update, 2).await,
        StatusCode::PRECONDITION_FAILED,
    );
    assert_eq!(stored(&first).await, rev);
    f.put_s3_sse_kms(bucket, &packaged, b).await;
    let changed = send(&packaged, Some(&second), update, 2).await;
    assert_status(&changed, StatusCode::OK);
    let next = stored(&second).await;
    assert_ne!(next, rev);
    f.put_s3_plaintext(bucket, &packaged, a).await;
    let gets = f.s3_get_count();
    let retry = send(&packaged, Some(&second), update, 2).await;
    assert_eq!(changed.body, retry.body);
    assert!(
        matches!(stack_rpc::decode(&retry.body).unwrap(),ServiceReply::PublishedFunction{incarnation,code_sha256} if incarnation==id && code_sha256==second)
    );
    assert_eq!(f.s3_get_count(), gets);
    assert_eq!(stored(&second).await, next);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 2);
    assert_status(
        &f.request(Method::DELETE, &path, None, &[]).await,
        StatusCode::NO_CONTENT,
    );
    f.service.reconcile_pending_cleanups().await.unwrap();
    f.assert_no_lambda_rows_or_blobs();
}
