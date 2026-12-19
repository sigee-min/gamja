use crate::support::{
    FUNCTIONS, Fixture, PassRole, ROLE, S3KeyGate, UNTRUSTED_ROLE, assert_status, begin_body,
    json_body, read_head, spawn_chunked_oversized_s3, spawn_oversized_content_length_s3, zip_bytes,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use contracts::stack_rpc::{
    self,
    function::{CODE_SHA256, INSPECT},
    mutation::{Action, Kind, ServiceReply},
};
use function::aws::{validation::MAX_ZIP_BYTES, wire::X_AMZN_ERROR_TYPE};
use gateway_kit::http::test_support::stack::{Change, context};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

fn s3_fn(name: &str, role: &str, bucket: &str, key: &str) -> Value {
    json!({
        "FunctionName": name,
        "Runtime": "nodejs22.x",
        "Handler": "index.handler",
        "Role": role,
        "Code": { "S3Bucket": bucket, "S3Key": key },
    })
}

async fn assert_chunked_code_request(
    fixture: &Fixture,
    method: Method,
    path: &str,
    payload: Value,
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
async fn s3_code_permission_denial_execution_role_and_owner_lookup() {
    use auth::sigv4::SigV4Request;
    use gateway_kit::sigv4::{GatewaySigV4Authorizer, QuarantineMode, bucket_owner_namespace};

    // 1. Caller without s3:GetObject is denied before any S3 fetch or bundle write.
    let fixture = Fixture::start(PassRole::Lambda).await;
    fixture.register_bucket_owner("allowed-bucket", "root");
    fixture
        .put_s3_plaintext(
            "allowed-bucket",
            "fn.zip",
            zip_bytes(&[("index.js", "exports.handler = () => 'ok';")]),
        )
        .await;
    let resp = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(s3_fn("denied-s3", ROLE, "allowed-bucket", "fn.zip")),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::FORBIDDEN);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    assert_eq!(fixture.s3_get_count(), 0);
    fixture.assert_no_lambda_rows_or_blobs();

    // 2. Signed session and code lookup read live bucket owner and reject invalid names.
    fixture.register_bucket_owner("deploy-bucket", "root");
    let mut req = fixture.prepare(Method::GET, FUNCTIONS, None);
    fixture.sign(&mut req, FUNCTIONS);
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
                headers: &req.headers,
                body: &req.body,
            },
            QuarantineMode::AlwaysBlock,
            model::time::now_secs(),
        )
        .await
        .unwrap();
    assert_eq!(
        session
            .bucket_owner_namespace("deploy-bucket")
            .await
            .unwrap()
            .as_deref(),
        Some("root")
    );
    fixture.register_bucket_owner("deploy-bucket", "team-b");
    assert_eq!(
        bucket_owner_namespace(session.authz_store(), "deploy-bucket")
            .await
            .unwrap()
            .as_deref(),
        Some("team-b")
    );
    assert!(session.bucket_owner_namespace("INVALID").await.is_err());

    // 3. Execution role signs internal HTTP, enforces S3 policy, and rejects untrusted role.
    let source = r#"exports.handler = async () => {
        const allowed = await gamja.fetchInternal("s3", "/allowed-bucket/item.txt");
        const denied = await gamja.fetchInternal("s3", "/denied-bucket/secret.txt");
        return { allowed: [allowed.status, await allowed.text()], denied: [denied.status, await denied.text()] };
    };"#;
    assert_status(
        &fixture
            .create("trusted", ROLE, 5, &[("index.js", source)])
            .await,
        crate::CREATED,
    );
    let resp = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/trusted/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&resp, crate::OK);
    let body = json_body(&resp);
    assert_eq!(body["allowed"], json!([200, "secret-allowed-data"]));
    assert!(
        body["denied"][0] == 403
            && body["denied"][1]
                .as_str()
                .unwrap()
                .contains("<Code>AccessDenied</Code>")
    );

    assert_status(
        &fixture
            .create(
                "untrusted",
                UNTRUSTED_ROLE,
                5,
                &[("index.js", crate::SIMPLE)],
            )
            .await,
        crate::CREATED,
    );
    let resp = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/untrusted/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::FORBIDDEN);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
}

#[tokio::test]
async fn s3_code_rejects_cross_namespace_bucket_access_even_with_wildcard_caller_policy() {
    let fixture = Fixture::start_in_namespace("team-a", None, &["arn:aws:s3:::*/*"]).await;
    let bundle = zip_bytes(&[("index.js", "exports.handler = () => 'ok';")]);
    for (bucket, owner) in [
        ("team-a-bucket", Some("team-a")),
        ("team-b-bucket", Some("team-b")),
        ("root-bucket", Some("root")),
        ("unowned-bucket", None),
    ] {
        if let Some(ns) = owner {
            fixture.register_bucket_owner(bucket, ns);
        }
        fixture
            .put_s3_plaintext(bucket, "fn.zip", bundle.clone())
            .await;
    }
    let role_a = "arn:gamja:iam::team-a:role/lambda-exec";
    for (name, bucket) in [
        ("x-team-b", "team-b-bucket"),
        ("x-root", "root-bucket"),
        ("x-unowned", "unowned-bucket"),
    ] {
        let resp = fixture
            .request(
                Method::POST,
                FUNCTIONS,
                Some(s3_fn(name, role_a, bucket, "fn.zip")),
                &[],
            )
            .await;
        assert_status(&resp, StatusCode::FORBIDDEN);
        assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    }
    assert_eq!(fixture.s3_get_count(), 0);
    fixture.assert_no_lambda_rows_or_blobs();

    assert_status(
        &fixture
            .request(
                Method::POST,
                FUNCTIONS,
                Some(s3_fn("same-ns", role_a, "team-a-bucket", "fn.zip")),
                &[],
            )
            .await,
        StatusCode::CREATED,
    );
    fixture.put_bucket_policy("team-a-bucket", "root");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{FUNCTIONS}/same-ns/code"),
                Some(json!({ "S3Bucket": "team-a-bucket", "S3Key": "fn.zip" })),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    fixture.delete_bucket_policy("team-a-bucket");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{FUNCTIONS}/same-ns/code"),
                Some(json!({ "S3Bucket": "team-a-bucket", "S3Key": "fn.zip" })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    // Root caller with wildcard policy is still rejected for team-b (with/without root policy) and unowned buckets.
    let root = Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::*/*"]).await;
    root.register_bucket_owner("team-b-bucket", "team-b");
    root.put_s3_plaintext("team-b-bucket", "fn.zip", bundle.clone())
        .await;
    root.put_s3_plaintext("unowned-bucket", "fn.zip", bundle)
        .await;
    for (name, bucket, pol) in [
        ("r-none", "team-b-bucket", None),
        ("r-put", "team-b-bucket", Some(true)),
        ("r-del", "team-b-bucket", Some(false)),
        ("r-unowned", "unowned-bucket", None),
    ] {
        match pol {
            Some(true) => root.put_bucket_policy(bucket, "root"),
            Some(false) => root.delete_bucket_policy(bucket),
            None => {}
        }
        let resp = root
            .request(
                Method::POST,
                FUNCTIONS,
                Some(s3_fn(name, ROLE, bucket, "fn.zip")),
                &[],
            )
            .await;
        assert_status(&resp, StatusCode::FORBIDDEN);
        assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
    }
    assert_eq!(root.s3_get_count(), 0);
    root.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_plaintext_sse_kms_snapshot_metadata_limits_and_oversized_aborts() {
    let fixture =
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/*"]).await;
    fixture.register_bucket_owner("deploy-bucket", "root");

    // 1. Metadata limits guard signed S3 requests before any S3 fetch.
    let ok_zip = zip_bytes(&[("index.js", "exports.handler = () => true;")]);
    fixture
        .put_s3_plaintext("deploy-bucket", "meta.zip", ok_zip)
        .await;
    for (count, bytes, status) in [
        (51, 4096, StatusCode::BAD_REQUEST),
        (50, 4097, StatusCode::BAD_REQUEST),
        (50, 4096, StatusCode::CREATED),
    ] {
        let tags: serde_json::Map<_, _> = (0..count)
            .map(|i| (format!("tag{i}"), json!("ok")))
            .collect();
        let mut body = s3_fn("s3-meta", ROLE, "deploy-bucket", "meta.zip");
        body["Tags"] = json!(tags);
        body["Environment"] = json!({"Variables": {"AA": "x".repeat(bytes - 2)}});
        let resp = fixture
            .request(Method::POST, FUNCTIONS, Some(body), &[])
            .await;
        assert_status(&resp, status);
        if status == StatusCode::BAD_REQUEST {
            assert_eq!(fixture.s3_get_count(), 0);
            fixture.assert_no_lambda_rows_or_blobs();
        }
    }
    assert_status(
        &fixture
            .request(Method::DELETE, &format!("{FUNCTIONS}/s3-meta"), None, &[])
            .await,
        StatusCode::NO_CONTENT,
    );

    // 2. Missing S3 object maps to 400 InvalidParameterValueException.
    let miss = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(s3_fn("missing-s3", ROLE, "deploy-bucket", "nope.zip")),
            &[],
        )
        .await;
    assert_status(&miss, StatusCode::BAD_REQUEST);
    assert_eq!(
        miss.headers[X_AMZN_ERROR_TYPE],
        "InvalidParameterValueException"
    );

    // 3. Plaintext + SSE-KMS create/update/invoke + snapshot isolation after overwrite & delete.
    let plain_key = "releases/v1/my fn+1.zip";
    let kms_key = "releases/v2/encrypted.zip";
    fixture
        .put_s3_plaintext(
            "deploy-bucket",
            plain_key,
            zip_bytes(&[(
                "index.js",
                "exports.handler = e => ({ mode: 'plaintext', v: e.v });",
            )]),
        )
        .await;
    fixture
        .put_s3_sse_kms(
            "deploy-bucket",
            kms_key,
            zip_bytes(&[(
                "index.js",
                "exports.handler = e => ({ mode: 'sse-kms', v: e.v });",
            )]),
        )
        .await;

    let mut create = s3_fn("s3-fn", ROLE, "deploy-bucket", plain_key);
    create["Code"]["S3ObjectVersion"] = json!("null");
    create["Publish"] = json!(true);
    let resp = fixture
        .request(Method::POST, FUNCTIONS, Some(create), &[])
        .await;
    assert_status(&resp, StatusCode::CREATED);
    assert_eq!(json_body(&resp)["Version"], "1");

    fixture
        .put_s3_plaintext(
            "deploy-bucket",
            plain_key,
            zip_bytes(&[("index.js", "exports.handler = () => 'overwritten';")]),
        )
        .await;
    fixture.delete_s3_object("deploy-bucket", plain_key).await;
    assert_eq!(
        json_body(
            &fixture
                .request(
                    Method::POST,
                    &format!("{FUNCTIONS}/s3-fn/invocations?Qualifier=1"),
                    Some(json!({"v": 8})),
                    &[]
                )
                .await
        ),
        json!({"mode": "plaintext", "v": 8})
    );

    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{FUNCTIONS}/s3-fn/code"),
                Some(json!({ "S3Bucket": "deploy-bucket", "S3Key": kms_key })),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    fixture.delete_s3_object("deploy-bucket", kms_key).await;
    assert_eq!(
        json_body(
            &fixture
                .request(
                    Method::POST,
                    &format!("{FUNCTIONS}/s3-fn/invocations"),
                    Some(json!({"v": 9})),
                    &[]
                )
                .await
        ),
        json!({"mode": "sse-kms", "v": 9})
    );
    assert_eq!(
        json_body(
            &fixture
                .request(
                    Method::POST,
                    &format!("{FUNCTIONS}/s3-fn/invocations?Qualifier=1"),
                    Some(json!({"v": 10})),
                    &[]
                )
                .await
        ),
        json!({"mode": "plaintext", "v": 10})
    );

    assert_status(
        &fixture
            .request(Method::DELETE, &format!("{FUNCTIONS}/s3-fn"), None, &[])
            .await,
        StatusCode::NO_CONTENT,
    );
    fixture.assert_no_lambda_rows_or_blobs();

    // 4. Oversized Content-Length and chunked streams (> 50 MiB) abort with 413 RequestTooLargeException.
    let (cl_origin, cl_task) = spawn_oversized_content_length_s3(MAX_ZIP_BYTES as u64 + 1).await;
    let cl_fix =
        Fixture::start_with_custom_s3_endpoint(&["arn:aws:s3:::deploy-bucket/*"], cl_origin).await;
    cl_fix.register_bucket_owner("deploy-bucket", "root");
    let resp = cl_fix
        .request(
            Method::POST,
            FUNCTIONS,
            Some(s3_fn("huge-cl", ROLE, "deploy-bucket", "huge.zip")),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "RequestTooLargeException");
    cl_task.abort();
    cl_fix.assert_no_lambda_rows_or_blobs();

    let total = 128 * 1024 * 1024;
    let (ch_origin, streamed, ch_task) = spawn_chunked_oversized_s3(total, 1024 * 1024).await;
    let ch_fix =
        Fixture::start_with_custom_s3_endpoint(&["arn:aws:s3:::deploy-bucket/*"], ch_origin).await;
    ch_fix.register_bucket_owner("deploy-bucket", "root");
    let resp = ch_fix
        .request(
            Method::POST,
            FUNCTIONS,
            Some(s3_fn("huge-ch", ROLE, "deploy-bucket", "huge.zip")),
            &[],
        )
        .await;
    assert_status(&resp, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.headers[X_AMZN_ERROR_TYPE], "RequestTooLargeException");
    ch_task.abort();
    assert!(streamed.load(Ordering::Relaxed) < total);
    ch_fix.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn s3_code_concurrent_downloads_respect_shared_body_budget_and_release_permits() {
    let valid_zip = zip_bytes(&[("index.js", "exports.handler = () => 'ok';")]);
    let fixture = Arc::new(
        Fixture::start_with_s3_access(PassRole::Lambda, &["arn:aws:s3:::deploy-bucket/*"]).await,
    );
    fixture.register_bucket_owner("deploy-bucket", "root");
    fixture
        .put_s3_plaintext("deploy-bucket", "held-ok.zip", valid_zip.clone())
        .await;
    fixture
        .put_s3_plaintext("deploy-bucket", "fast.zip", valid_zip)
        .await;
    let gate = S3KeyGate::new(&["held-ok.zip", "held-404.zip"], 2);
    *fixture.s3_gate.lock() = Some(Arc::clone(&gate));

    let spawn_create = |f: Arc<Fixture>, name: &'static str, key: &'static str| {
        tokio::spawn(async move {
            f.request(
                Method::POST,
                FUNCTIONS,
                Some(s3_fn(name, ROLE, "deploy-bucket", key)),
                &[],
            )
            .await
        })
    };
    let first = spawn_create(Arc::clone(&fixture), "budget-1", "held-ok.zip");
    let second = spawn_create(Arc::clone(&fixture), "budget-2", "held-404.zip");
    gate.wait_ready(Duration::from_secs(5)).await;

    let third = fixture
        .request(
            Method::POST,
            FUNCTIONS,
            Some(s3_fn("budget-3", ROLE, "deploy-bucket", "fast.zip")),
            &[],
        )
        .await;
    assert_status(&third, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(third.headers[X_AMZN_ERROR_TYPE], "TooManyRequestsException");

    let mut chunked = fixture.prepare(
        Method::POST,
        FUNCTIONS,
        Some(s3_fn("chunked", ROLE, "deploy-bucket", "fast.zip")),
    );
    fixture.sign(&mut chunked, FUNCTIONS);
    let mut stream = begin_body(&fixture, &chunked, FUNCTIONS, None).await;
    let (status, headers) = read_head(&mut stream).await;
    assert!(
        status.starts_with("HTTP/1.1 429 ")
            && headers[X_AMZN_ERROR_TYPE] == "TooManyRequestsException"
    );
    assert_eq!(fixture.s3_get_count(), 2);

    gate.release();
    assert_status(&first.await.unwrap(), StatusCode::CREATED);
    assert_status(&second.await.unwrap(), StatusCode::BAD_REQUEST);

    assert_chunked_code_request(
        &fixture,
        Method::POST,
        FUNCTIONS,
        s3_fn("chunked", ROLE, "deploy-bucket", "fast.zip"),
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
    assert_eq!(fixture.s3_get_count(), 4);
}

#[tokio::test]
async fn signed_artifacts_are_pinned_before_staging_and_replayed_without_refetch() {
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
                s3_fn("orders", ROLE, bucket, key),
            ),
            Some((id, rev)) => (
                Method::PUT,
                update_path.as_str(),
                Kind::FunctionCode,
                Action::Update(id.into()),
                json!({"S3Bucket":bucket,"S3Key":key,"RevisionId":rev}),
            ),
        };
        let mut req = f.prepare(method, target, Some(body));
        let mut c = context(kind, action, &req.body);
        c.operation_id = format!("{op:064x}");
        c.expected_revision = None;
        c.dependencies.insert(ROLE.into(), format!("{ROLE}/1"));
        if let Some((_, rev)) = update {
            c.dependencies.insert("RevisionId".into(), rev.into());
        }
        if let Some(d) = pin {
            c.dependencies.insert(CODE_SHA256.into(), d.into());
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
    f.put_s3_decrypt_denied(bucket, direct, a.clone()).await;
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
        matches!(stack_rpc::decode(&plan.body).unwrap(), ServiceReply::FunctionCodeDigest(d) if d == first)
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
    assert_eq!(
        (retry.body.as_ref(), f.s3_get_count()),
        (created.body.as_ref(), gets)
    );
    let ServiceReply::PublishedFunction {
        incarnation: id,
        code_sha256,
    } = stack_rpc::decode(&retry.body).unwrap()
    else {
        panic!()
    };
    assert_eq!(code_sha256, first);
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
    f.put_s3_sse_kms(bucket, &packaged, b).await;
    let changed = send(&packaged, Some(&second), update, 2).await;
    assert_status(&changed, StatusCode::OK);
    let next = stored(&second).await;
    assert_ne!(next, rev);
    f.put_s3_plaintext(bucket, &packaged, a).await;
    let gets = f.s3_get_count();
    let retry = send(&packaged, Some(&second), update, 2).await;
    assert_eq!(
        (
            retry.body.as_ref(),
            f.s3_get_count(),
            owner.committed.load(Ordering::SeqCst)
        ),
        (changed.body.as_ref(), gets, 2)
    );
    assert_status(
        &f.request(Method::DELETE, &path, None, &[]).await,
        StatusCode::NO_CONTENT,
    );
    f.service.reconcile_pending_cleanups().await.unwrap();
    f.assert_no_lambda_rows_or_blobs();
}
