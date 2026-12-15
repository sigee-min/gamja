//! Regression tests for `gamja-gw-rdb` `:8086` Data API pre-auth HTTP body budgets/deadlines
//! (`413`/`429`/`408` + zero permit/budget leak on timeout/cancel) and cross-caller IAM binding
//! on stateless transaction tokens (`403 AccessDeniedException`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "data_api_bounds_and_tx_iam/cluster.rs"]
mod cluster;
use crate::common;

use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, sha256_hex},
    sts::assume::AssumeRoleRequest,
};
use bytes::Bytes;
use common::{LiveRdbStack, mint_akia_key, send_rds_data_request};
use contracts::rdb::{
    RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbError, RdbFuture,
    RdbIsolationLevel, RdbPort, RdbQueryResult, RdbRoleAuthInfo, RdbSessionContext, RdbTxId,
    RdbValue,
};
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{
        DataApiOptions, RdsDataApiApp, StatelessTxToken,
        error::DataApiError,
        secret::{ResolvedDbSecret, SecretLookupCreds, SecretResolver},
        tx_token::encode_tx_token,
    },
};
use gateway_kit::{PlaneBudgetLimits, PlaneIsolation, PlaneIsolationLimits, plane::PlaneClass};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, SizeHint};
use model::time::{format_amz_date, now_secs};
use parking_lot::Mutex;
use serde_json::json;
use std::{
    collections::BTreeSet,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{Notify, mpsc};
use zeroize::Zeroizing;

struct NoopRdbPort;

impl RdbPort for NoopRdbPort {
    fn execute_statement_capped<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
        _result_cap: Option<contracts::rdb::RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        _role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }
}

struct ChannelBody {
    rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
    hint: SizeHint,
}

impl ChannelBody {
    fn new(
        rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
        exact: Option<u64>,
    ) -> Self {
        let mut hint = SizeHint::new();
        if let Some(n) = exact {
            hint.set_exact(n);
        }
        Self { rx, hint }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

fn test_data_api_app(
    max_body_bytes: usize,
    max_inflight_body_bytes: usize,
    body_read_timeout: Duration,
) -> Arc<RdsDataApiApp> {
    test_data_api_app_with_max_active(
        16,
        max_body_bytes,
        max_inflight_body_bytes,
        body_read_timeout,
    )
}

fn test_data_api_app_with_max_active(
    max_active_requests: usize,
    max_body_bytes: usize,
    max_inflight_body_bytes: usize,
    body_read_timeout: Duration,
) -> Arc<RdsDataApiApp> {
    let plane = PlaneIsolation::new(PlaneIsolationLimits {
        preauth: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        control: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        data: PlaneBudgetLimits {
            max_concurrent: max_active_requests,
            rate_limit_rps: 0,
            burst: 0,
        },
        concurrency_retry_after_secs: 1,
    })
    .expect("valid plane limits");
    RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, None)),
        None,
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x33u8; 32]),
            plane,
            max_body_bytes,
            max_inflight_body_bytes,
            body_read_timeout,
            request_timeout: Duration::from_secs(5),
        },
    )
}

fn probe_admit_request() -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::POST)
        .uri("/UnknownRoute")
        .header(header::CONTENT_LENGTH, "2")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap()
}

#[tokio::test]
async fn data_api_rejects_oversize_content_length_with_413_and_zero_budget_use() {
    let app = test_data_api_app(64, 128, Duration::from_secs(2));
    let (_tx, rx) = mpsc::channel(1);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "1024")
        .body(ChannelBody::new(rx, Some(1024)))
        .unwrap();

    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(app.body_budget().in_use(), 0);
}

#[tokio::test]
async fn data_api_enforces_shared_byte_budget_429_and_releases_on_drop() {
    let app = test_data_api_app(128, 128, Duration::from_secs(2));
    let lease = app.body_budget().try_reserve(100).expect("reserve 100");
    assert_eq!(app.body_budget().in_use(), 100);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "64")
        .body(Full::new(Bytes::from(vec![b'a'; 64])))
        .unwrap();
    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(app.body_budget().in_use(), 100);

    drop(lease);
    assert_eq!(app.body_budget().in_use(), 0);
}

#[tokio::test]
async fn data_api_times_out_stalled_body_with_408_and_zero_budget_leak() {
    let app = test_data_api_app_with_max_active(1, 256, 256, Duration::from_millis(60));
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from_static(b"partial"))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let resp = Arc::clone(&app).handle_http_body(req).await;
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(app.body_budget().in_use(), 0);
    drop(tx);

    // The sole active-request permit (max_active_requests = 1) must be released immediately.
    let probe = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(
        probe.status(),
        StatusCode::NOT_FOUND,
        "subsequent request should be admitted past active_limit after timeout"
    );
}

#[tokio::test]
async fn data_api_releases_budget_immediately_on_request_cancellation() {
    let app = test_data_api_app_with_max_active(1, 256, 256, Duration::from_secs(5));
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from(vec![b'x'; 64]))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let app_task = Arc::clone(&app);
    let task = tokio::spawn(async move { app_task.handle_http_body(req).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while app.body_budget().in_use() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("in-flight body should reserve budget");
    assert!(app.body_budget().in_use() > 0);

    // While the in-flight request holds the sole pre-auth permit, a concurrent request must be
    // rejected with 429 Too Many Requests and Retry-After.
    let rejected = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(rejected.headers().contains_key(header::RETRY_AFTER));

    task.abort();
    let _ = task.await;
    assert_eq!(app.body_budget().in_use(), 0);
    drop(tx);

    // Immediately after cancellation, the sole active-request permit must be released.
    let probe = Arc::clone(&app)
        .handle_http_body(probe_admit_request())
        .await;
    assert_eq!(
        probe.status(),
        StatusCode::NOT_FOUND,
        "subsequent request should be admitted past active_limit after cancellation"
    );
}

#[tokio::test]
async fn data_api_rejects_cross_caller_tx_token_with_403_access_denied() {
    let stack = LiveRdbStack::start().await;
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres";

    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let (alice_ak, alice_sk) = mint_akia_key(&stack.authority(), "rdb-tx-alice", policy).await;
    let (bob_ak, bob_sk) = mint_akia_key(&stack.authority(), "rdb-tx-bob", policy).await;

    // Caller A (alice) opens a transaction.
    let (st, _, begin_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres"
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice BeginTransaction failed: {begin_json}");
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();
    assert!(tx_id.starts_with("tx-"));

    // Caller B (bob) must be rejected with 403 AccessDeniedException on all tx operations.
    let (st, err_type, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1"
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let (st, err_type, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BatchExecute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1",
            "parameterSets": [[]]
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let (st, err_type, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let (st, err_type, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/RollbackTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &bob_ak,
        &bob_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    // Caller A (alice) can still execute and commit her own transaction cleanly.
    let (st, _, exec_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1"
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice Execute failed: {exec_json}");

    let (st, _, commit_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice CommitTransaction failed: {commit_json}");

    stack.shutdown().await;
}

#[tokio::test]
async fn data_api_rejects_cross_sts_session_tx_token_sharing_credential_principal() {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres";

    let role_name = "rdb-tx-shared-sts-role";
    let role_arn = format!("arn:gamja:iam::root:role/{role_name}");
    let policy_name = "rdb-tx-shared-sts-pol";
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let _ = authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    );
    authority
        .authz_store()
        .upsert_policy(
            &ActorAuthority::root(),
            UpsertPolicyInput {
                namespace: "root".into(),
                name: policy_name.into(),
                description: None,
                policy_json: policy.into(),
            },
        )
        .unwrap();
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#;
    authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "root".into(),
                name: role_name.into(),
                description: None,
                trust_policy_json: trust.into(),
                attached_policies: vec![policy_name.into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.authorizer().invalidate_cache();
    stack.sync_gw_authz();

    let caller_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"{role_arn}"}}]}}"#
    );
    let (caller_ak, _) = mint_akia_key(&authority, "rdb-sts-caller", &caller_policy).await;
    let caller_session = authority
        .signing_session(&caller_ak)
        .await
        .unwrap()
        .unwrap();

    let assume_req = AssumeRoleRequest {
        role_arn: &role_arn,
        role_session_name: "shared-session",
        duration_seconds: Some(900),
        policy_json: None,
        external_id: None,
        tags: &[],
        transitive_tag_keys: &[],
        source_identity: None,
    };
    let sts_a = authority
        .assume_role_with_session(&caller_ak, &caller_session, assume_req)
        .await
        .unwrap();
    let sts_b = authority
        .assume_role_with_session(&caller_ak, &caller_session, assume_req)
        .await
        .unwrap();

    // Verify both STS sessions share the exact same credential.principal and namespace,
    // while carrying distinct authz principal userids.
    let sess_a = authority
        .signing_session(&sts_a.credentials.access_key_id)
        .await
        .unwrap()
        .unwrap();
    let sess_b = authority
        .signing_session(&sts_b.credentials.access_key_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sess_a.credential.principal, sess_b.credential.principal);
    assert_eq!(
        sess_a.authz_principal().unwrap().namespace(),
        sess_b.authz_principal().unwrap().namespace()
    );
    assert_ne!(
        sess_a.authz_principal().unwrap().userid(),
        sess_b.authz_principal().unwrap().userid()
    );

    let a_ak = sts_a.credentials.access_key_id;
    let a_sk = sts_a
        .credentials
        .secret_access_key
        .expose_secret()
        .to_owned();
    let a_tok = sts_a.credentials.session_token;
    let b_ak = sts_b.credentials.access_key_id;
    let b_sk = sts_b
        .credentials
        .secret_access_key
        .expose_secret()
        .to_owned();
    let b_tok = sts_b.credentials.session_token;

    // Session A opens a transaction.
    let (st, _, begin_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres"
        }),
        &a_ak,
        &a_sk,
        Some(&a_tok),
    )
    .await;
    assert_eq!(st, 200, "sts_a BeginTransaction failed: {begin_json}");
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();

    // Session B (same credential.principal + namespace, distinct STS session userid) must be denied.
    for (path, body) in [
        (
            "/Execute",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "database": "postgres",
                "transactionId": tx_id,
                "sql": "SELECT 1"
            }),
        ),
        (
            "/BatchExecute",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "database": "postgres",
                "transactionId": tx_id,
                "sql": "SELECT 1",
                "parameterSets": [[]]
            }),
        ),
        (
            "/CommitTransaction",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "transactionId": tx_id
            }),
        ),
        (
            "/RollbackTransaction",
            json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "transactionId": tx_id
            }),
        ),
    ] {
        let (st, err_type, resp) = send_rds_data_request(
            &stack,
            stack.gw.data_api_addr(),
            path,
            &body,
            &b_ak,
            &b_sk,
            Some(&b_tok),
        )
        .await;
        assert_eq!(st, 403, "{path} should reject cross-STS session: {resp}");
        assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));
    }

    // Session A can still execute and commit its own transaction.
    let (st, _, exec_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "SELECT 1"
        }),
        &a_ak,
        &a_sk,
        Some(&a_tok),
    )
    .await;
    assert_eq!(st, 200, "sts_a Execute failed: {exec_json}");

    let (st, _, commit_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &a_ak,
        &a_sk,
        Some(&a_tok),
    )
    .await;
    assert_eq!(st, 200, "sts_a CommitTransaction failed: {commit_json}");

    stack.shutdown().await;
}

struct FailingSecretResolver {
    calls: AtomicUsize,
}

impl SecretResolver for FailingSecretResolver {
    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        _creds: &'a SecretLookupCreds,
    ) -> Pin<
        Box<dyn Future<Output = std::result::Result<ResolvedDbSecret, DataApiError>> + Send + 'a>,
    > {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let err = if secret_arn.ends_with(":secret:missing") {
            DataApiError::not_found("secret does not exist")
        } else {
            DataApiError::bad_request("malformed secret payload")
        };
        Box::pin(async move { Err(err) })
    }
}

fn signed_data_api_request(
    path: &str,
    body_json: &serde_json::Value,
    access_key: &str,
    secret_key: &str,
) -> Request<Full<Bytes>> {
    signed_request(path, body_json, access_key, secret_key, None, now_secs())
}
fn signed_request(
    path: &str,
    body_json: &serde_json::Value,
    access_key: &str,
    secret_key: &str,
    stack_header: Option<&str>,
    signed_at: u64,
) -> Request<Full<Bytes>> {
    let body = serde_json::to_vec(body_json).unwrap();
    let payload_hash = sha256_hex(&body);
    let host = "127.0.0.1:8086";
    let amz_date = format_amz_date(signed_at);
    let mut headers = vec![
        ("host", host),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    if let Some(header) = stack_header {
        headers.push((contracts::headers::STACK_MUTATION, header));
    }
    let auth_header = auth::sigv4::sign_v4(
        SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service: "rds-data",
        },
        "POST",
        path,
        "",
        &headers,
        &amz_date,
        &payload_hash,
    );
    let mut builder = Request::builder();
    if let Some(header) = stack_header {
        builder = builder.header(contracts::headers::STACK_MUTATION, header);
    }
    builder
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_hash)
        .header(header::AUTHORIZATION, auth_header)
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

#[tokio::test]
async fn data_api_checks_tx_token_ownership_before_secret_resolution() {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let missing_secret = "arn:aws:secretsmanager:us-east-1:000000000000:secret:missing";
    let malformed_secret = "arn:aws:secretsmanager:us-east-1:000000000000:secret:malformed";

    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let (alice_ak, alice_sk) = mint_akia_key(&authority, "rdb-order-alice", policy).await;
    let (bob_ak, bob_sk) = mint_akia_key(&authority, "rdb-order-bob", policy).await;
    authority.authorizer().record_security_sync();

    let alice_session = authority.signing_session(&alice_ak).await.unwrap().unwrap();
    let alice_uid = alice_session.authz_principal().unwrap().userid().to_owned();
    let alice_ns = alice_session
        .authz_principal()
        .unwrap()
        .namespace()
        .to_owned();

    let tx_key = [0x55u8; 32];
    let alice_tx = encode_tx_token(
        &tx_key,
        &StatelessTxToken {
            tx_id: RdbTxId(42),
            cluster: "default".into(),
            database: "postgres".into(),
            schema: "public".into(),
            user: "postgres".into(),
            node_hint: String::new(),
            caller_principal: alice_uid,
            caller_namespace: alice_ns,
        },
    )
    .unwrap();

    let resolver = Arc::new(FailingSecretResolver {
        calls: AtomicUsize::new(0),
    });
    let app = RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(authority))),
        Some(resolver.clone()),
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new(tx_key),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 128 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    // Wrong caller (bob) presenting alice's token with missing (404) or malformed (400) secrets
    // must receive 403 AccessDeniedException on both /Execute and /BatchExecute, without
    // invoking the secret resolver.
    for (path, secret_arn, body) in [
        (
            "/Execute",
            missing_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": missing_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1"
            }),
        ),
        (
            "/Execute",
            malformed_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": malformed_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1"
            }),
        ),
        (
            "/BatchExecute",
            missing_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": missing_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1",
                "parameterSets": [[]]
            }),
        ),
        (
            "/BatchExecute",
            malformed_secret,
            json!({
                "resourceArn": resource_arn,
                "secretArn": malformed_secret,
                "database": "postgres",
                "transactionId": alice_tx,
                "sql": "SELECT 1",
                "parameterSets": [[]]
            }),
        ),
    ] {
        let req = signed_data_api_request(path, &body, &bob_ak, &bob_sk);
        let resp = Arc::clone(&app).handle_http_body(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{path} with {secret_arn} must return 403 before secret resolution"
        );
        assert_eq!(
            resp.headers()
                .get("x-amzn-errortype")
                .and_then(|v| v.to_str().ok()),
            Some("AccessDeniedException")
        );
    }
    assert_eq!(
        resolver.calls.load(Ordering::SeqCst),
        0,
        "secret resolver must not be called when tx token ownership check fails"
    );

    // Control: token owner (alice) passes ownership check and reaches the secret resolver (404).
    let owner_req = signed_data_api_request(
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": missing_secret,
            "database": "postgres",
            "transactionId": alice_tx,
            "sql": "SELECT 1"
        }),
        &alice_ak,
        &alice_sk,
    );
    let owner_resp = Arc::clone(&app).handle_http_body(owner_req).await;
    assert_eq!(owner_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    stack.shutdown().await;
}

struct BoundedSlotRdbPort {
    max_slots: usize,
    next_tx_id: AtomicU64,
    active: Mutex<BTreeSet<RdbTxId>>,
    rollback_calls: AtomicUsize,
    rollback_done: Notify,
    first_rollback_gate: Option<Notify>,
}

impl BoundedSlotRdbPort {
    fn new(max_slots: usize) -> Self {
        Self {
            max_slots,
            next_tx_id: AtomicU64::new(1),
            active: Mutex::new(BTreeSet::new()),
            rollback_calls: AtomicUsize::new(0),
            rollback_done: Notify::new(),
            first_rollback_gate: None,
        }
    }

    fn active_len(&self) -> usize {
        self.active.lock().len()
    }

    fn rollback_calls(&self) -> usize {
        self.rollback_calls.load(Ordering::SeqCst)
    }
}

impl RdbPort for BoundedSlotRdbPort {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
        _result_cap: Option<contracts::rdb::RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        let tx_id = session.tx_id;
        Box::pin(async move {
            if let Some(id) = tx_id
                && !self.active.lock().contains(&id)
            {
                return Err(RdbError::undefined_object(format!(
                    "transaction {} is not active",
                    id.0
                )));
            }
            Ok(RdbQueryResult::empty(RdbCommandTag::Select(0), tx_id))
        })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unexpected batch_execute")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async move {
            let mut active = self.active.lock();
            if active.len() >= self.max_slots {
                return Err(RdbError::internal(format!(
                    "maximum active transactions limit ({}) reached",
                    self.max_slots
                )));
            }
            let tx_id = RdbTxId(self.next_tx_id.fetch_add(1, Ordering::AcqRel));
            active.insert(tx_id);
            Ok(RdbBeginTxResp { tx_id })
        })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            if self.active.lock().remove(&tx_id) {
                Ok(())
            } else {
                Err(RdbError::undefined_object(format!(
                    "transaction {} is not active",
                    tx_id.0
                )))
            }
        })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            let previous = self.rollback_calls.fetch_add(1, Ordering::SeqCst);
            if previous == 0
                && let Some(gate) = &self.first_rollback_gate
            {
                gate.notified().await;
            }
            self.active.lock().remove(&tx_id);
            self.rollback_done.notify_waiters();
            Ok(())
        })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unexpected copy_in")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unexpected copy_out")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        _role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        Box::pin(async { Err(RdbError::internal("unexpected get_role_auth_info")) })
    }
}

async fn read_json_body(resp: http::Response<Full<Bytes>>) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn bounded_slot_app(
    authority: Arc<auth::Authority>,
    backend: Arc<dyn RdbPort>,
) -> Arc<RdsDataApiApp> {
    RdsDataApiApp::new(
        backend,
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(authority))),
        None,
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x66u8; 32]),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(8)).unwrap(),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 128 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    )
}

const NO_ROLLBACK_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:BeginTransaction","rds-data:ExecuteStatement","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;

#[tokio::test]
async fn data_api_denied_rollback_aborts_owner_tx_only_and_releases_bounded_slot() {
    let stack = LiveRdbStack::start_with_shards(None, 4).await;
    let authority = stack.authority();
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db";

    let full_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;

    let (owner_ak, owner_sk) =
        mint_akia_key(&authority, "rdb-rb-deny-owner", NO_ROLLBACK_POLICY).await;
    let (other_ak, other_sk) =
        mint_akia_key(&authority, "rdb-rb-deny-other", NO_ROLLBACK_POLICY).await;
    let (full_ak, full_sk) = mint_akia_key(&authority, "rdb-rb-allow-owner", full_policy).await;
    authority.authorizer().record_security_sync();

    let backend = Arc::new(BoundedSlotRdbPort::new(1));
    let app = bounded_slot_app(authority, Arc::clone(&backend) as Arc<dyn RdbPort>);

    // (a) Denied rollback by the owner returns AccessDenied, aborts the tx, and frees the sole slot.
    let begin_body = json!({
        "resourceArn": resource_arn,
        "secretArn": secret_arn,
        "database": "postgres"
    });
    let resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/BeginTransaction",
            &begin_body,
            &owner_ak,
            &owner_sk,
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tx_1 = read_json_body(resp).await["transactionId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(backend.active_len(), 1);

    // While the sole slot is occupied, a second BeginTransaction fails with the bounded slot cap.
    let cap_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/BeginTransaction",
            &begin_body,
            &owner_ak,
            &owner_sk,
        ))
        .await;
    assert_eq!(cap_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let rb_1 = json!({
        "resourceArn": resource_arn,
        "secretArn": secret_arn,
        "transactionId": tx_1
    });
    let deny_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/RollbackTransaction",
            &rb_1,
            &owner_ak,
            &owner_sk,
        ))
        .await;
    assert_eq!(deny_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        deny_resp
            .headers()
            .get("x-amzn-errortype")
            .and_then(|v| v.to_str().ok()),
        Some("AccessDeniedException")
    );
    assert_eq!(backend.rollback_calls(), 1);
    assert_eq!(
        backend.active_len(),
        0,
        "denied rollback by owner must abort tx and release slot"
    );

    let stale_exec = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/Execute",
            &json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "database": "postgres",
                "transactionId": tx_1,
                "sql": "SELECT 1"
            }),
            &owner_ak,
            &owner_sk,
        ))
        .await;
    assert_eq!(stale_exec.status(), StatusCode::BAD_REQUEST);
    let stale_json = read_json_body(stale_exec).await;
    assert!(
        stale_json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not active"),
        "expected inactive tx error after owner denied rollback, got {stale_json}"
    );

    // Slot was released, so a fresh BeginTransaction succeeds immediately under max_slots = 1.
    let resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/BeginTransaction",
            &begin_body,
            &owner_ak,
            &owner_sk,
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tx_2 = read_json_body(resp).await["transactionId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(backend.active_len(), 1);

    // (b) Denied rollback naming another principal's transaction returns AccessDenied and leaves it active.
    let rb_2 = json!({
        "resourceArn": resource_arn,
        "secretArn": secret_arn,
        "transactionId": tx_2
    });
    let other_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/RollbackTransaction",
            &rb_2,
            &other_ak,
            &other_sk,
        ))
        .await;
    assert_eq!(other_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        other_resp
            .headers()
            .get("x-amzn-errortype")
            .and_then(|v| v.to_str().ok()),
        Some("AccessDeniedException")
    );
    assert_eq!(
        backend.rollback_calls(),
        1,
        "denied rollback by non-owner must not call backend rollback_tx"
    );
    assert_eq!(backend.active_len(), 1);

    // Bad SigV4 signature using owner's access key must also leave the transaction active.
    let bad_sig_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/RollbackTransaction",
            &rb_2,
            &owner_ak,
            "wrong-secret-key",
        ))
        .await;
    assert_eq!(bad_sig_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(backend.rollback_calls(), 1);
    assert_eq!(backend.active_len(), 1);

    // Forged/nonexistent token by denied owner must have no backend side effect.
    let forged_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/RollbackTransaction",
            &json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "transactionId": "tx-does-not-exist"
            }),
            &owner_ak,
            &owner_sk,
        ))
        .await;
    assert_eq!(forged_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(backend.rollback_calls(), 1);
    assert_eq!(backend.active_len(), 1);

    // Owner's transaction is still active and usable.
    let still_active = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/Execute",
            &json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "database": "postgres",
                "transactionId": tx_2,
                "sql": "SELECT 1"
            }),
            &owner_ak,
            &owner_sk,
        ))
        .await;
    assert_eq!(still_active.status(), StatusCode::OK);

    // Occupy every control permit until the denied owner's transaction is cleaned up.
    let control = app.plane().snapshot().control;
    let control_permits: Vec<_> = (0..control.capacity)
        .map(|_| {
            app.plane()
                .try_acquire_post_auth(PlaneClass::Control)
                .unwrap()
        })
        .collect();
    let cleanup_done = backend.rollback_done.notified();
    let cleanup_resp = tokio::time::timeout(
        Duration::from_secs(5),
        Arc::clone(&app).handle_http_body(signed_data_api_request(
            "/RollbackTransaction",
            &rb_2,
            &owner_ak,
            &owner_sk,
        )),
    )
    .await
    .expect("owner must receive the IAM denial while the control plane is full");
    assert_eq!(cleanup_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        cleanup_resp.headers().get("x-amzn-errortype").unwrap(),
        "AccessDeniedException"
    );
    assert_eq!(
        app.plane().snapshot().control.rejected_concurrency_total,
        control.rejected_concurrency_total + 1
    );
    tokio::time::timeout(Duration::from_secs(5), cleanup_done)
        .await
        .expect("owner rollback cleanup must run while the control plane is full");
    assert_eq!(backend.rollback_calls(), 2);
    assert_eq!(backend.active_len(), 0);
    drop(control_permits);

    // (c) Allowed rollback by owner succeeds normally and releases the slot.
    let resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/BeginTransaction",
            &begin_body,
            &full_ak,
            &full_sk,
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tx_3 = read_json_body(resp).await["transactionId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(backend.active_len(), 1);

    let ok_rb = Arc::clone(&app)
        .handle_http_body(signed_data_api_request(
            "/RollbackTransaction",
            &json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "transactionId": tx_3
            }),
            &full_ak,
            &full_sk,
        ))
        .await;
    assert_eq!(ok_rb.status(), StatusCode::OK);
    let ok_rb_json = read_json_body(ok_rb).await;
    assert_eq!(ok_rb_json["transactionStatus"], "Rollback Complete");
    assert_eq!(backend.active_len(), 0);

    stack.shutdown().await;
}

#[tokio::test]
async fn data_api_deferred_owner_rollback_releases_slot_after_request_cancellation() {
    let stack = LiveRdbStack::start_with_shards(None, 4).await;
    let authority = stack.authority();
    let (access_key, secret_key) =
        mint_akia_key(&authority, "rdb-rb-cancel-owner", NO_ROLLBACK_POLICY).await;
    authority.authorizer().record_security_sync();

    let backend = Arc::new(BoundedSlotRdbPort {
        first_rollback_gate: Some(Notify::new()),
        ..BoundedSlotRdbPort::new(2)
    });
    let app = bounded_slot_app(authority, Arc::clone(&backend) as Arc<dyn RdbPort>);
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db";
    let begin_body = json!({
        "resourceArn": resource_arn,
        "secretArn": secret_arn,
        "database": "postgres"
    });
    let request = |path: &str, body: &serde_json::Value| {
        signed_data_api_request(path, body, &access_key, &secret_key)
    };
    let begin_and_sign_rollback = async || {
        let begin = Arc::clone(&app)
            .handle_http_body(request("/BeginTransaction", &begin_body))
            .await;
        assert_eq!(begin.status(), StatusCode::OK);
        let tx = read_json_body(begin).await;
        request(
            "/RollbackTransaction",
            &json!({
                "resourceArn": resource_arn,
                "secretArn": secret_arn,
                "transactionId": tx["transactionId"]
            }),
        )
    };
    let first = begin_and_sign_rollback().await;
    let second = begin_and_sign_rollback().await;
    assert_eq!(backend.active_len(), 2);
    let control = app.plane().snapshot().control;
    let control_permits: Vec<_> = (0..control.capacity)
        .map(|_| {
            app.plane()
                .try_acquire_post_auth(PlaneClass::Control)
                .unwrap()
        })
        .collect();
    let first_deny = tokio::time::timeout(
        Duration::from_secs(5),
        Arc::clone(&app).handle_http_body(first),
    )
    .await
    .expect("first deferred rollback must acquire the background slot");
    assert_eq!(first_deny.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        first_deny.headers().get("x-amzn-errortype").unwrap(),
        "AccessDeniedException"
    );

    let mut waiting = Box::pin(Arc::clone(&app).handle_http_body(second));
    tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            if app.plane().snapshot().control.rejected_concurrency_total
                == control.rejected_concurrency_total + 2
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("second owner must reach the occupied deferred slot");
    assert_eq!(backend.rollback_calls(), 1);
    assert_eq!(backend.active_len(), 2);
    drop(waiting);

    // The canceled request's cleanup still owns queue capacity until its turn.
    let reserved_after_cancel = app.body_budget().in_use();
    backend.first_rollback_gate.as_ref().unwrap().notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let done = backend.rollback_done.notified();
            if backend.active_len() == 0 {
                break;
            }
            done.await;
        }
    })
    .await
    .expect("both deferred rollbacks must release their slots while control is still full");
    assert_eq!(backend.rollback_calls(), 2);
    assert!(reserved_after_cancel > 0);
    assert_eq!(app.body_budget().in_use(), 0);
    drop(control_permits);

    stack.shutdown().await;
}

#[tokio::test]
async fn live_gw_rdb_denied_rollback_aborts_owner_tx_preserves_other_principal_and_allows_normal_rollback()
 {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db";

    let no_rollback_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:BeginTransaction","rds-data:ExecuteStatement","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let full_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;

    let (no_rb_ak, no_rb_sk) =
        mint_akia_key(&authority, "rdb-live-no-rb", no_rollback_policy).await;
    let (alice_ak, alice_sk) = mint_akia_key(&authority, "rdb-live-alice", full_policy).await;
    stack.sync_gw_authz();

    // (a) Denied rollback by owner through live gw-rdb -> 403 AccessDenied, tx gone on engine.
    let (st, _, begin_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres"
        }),
        &no_rb_ak,
        &no_rb_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "BeginTransaction failed: {begin_json}");
    let owner_tx = begin_json["transactionId"].as_str().unwrap().to_owned();

    let (st, _, exec_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": owner_tx,
            "sql": "SELECT 1"
        }),
        &no_rb_ak,
        &no_rb_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "Execute in owner tx failed: {exec_json}");

    let (st, err_type, rb_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/RollbackTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": owner_tx
        }),
        &no_rb_ak,
        &no_rb_sk,
        None,
    )
    .await;
    assert_eq!(st, 403, "expected 403 on denied rollback: {rb_json}");
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));
    assert!(
        rb_json["RequestId"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "denied rollback must preserve RequestId: {rb_json}"
    );

    // Owner's transaction must no longer be active on the live RDB engine.
    let (st, _, after_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": owner_tx,
            "sql": "SELECT 1"
        }),
        &no_rb_ak,
        &no_rb_sk,
        None,
    )
    .await;
    assert_eq!(
        st, 400,
        "owner tx should be gone after denied rollback: {after_json}"
    );
    assert!(
        after_json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not active"),
        "expected inactive tx message, got: {after_json}"
    );

    // (b) Denied rollback naming another principal's transaction -> 403, foreign tx stays active.
    let (st, _, alice_begin) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres"
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice BeginTransaction failed: {alice_begin}");
    let alice_tx = alice_begin["transactionId"].as_str().unwrap().to_owned();

    let (st, err_type, foreign_rb) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/RollbackTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": alice_tx
        }),
        &no_rb_ak,
        &no_rb_sk,
        None,
    )
    .await;
    assert_eq!(
        st, 403,
        "non-owner denied rollback must return 403: {foreign_rb}"
    );
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let (st, _, alice_exec) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": alice_tx,
            "sql": "SELECT 1"
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(
        st, 200,
        "alice tx must remain active after another principal's denied rollback: {alice_exec}"
    );

    // (c) Allowed rollback by owner succeeds unchanged and ends the transaction.
    let (st, _, alice_rb) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/RollbackTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": alice_tx
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "alice RollbackTransaction failed: {alice_rb}");
    assert_eq!(alice_rb["transactionStatus"], "Rollback Complete");

    let (st, _, alice_after) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": alice_tx,
            "sql": "SELECT 1"
        }),
        &alice_ak,
        &alice_sk,
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert!(
        alice_after["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not active"),
        "expected inactive tx after allowed rollback, got: {alice_after}"
    );

    stack.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_catalog_rotation_fences_the_version_and_changes_pgwire_login() {
    use contracts::{
        stack_rpc::{
            Operation, Response, StackTarget,
            mutation::{Action, Kind, MutationContext},
        },
        table::{PlatformTableClient, platform_specs::*},
    };
    use gamja_gw_rdb::data_api::secret::{RolePassword, RolePasswordRequest};
    use transport::{AgentEndpoint, AgentPool, AgentPoolConfig};
    const ADMIN: &str = "arn:gamja:secretsmanager:us-east-1:root:secret:admin";
    const ROLE: &str = "arn:gamja:secretsmanager:us-east-1:root:secret:app";
    use model::time::Clock;
    struct CatalogClock(AtomicU64);
    impl Clock for CatalogClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct Vault {
        version: AtomicUsize,
        clock: Arc<CatalogClock>,
        expire: std::sync::atomic::AtomicBool,
    }
    impl SecretResolver for Vault {
        fn resolve_db_secret<'a>(
            &'a self,
            arn: &'a str,
            _: &'a SecretLookupCreds,
        ) -> Pin<Box<dyn Future<Output = Result<ResolvedDbSecret, DataApiError>> + Send + 'a>>
        {
            assert_eq!(arn, ADMIN);
            // The challenge carries the evidence issued before this lookup.
            if self.expire.swap(false, Ordering::SeqCst) {
                assert_eq!(self.clock.0.fetch_add(1, Ordering::SeqCst) % 1000, 999);
            }
            Box::pin(async {
                Ok(ResolvedDbSecret {
                    username: "postgres".into(),
                    password: Zeroizing::new("catalog-admin".into()),
                })
            })
        }
        fn resolve_role_password<'a>(
            &'a self,
            arn: &'a str,
            role: &'a str,
            req: RolePasswordRequest<'a>,
            _: &'a SecretLookupCreds,
        ) -> Pin<Box<dyn Future<Output = Result<RolePassword, DataApiError>> + Send + 'a>> {
            assert_eq!((arn, role), (ROLE, "app"));
            let n = self.version.load(Ordering::SeqCst);
            let version = format!("version-{n}");
            Box::pin(async move {
                match req {
                    RolePasswordRequest::Observe => Ok(RolePassword::Current(version)),
                    RolePasswordRequest::Apply { expected_version }
                        if expected_version == version =>
                    {
                        Ok(RolePassword::Verified {
                            version,
                            verifier: Zeroizing::new(
                                contracts::rdb::hash_scram_sha256(&format!("private-login-{n}"))
                                    .unwrap(),
                            ),
                        })
                    }
                    _ => Err(DataApiError::bad_request("replan")),
                }
            })
        }
    }
    let clock = Arc::new(CatalogClock(AtomicU64::new(now_secs() * 1000 + 999)));
    let stack = LiveRdbStack::start_with_clock(None, 4, None, None, clock.clone()).await;
    let authority = stack.authority();
    let (ak,sk)=mint_akia_key(&authority,"publisher",r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#).await;
    authority.authorizer().record_security_sync();
    stack.sync_gw_authz();
    let mut pg = stack.connect_postgres_iam("postgres").await;
    assert_eq!(
        pg.simple_query("ALTER ROLE postgres PASSWORD 'catalog-admin'")
            .await
            .error_sqlstate,
        None
    );
    drop(pg);
    PlatformTableClient::from_unified(stack.agent.table_router().unwrap())
        .ensure_tables(&[
            auth_policies_spec(),
            auth_resource_policies_spec(),
            auth_sessions_spec(),
            shield_quarantine_spec(),
        ])
        .unwrap();
    let target = StackTarget::new("root", "shop", "main");
    let Response::Lease(lease) =
        transport::ext_rpc::stack::delegated_call::<stack::registry::Registry>(
            &stack.id_pool,
            &contracts::stack_rpc::Request {
                target: target.clone(),
                op: Operation::AcquireLease {
                    holder: "publisher".into(),
                    manager: "cli".into(),
                    takeover: true,
                    ttl_ms: 60000,
                    destroy: false,
                },
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("missing lease")
    };
    let (cert, key) = stack.wrong_role_client_pems();
    let pool = AgentPool::direct(
        AgentEndpoint::direct(stack.agent.rpc_addr()),
        AgentPoolConfig::mtls(&stack.ca_pem, &cert, &key).unwrap(),
    )
    .unwrap();
    let config = auth::OriginAuthFileSettings {
        allow_insecure_loopback: true,
        ..Default::default()
    }
    .to_auth_config()
    .unwrap();
    let auth::ReadonlyAuthorityOpen::Ready(verifier) = auth::Authority::open_readonly_classified(
        pool.platform_tables(),
        Box::new(config),
        clock.clone(),
    )
    .await
    .unwrap() else {
        panic!("credential authority was not initialized")
    };
    let vault = Arc::new(Vault {
        version: AtomicUsize::new(1),
        clock: clock.clone(),
        expire: false.into(),
    });
    let app = RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(verifier)).with_stack_pool(pool)),
        Some(vault.clone()),
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x44; 32]),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 65536,
            max_inflight_body_bytes: 65536,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let mut c = MutationContext {
        target,
        lease,
        kind: Kind::RdbRole,
        logical: "shop:app".into(),
        name: "app".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "ab".repeat(32),
        dependencies: [("cluster".into(), "default".into())].into(),
        payload: [0; 32],
    };
    let send = async |mut c: MutationContext, plan: serde_json::Value, status: StatusCode| {
        let body = json!({"adminSecretArn":ADMIN,"plan":plan});
        let bytes = serde_json::to_vec(&body).unwrap();
        c.payload = model::ChunkId::from_bytes(&bytes).0;
        let response = app
            .clone()
            .handle_http_body(signed_request(
                "/Execute",
                &body,
                &ak,
                &sk,
                Some(&c.encode(&bytes).unwrap()),
                clock.now_secs(),
            ))
            .await;
        let code = response.status();
        let out = read_json_body(response).await;
        for forbidden in ["private-login", "catalog-admin", "SCRAM-SHA-256"] {
            assert!(!out.to_string().contains(forbidden));
        }
        assert_eq!(code, status, "{out}");
        out
    };
    let login = async |pw: &str| {
        common::PgTestClient::connect_tls(
            stack.gw.pg_addr(),
            &stack.ca_pem,
            &stack.edge_cert_pem,
            &stack.edge_key_pem,
            "app",
            "postgres",
            Some(pw),
        )
        .await
        .is_ok()
    };
    let plan = |n| json!({"type":"role","login":true,"memberOf":{},"password":{"passwordSecretArn":ROLE,"versionId":format!("version-{n}")}});
    let mut unsupported = c.clone();
    unsupported.kind = Kind::RdbDatabase;
    unsupported.logical = "shop".into();
    unsupported.action = Action::Delete("db".into());
    unsupported.expected_revision = Some(1);
    send(
        unsupported,
        json!({"type":"database","extensions":[]}),
        StatusCode::FORBIDDEN,
    )
    .await;
    send(
        c.clone(),
        json!({"type":"role","login":true,"memberOf":{},"sql":"DROP DATABASE shop"}),
        StatusCode::FORBIDDEN,
    )
    .await;
    let mut foreign = c.clone();
    foreign.target.account = "foreign".into();
    send(foreign, plan(1), StatusCode::FORBIDDEN).await;
    let mut missing = plan(1);
    missing["password"]["passwordSecretArn"] = json!(ADMIN);
    send(c.clone(), missing, StatusCode::FORBIDDEN).await;
    let mut member = plan(1);
    member["memberOf"] = json!({"postgres":"forged"});
    send(c.clone(), member, StatusCode::FORBIDDEN).await;
    let created = send(c.clone(), plan(1), StatusCode::OK).await;
    assert!(login("private-login-1").await);
    let mut observe = c.clone();
    observe.action = Action::Recover;
    observe.operation_id = "cd".repeat(32);
    let read = json!({"type":"observe","passwordSecretArn":ROLE});
    let state = send(observe.clone(), read.clone(), StatusCode::OK).await;
    assert_eq!(state["applied"]["versionId"], "version-1");
    assert_eq!(state["currentVersionId"], "version-1");
    // The same authorized read succeeds at deadline - 1 ms, but must
    // fail when the agent receives the challenge at the exclusive deadline.
    vault.expire.store(true, Ordering::SeqCst);
    send(observe.clone(), read.clone(), StatusCode::FORBIDDEN).await;
    assert_eq!(clock.now_ms() % 1000, 0);
    vault.version.store(2, Ordering::SeqCst);
    let state = send(observe.clone(), read.clone(), StatusCode::OK).await;
    assert_eq!(state["applied"]["versionId"], "version-1");
    assert_eq!(state["currentVersionId"], "version-2");
    c.action = Action::Update(created["incarnation"].as_str().unwrap().into());
    c.expected_revision = Some(1);
    c.operation_id = "ef".repeat(32);
    send(c.clone(), plan(1), StatusCode::BAD_REQUEST).await;
    assert!(login("private-login-1").await);
    send(c.clone(), plan(2), StatusCode::OK).await;
    assert!(!login("private-login-1").await);
    assert!(login("private-login-2").await);
    let state = send(observe.clone(), read.clone(), StatusCode::OK).await;
    assert_eq!(state["applied"]["versionId"], "version-2");
    assert_eq!(state["revision"], 2);
    let mut db = c.clone();
    db.kind = Kind::RdbDatabase;
    db.name = "shop".into();
    db.logical = "shop".into();
    db.action = Action::Create;
    db.expected_revision = None;
    db.operation_id = "31".repeat(32);
    let db_plan = json!({"type":"database","extensions":[]});
    let db_created = send(db.clone(), db_plan.clone(), StatusCode::OK).await;
    let mut pg = stack.connect_postgres_iam("shop").await;
    let result = pg.simple_query("CREATE EXTENSION vector").await;
    assert_eq!(result.error_sqlstate, None, "{:?}", result.error_message);
    db.action = Action::Recover;
    db.operation_id = "32".repeat(32);
    let found = send(db.clone(), json!({"type":"observe"}), StatusCode::OK).await;
    assert_eq!(found["incarnation"], db_created["incarnation"]);
    assert_eq!(found["revision"], 2);
    db.action = Action::Update(db_created["incarnation"].as_str().unwrap().into());
    db.operation_id = "33".repeat(32);
    db.expected_revision = Some(1);
    send(db.clone(), db_plan.clone(), StatusCode::BAD_REQUEST).await;
    db.expected_revision = Some(2);
    send(db, db_plan, StatusCode::OK).await;
    for (sql, revision) in [
        ("GRANT rds_iam TO app", 3),
        ("REVOKE rds_iam FROM app", 4),
        ("ALTER ROLE app PASSWORD 'outside-stack'", 5),
    ] {
        let result = pg.simple_query(sql).await;
        assert_eq!(result.error_sqlstate, None, "{:?}", result.error_message);
        let state = send(observe.clone(), read.clone(), StatusCode::OK).await;
        assert_eq!(state["revision"], revision);
        assert_eq!(state["incarnation"], created["incarnation"]);
        if revision == 5 {
            assert!(state["applied"].is_null());
        } else {
            assert_eq!(state["applied"]["versionId"], "version-2");
        }
    }
    drop(pg);
    c.operation_id = "34".repeat(32);
    c.expected_revision = Some(2);
    send(c.clone(), plan(2), StatusCode::BAD_REQUEST).await;
    c.expected_revision = Some(5);
    send(c.clone(), plan(2), StatusCode::OK).await;
    assert!(login("private-login-2").await);
    c.action = Action::Delete(created["incarnation"].as_str().unwrap().into());
    c.expected_revision = Some(6);
    c.operation_id = "aa".repeat(32);
    send(c, json!({"type":"dropRole"}), StatusCode::OK).await;
    let state = send(observe, read, StatusCode::OK).await;
    assert!(
        state["incarnation"].is_null() && state["revision"].is_null() && state["applied"].is_null()
    );
    assert!(!login("private-login-2").await);
    drop(app);
    stack.shutdown().await;
}
