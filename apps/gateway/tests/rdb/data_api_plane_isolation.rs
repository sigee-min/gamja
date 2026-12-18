//! RDB Data API live CP revocation and identity/cluster binding checks.
//! Full CP/DP/preauth plane isolation and rate-exhaustion matrices are covered
//! by `gateway-e2e::integration::resp::e2e_plane_isolation`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use auth::{Authority, Config, static_key::CreateStaticKeyRequest};
use bytes::Bytes;
use contracts::{
    rdb::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbError, RdbFuture,
        RdbIsolationLevel, RdbPort, RdbQueryResult, RdbResultCap, RdbRoleAuthInfo,
        RdbSessionContext, RdbTxId, RdbValue,
    },
    table::PlatformTableClient,
    test_support::MemTable,
};
use gamja_gateway::rdb::{
    auth::RdsDataVerifier,
    data_api::{DataApiOptions, RdsDataApiApp, secret::SecretResolver},
    test_support::StubSecretResolver,
};
use gateway_kit::{PlaneIsolation, PlaneIsolationLimits};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;

mod binding;

struct StubRdbPort {
    next_tx: AtomicU64,
    calls: parking_lot::Mutex<Vec<RdbSessionContext>>,
}

impl StubRdbPort {
    fn new() -> Self {
        Self {
            next_tx: AtomicU64::new(1),
            calls: Default::default(),
        }
    }
}

impl RdbPort for StubRdbPort {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _: &'a str,
        _: &'a [RdbValue],
        _: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(RdbQueryResult::empty(RdbCommandTag::Select(0), None)) })
    }
    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _: &'a str,
        _: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(RdbBatchExecuteResp { results: vec![] }) })
    }
    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _: RdbIsolationLevel,
        _: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        self.calls.lock().push(session.clone());
        let id = self.next_tx.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(RdbBeginTxResp { tx_id: RdbTxId(id) }) })
    }
    fn commit_tx<'a>(&'a self, session: &'a RdbSessionContext, _: RdbTxId) -> RdbFuture<'a, ()> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(()) })
    }
    fn rollback_tx<'a>(&'a self, session: &'a RdbSessionContext, _: RdbTxId) -> RdbFuture<'a, ()> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(()) })
    }
    fn copy_in<'a>(
        &'a self,
        _: &'a RdbSessionContext,
        _: &'a str,
        _: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }
    fn copy_out<'a>(
        &'a self,
        _: &'a RdbSessionContext,
        _: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }
    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        assert!(matches!(cluster, "orders" | "default"));
        let verifier = |pw| {
            contracts::rdb::ScramVerifier::from_password_with_salt(pw, b"fixture-salt", 4096)
                .format()
        };
        Box::pin(async move {
            match role {
                "missing" => Err(RdbError::new(
                    contracts::rdb::RdbErrorCode::InvalidPassword,
                    "missing",
                )),
                "internal_err" => Err(RdbError::internal(
                    "internal-rdb-role-lookup-backend-detail",
                )),
                _ => Ok(RdbRoleAuthInfo {
                    role_name: if role == "mismatch" { "other" } else { role }.into(),
                    can_login: role != "disabled",
                    is_superuser: false,
                    has_rds_iam: false,
                    scram_verifier: match role {
                        "absent" => None,
                        "malformed" => Some("invalid".into()),
                        "wrong" => Some(verifier("different")),
                        _ => Some(verifier("fixture-password")),
                    },
                }),
            }
        })
    }
}

async fn make_shared_authorities() -> (
    Arc<Authority>,
    Arc<Authority>,
    String,
    String,
    String,
    String,
) {
    let mem = Arc::new(MemTable::new());
    let build = || async {
        let tables = PlatformTableClient::from_unified(Arc::clone(&mem));
        let mut cfg = Config::new("http://127.0.0.1:8086").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(Zeroizing::new("GwRdb-Plane-Admin-1234!".into()));
        Authority::new(tables, cfg).await.unwrap()
    };
    let (admin, gw) = (build().await, build().await);
    gw.authorizer().record_security_sync();
    let sess = admin
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            Zeroizing::new("GwRdb-Plane-Admin-1234!".into()),
        )
        .await
        .unwrap();
    let created = admin
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            CreateStaticKeyRequest {
                name: "gw-rdb-plane-key".into(),
                description: "gw-rdb plane test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#.into()),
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

fn signed_data_api_req(path: &str, body: &Value, ak: &str, sk: &str) -> Request<Full<Bytes>> {
    let payload = serde_json::to_vec(body).unwrap();
    gateway_kit::http::test_support::data_request(
        path,
        &payload,
        "127.0.0.1",
        ak,
        sk,
        &[],
        model::time::now_secs(),
    )
    .body(Full::new(Bytes::from(payload)))
    .unwrap()
}

const RESOURCE_ARN: &str = "arn:aws:rds:us-east-1:000000000000:cluster:default";
const SECRET_ARN: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/app";

#[tokio::test]
async fn live_cp_revocation_rejects_commit_transaction_immediately_at_t0() {
    let (admin, gw_auth, cookie, csrf, ak, sk) = make_shared_authorities().await;
    let app = RdsDataApiApp::new(
        Arc::new(StubRdbPort::new()),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(gw_auth))),
        Some(Arc::new(StubSecretResolver::role_from_arn())),
        DataApiOptions {
            cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x43u8; 32]),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 256 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    let begin_body =
        json!({"resourceArn": RESOURCE_ARN, "secretArn": SECRET_ARN, "database": "postgres"});
    let begin_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_req(
            "/BeginTransaction",
            &begin_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(begin_resp.status(), StatusCode::OK);
    let begin_json: Value =
        serde_json::from_slice(&begin_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();

    admin.revoke_static_key(&cookie, &csrf, &ak).await.unwrap();

    let commit_body =
        json!({"resourceArn": RESOURCE_ARN, "secretArn": SECRET_ARN, "transactionId": tx_id});
    let commit_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_req(
            "/CommitTransaction",
            &commit_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(commit_resp.status(), StatusCode::FORBIDDEN);
}
