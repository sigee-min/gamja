//! RDB Data API live CP revocation, startup metrics listener, and plane-handoff wiring checks.
//! Full CP/DP/preauth plane isolation and rate-exhaustion matrices are covered
//! by `gateway-e2e::integration::resp::e2e_plane_isolation` and `sqs_gateway`.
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
use http::{Method, Request, StatusCode};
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

async fn make_shared_authorities_with_mem() -> (
    Arc<MemTable>,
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
        mem,
        admin,
        gw,
        sess.cookie,
        sess.csrf_token,
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

async fn make_shared_authorities() -> (
    Arc<Authority>,
    Arc<Authority>,
    String,
    String,
    String,
    String,
) {
    let (_mem, admin, gw, cookie, csrf, ak, sk) = make_shared_authorities_with_mem().await;
    (admin, gw, cookie, csrf, ak, sk)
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

#[tokio::test]
async fn startup_metrics_listener_exports_plane_counters() {
    use contracts::table::{PartitionDirectoryPort, PlatformTableEnsurePort, TablePort};
    use gateway_kit::http::PeerRole;
    use gateway_kit::http::test_support::{
        ClusterTestPki, SignedCall, fetch_metrics, h2_send, signed_h2_request,
    };

    let (mem, _admin, _gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities_with_mem().await;

    let pki = ClusterTestPki::new();
    let (agent_cert, agent_key) = pki.leaf(PeerRole::Agent, "agent-rdb-metrics");
    let (gw_cert, gw_key) = pki.leaf(PeerRole::GatewayRdb, "gw-rdb-metrics");
    let edge = pki.slot(PeerRole::Edge, "edge-rdb-metrics");
    let tls_dir = tempfile::tempdir().unwrap();
    let client_tls_dir = tls_dir.path().join("client-tls");
    transport::bootstrap::write_pki_files_atomic(
        &client_tls_dir,
        pki.ca_pem().as_bytes(),
        gw_cert.as_bytes(),
        gw_key.as_bytes(),
    )
    .unwrap();

    let mut table_svc = transport::TableServices::new(Arc::clone(&mem) as Arc<dyn TablePort>);
    table_svc.directory = Some(Arc::clone(&mem) as Arc<dyn PartitionDirectoryPort>);
    table_svc.platform_ensure = Some(Arc::clone(&mem) as Arc<dyn PlatformTableEnsurePort>);
    let svcs = transport::MultiplexServices::default()
        .with_table(table_svc)
        .with_extension(&transport::RdbRpcExtension::new(Arc::new(
            StubRdbPort::new(),
        )))
        .unwrap();
    let agent = transport::start_multiplex_tls(
        transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
        svcs,
        agent_cert.as_bytes(),
        agent_key.as_bytes(),
        pki.ca_pem().as_bytes(),
    )
    .unwrap();

    let mut cfg = gamja_gateway::rdb::RdbGatewayConfig::default();
    cfg.base.bind = "127.0.0.1:0".parse().unwrap();
    cfg.data_api_bind = "127.0.0.1:0".parse().unwrap();
    cfg.base.metrics_bind = Some("127.0.0.1:0".parse().unwrap());
    cfg.base.bootstrap = Some(transport::BootstrapSettings {
        controller_seeds: vec![],
        join_token: None,
        pki_dir: None,
        node_id: None,
        agent_addr: Some(agent.address().to_string()),
        tls_dir: Some(client_tls_dir),
        cert_dns: Vec::new(),
        cert_ips: Vec::new(),
    });
    cfg.auth.public_origin = "http://127.0.0.1:8086".into();
    cfg.auth.allow_insecure_loopback = true;

    let gw = gamja_gateway::rdb::RdbGatewayNode::start(cfg)
        .await
        .unwrap();
    let metrics_addr = gw
        .metrics_addr()
        .expect("RdbGatewayNode::start must bind configured metrics listener");

    let begin_body = serde_json::to_vec(&json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "database": "postgres"
    }))
    .unwrap();
    let cp_req = signed_h2_request(
        gw.data_api_addr().port(),
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/BeginTransaction",
            service: "rds-data",
            region: "us-east-1",
            headers: &[("content-type", "application/json")],
            body: &begin_body,
        },
    );
    let _cp_resp = h2_send(&edge, gw.data_api_addr(), cp_req).await;

    let exec_body = serde_json::to_vec(&json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "database": "postgres",
        "sql": "SELECT 1"
    }))
    .unwrap();
    let dp_req = signed_h2_request(
        gw.data_api_addr().port(),
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/Execute",
            service: "rds-data",
            region: "us-east-1",
            headers: &[("content-type", "application/json")],
            body: &exec_body,
        },
    );
    let _dp_resp = h2_send(&edge, gw.data_api_addr(), dp_req).await;

    let body = fetch_metrics(metrics_addr).await;
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"preauth\"} 2"),
        "missing/wrong preauth admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"control\"} 1"),
        "missing/wrong CP admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"data\"} 1"),
        "missing/wrong DP admitted counter:\n{body}"
    );

    gw.shutdown().await.unwrap();
}
