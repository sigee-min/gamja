//! Deterministic integration tests for Phase 4 (`#799`) two-phase soft CP/DP plane isolation,
//! live CP revocation (`VerificationFreshness::LiveControlPlane`), OpenMetrics export on
//! `:9090 /metrics`, and graceful drain in `gamja-gw-rdb` (`:8086` Data API).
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
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{
        DataApiOptions, RdsDataApiApp,
        error::DataApiError,
        secret::{ResolvedDbSecret, SecretLookupCreds, SecretResolver},
    },
};
use gateway_kit::{PlaneBudgetLimits, PlaneClass, PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;

mod binding;

struct FixedClock(u64);

impl model::time::Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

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
    fn execute_statement<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.calls.lock().push(session.clone());
        Box::pin(async {
            Ok(RdbQueryResult {
                columns: vec![],
                rows: vec![],
                command_tag: RdbCommandTag::Select(0),
                rows_affected: 0,
                tx_id: None,
                truncated: false,
            })
        })
    }

    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        _cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.execute_statement(session, sql, params)
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(RdbBatchExecuteResp { results: vec![] }) })
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        self.calls.lock().push(session.clone());
        Box::pin(async move {
            let id = self.next_tx.fetch_add(1, Ordering::Relaxed);
            Ok(RdbBeginTxResp { tx_id: RdbTxId(id) })
        })
    }

    fn commit_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(()) })
    }

    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(()) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        assert!(matches!(cluster, "orders" | "default"));
        let verifier = |password| {
            contracts::rdb::ScramVerifier::from_password_with_salt(password, b"fixture-salt", 4096)
                .format()
        };
        Box::pin(async move {
            if role == "missing" {
                return Err(RdbError::new(
                    contracts::rdb::RdbErrorCode::InvalidPassword,
                    "role \"missing\" does not exist",
                ));
            }
            if role == "internal_err" {
                return Err(RdbError::internal(
                    "internal-rdb-role-lookup-backend-detail",
                ));
            }
            Ok(RdbRoleAuthInfo {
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
            })
        })
    }
}

pub(super) struct StubSecretResolver;

impl SecretResolver for StubSecretResolver {
    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        _creds: &'a SecretLookupCreds,
    ) -> Pin<
        Box<dyn Future<Output = std::result::Result<ResolvedDbSecret, DataApiError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let role = secret_arn
                .rsplit(['/', ':'])
                .next()
                .unwrap()
                .trim_start_matches("app-");
            if role == "unresolved" {
                return Err(DataApiError::access_denied("secret unavailable"));
            }
            Ok(ResolvedDbSecret {
                username: role.into(),
                password: Zeroizing::new("fixture-password".into()),
            })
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
    let admin = build().await;
    let gw = build().await;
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
                description: "gw-rdb plane isolation test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();
    (admin, gw, sess.cookie, sess.csrf_token, ak, sk)
}

fn signed_data_api_req(path: &str, body: &Value, ak: &str, sk: &str) -> Request<Full<Bytes>> {
    let payload = serde_json::to_vec(body).unwrap();
    let host = "127.0.0.1";
    gateway_kit::http::test_support::data_request(
        path,
        &payload,
        host,
        ak,
        sk,
        &[],
        model::time::now_secs(),
    )
    .body(Full::new(Bytes::from(payload)))
    .unwrap()
}

use gateway_kit::http::test_support::fetch_metrics;

const RESOURCE_ARN: &str = "arn:aws:rds:us-east-1:000000000000:cluster:default";
const SECRET_ARN: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/app";

#[tokio::test]
async fn cp_dp_preauth_isolation_metrics_and_drain() {
    let (_admin, gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities().await;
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

    let app = RdsDataApiApp::new(
        Arc::new(StubRdbPort::new()),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(gw_auth))),
        Some(Arc::new(StubSecretResolver)),
        DataApiOptions {
            cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x42u8; 32]),
            plane: Arc::clone(&plane),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 256 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    let exec_body = json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "database": "postgres",
        "sql": "SELECT 1"
    });
    let begin_body = json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "database": "postgres"
    });

    // 1. Saturate DP -> /Execute gets 429 + Retry-After, CP /BeginTransaction gets 200.
    let dp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Data)
        .unwrap();
    let dp_overflow = Arc::clone(&app)
        .handle_http_body(signed_data_api_req("/Execute", &exec_body, &ak, &sk))
        .await;
    assert_eq!(dp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(dp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    let cp_during_dp = Arc::clone(&app)
        .handle_http_body(signed_data_api_req(
            "/BeginTransaction",
            &begin_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(cp_during_dp.status(), StatusCode::OK);
    drop(dp_permit);

    // 2. Saturate CP -> /BeginTransaction gets 429 + Retry-After, DP /Execute gets 200.
    let cp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Control)
        .unwrap();
    let cp_overflow = Arc::clone(&app)
        .handle_http_body(signed_data_api_req(
            "/BeginTransaction",
            &begin_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(cp_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cp_overflow.headers().get(header::RETRY_AFTER).unwrap(), "2");

    let dp_during_cp = Arc::clone(&app)
        .handle_http_body(signed_data_api_req("/Execute", &exec_body, &ak, &sk))
        .await;
    assert_eq!(dp_during_cp.status(), StatusCode::OK);
    drop(cp_permit);

    // 3. Unauthenticated pre-auth flood rejected by PreAuthGate while CP slots stay 100% free.
    let preauth_permit = plane.try_acquire_preauth().unwrap();
    assert_eq!(plane.snapshot().preauth.inflight, 1);
    assert_eq!(plane.snapshot().control.inflight, 0);
    let flood_reject = Arc::clone(&app)
        .handle_http_body(
            Request::builder()
                .method(Method::POST)
                .uri("/BeginTransaction")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap(),
        )
        .await;
    assert_eq!(flood_reject.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        flood_reject.headers().get(header::RETRY_AFTER).unwrap(),
        "2"
    );
    drop(preauth_permit);

    // 4. Verify exact plane counters on the controller snapshot.
    let snap = plane.snapshot();
    assert_eq!(snap.control.admitted_total, 2);
    assert_eq!(snap.data.admitted_total, 2);
    assert_eq!(snap.preauth.rejected_concurrency_total, 1);
    assert_eq!(snap.control.rejected_concurrency_total, 1);
    assert_eq!(snap.data.rejected_concurrency_total, 1);

    // 5. Graceful drain seals all planes at zero inflight.
    plane.drain().await;
    assert!(plane.is_draining());
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
}

#[tokio::test]
async fn startup_metrics_listener_exports_plane_counters() {
    use contracts::table::{PartitionDirectoryPort, PlatformTableEnsurePort, TablePort};
    use gateway_kit::http::PeerRole;
    use gateway_kit::http::test_support::{ClusterTestPki, SignedCall, h2_send, signed_h2_request};

    let mem = Arc::new(MemTable::new());
    let mut auth_cfg = Config::new("http://127.0.0.1:8086").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password =
        Some("GwRdb-Metrics-Admin-1234!".to_owned().into());
    let admin = Authority::new(
        PlatformTableClient::from_unified(Arc::clone(&mem)),
        auth_cfg,
    )
    .await
    .unwrap();
    let sess = admin
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            "GwRdb-Metrics-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let created = admin
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            CreateStaticKeyRequest {
                name: "gw-rdb-metrics-key".into(),
                description: "startup metrics test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();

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

    let mut cfg = gamja_gw_rdb::RdbGatewayConfig::default();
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

    let gw = gamja_gw_rdb::RdbGatewayNode::start(cfg).await.unwrap();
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

#[tokio::test]
async fn cp_and_dp_rate_exhaustion_never_starve_opposite_plane() {
    let (_admin, gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities().await;
    let exec_body = json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "database": "postgres",
        "sql": "SELECT 1"
    });
    let begin_body = json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "database": "postgres"
    });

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
            Arc::new(FixedClock(1_000)),
        )
        .unwrap();
        let app = RdsDataApiApp::new(
            Arc::new(StubRdbPort::new()),
            Arc::new(RdsDataVerifier::new(
                "us-east-1",
                300,
                Some(Arc::clone(&gw_auth)),
            )),
            Some(Arc::new(StubSecretResolver)),
            DataApiOptions {
                cluster: "default".into(),
                tx_token_key: Zeroizing::new([0x44u8; 32]),
                plane: Arc::clone(&plane),
                max_body_bytes: 64 * 1024,
                max_inflight_body_bytes: 256 * 1024,
                body_read_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(5),
            },
        );

        let (exhaust_path, exhaust_body, opp_path, opp_body) = if exhaust_dp {
            ("/Execute", &exec_body, "/BeginTransaction", &begin_body)
        } else {
            ("/BeginTransaction", &begin_body, "/Execute", &exec_body)
        };

        let r1 = Arc::clone(&app)
            .handle_http_body(signed_data_api_req(exhaust_path, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = Arc::clone(&app)
            .handle_http_body(signed_data_api_req(exhaust_path, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r2.headers().contains_key(header::RETRY_AFTER));

        let opp = Arc::clone(&app)
            .handle_http_body(signed_data_api_req(opp_path, opp_body, &ak, &sk))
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

#[tokio::test]
async fn live_cp_revocation_rejects_commit_transaction_immediately_at_t0() {
    let (admin, gw_auth, cookie, csrf, ak, sk) = make_shared_authorities().await;
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap();
    let app = RdsDataApiApp::new(
        Arc::new(StubRdbPort::new()),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(gw_auth))),
        Some(Arc::new(StubSecretResolver)),
        DataApiOptions {
            cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x43u8; 32]),
            plane,
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 256 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    );

    // Open a transaction and warm gw_auth's cached session.
    let begin_body = json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "database": "postgres"
    });
    let begin_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_req(
            "/BeginTransaction",
            &begin_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(begin_resp.status(), StatusCode::OK);
    let begin_bytes = begin_resp.into_body().collect().await.unwrap().to_bytes();
    let begin_json: Value = serde_json::from_slice(&begin_bytes).unwrap();
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();

    // Revoke key on admin WITHOUT syncing gw_auth.
    admin.revoke_static_key(&cookie, &csrf, &ak).await.unwrap();

    // At t = 0ms (no sync), /CommitTransaction MUST fail immediately via LiveControlPlane!
    let commit_body = json!({
        "resourceArn": RESOURCE_ARN,
        "secretArn": SECRET_ARN,
        "transactionId": tx_id
    });
    let commit_resp = Arc::clone(&app)
        .handle_http_body(signed_data_api_req(
            "/CommitTransaction",
            &commit_body,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(
        commit_resp.status(),
        StatusCode::FORBIDDEN,
        "revoked key must fail CommitTransaction at t=0ms"
    );
}
