//! gw-rdb Data API over cluster HTTP/2 mTLS: the shared listener contract (SigV4 `:authority`
//! without `Host`, `Host`/`:authority` mismatch `400`, unauthorized `PeerRole` `403`), with the
//! `secretArn` lookup going gw-rdb -> id-vault over cluster mTLS as `PeerRole::GatewayRdb`.

use super::NoopRdbPort;
use bytes::Bytes;
use contracts::rdb::{
    RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbError, RdbErrorCode, RdbFuture,
    RdbIsolationLevel, RdbPort, RdbQueryResult, RdbResultCap, RdbRoleAuthInfo, RdbSessionContext,
    RdbTxId, RdbValue,
};
use gamja_gateway::rdb::{
    auth::RdsDataVerifier,
    data_api::{
        DataApiOptions, RdsDataApiApp,
        secret::{
            HttpSecretsManagerResolver, RolePassword, RolePasswordRequest, SecretLookupCreds,
            SecretResolver,
        },
        serve_data_api,
    },
};
use gateway_kit::http::test_support::{
    ClusterTestPki, SignedCall, assert_cluster_api_contract, signed_h2_request,
    static_key_authority,
};
use gateway_kit::http::{HttpServerConfig, PeerRole, serve_api_http, verified_peer};
use gateway_kit::{PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};
use zeroize::Zeroizing;

const SECRET_JSON: &str = r#"{"SecretString":"{\"username\":\"app\",\"password\":\"pw\"}"}"#;

/// RDB test port modeling an empty role catalog while rejecting unexpected query calls.
struct EmptyRoleCatalogRdbPort;

impl RdbPort for EmptyRoleCatalogRdbPort {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        NoopRdbPort.execute_statement_capped(session, sql, params, result_cap)
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        NoopRdbPort.batch_execute(session, sql, param_sets)
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        NoopRdbPort.begin_tx(session, isolation, read_only)
    }

    fn commit_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        NoopRdbPort.commit_tx(session, tx_id)
    }

    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        NoopRdbPort.rollback_tx(session, tx_id)
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        NoopRdbPort.copy_in(session, sql, payload)
    }

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        NoopRdbPort.copy_out(session, sql)
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        let msg = format!("role \"{role_name}\" does not exist");
        Box::pin(async move { Err(RdbError::new(RdbErrorCode::InvalidPassword, msg)) })
    }
}

/// Mock id-vault on the real id-vault listener allowlist; records each verified peer role.
async fn mock_id_vault(
    pki: &ClusterTestPki,
    roles: Arc<Mutex<Vec<PeerRole>>>,
    stopping: watch::Receiver<bool>,
    response: &'static str,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = move |req: http::Request<hyper::body::Incoming>, _| {
        let roles = Arc::clone(&roles);
        async move {
            if let Some(peer) = verified_peer(req.extensions()) {
                roles.lock().push(peer.role);
            }
            Response::new(Full::new(Bytes::from_static(response.as_bytes())))
        }
    };
    tokio::spawn(serve_api_http(
        listener,
        Some(pki.slot(PeerRole::IdVault, "id-vault-0")),
        HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_millis(200))
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayRdb, PeerRole::GatewayS3]),
        stopping,
        handler,
    ));
    port
}

#[tokio::test]
async fn cluster_h2_listener_contract_and_id_vault_peer() {
    let (authority, ak, sk) = static_key_authority(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#,
    )
    .await;
    let pki = ClusterTestPki::new();
    let (stop_tx, stop_rx) = watch::channel(false);
    let vault_roles = Arc::new(Mutex::new(Vec::new()));
    let vault_port =
        mock_id_vault(&pki, Arc::clone(&vault_roles), stop_rx.clone(), SECRET_JSON).await;
    let resolver: Arc<dyn SecretResolver> = Arc::new(
        HttpSecretsManagerResolver::new(
            &format!("https://localhost:{vault_port}"),
            "us-east-1",
            Some(pki.slot(PeerRole::GatewayRdb, "gw-rdb-0")),
        )
        .unwrap(),
    );
    let app = RdsDataApiApp::new(
        Arc::new(EmptyRoleCatalogRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(authority))),
        Some(resolver),
        DataApiOptions {
            cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x44u8; 32]),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 1024 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_data_api(
        listener,
        Some(pki.slot(PeerRole::GatewayRdb, "gw-rdb-0")),
        app,
        8,
        Duration::from_secs(5),
        Duration::from_millis(200),
        stop_rx,
    ));
    let body = serde_json::to_vec(&serde_json::json!({
        "resourceArn": "arn:aws:rds:us-east-1:000000000000:cluster:default",
        "secretArn": "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/app",
        "database": "postgres",
        "sql": "SELECT 1"
    }))
    .unwrap();
    let call = SignedCall {
        method: Method::POST,
        path: "/Execute",
        service: "rds-data",
        region: "us-east-1",
        headers: &[("content-type", "application/json")],
        body: &body,
    };
    // Verified = SigV4 + IAM passed, the secret resolved from id-vault over mTLS, and the request
    // reached the backend role lookup (`EmptyRoleCatalogRdbPort` knows no database roles).
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::Edge,
        PeerRole::GatewayS3,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| {
            resp.status() == StatusCode::FORBIDDEN
                && String::from_utf8_lossy(resp.body())
                    .contains("database role from secretArn does not exist")
        },
    )
    .await;
    let roles = vault_roles.lock().clone();
    assert!(!roles.is_empty(), "secretArn lookup must reach id-vault");
    assert!(
        roles.iter().all(|r| *r == PeerRole::GatewayRdb),
        "gw-rdb must dial id-vault as PeerRole::GatewayRdb: {roles:?}"
    );
    stop_tx.send(true).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn role_password_uses_one_gateway_lookup_per_attempt() {
    const ARN: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/app";
    let pki = ClusterTestPki::new();
    let (stop, rx) = watch::channel(false);
    let roles = Arc::new(Mutex::new(Vec::new()));
    let port=mock_id_vault(&pki,roles.clone(),rx,r#"{"ARN":"arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/app","VersionId":"v2","SecretString":"{\"username\":\"app\",\"password\":\"rotated\"}"}"#).await;
    let resolver = HttpSecretsManagerResolver::new(
        &format!("https://localhost:{port}"),
        "us-east-1",
        Some(pki.slot(PeerRole::GatewayRdb, "gw-rdb-0")),
    )
    .unwrap();
    let creds = SecretLookupCreds {
        access_key: "test".into(),
        secret_key: Zeroizing::new("test-secret".into()),
        session_token: None,
    };
    let lookup = |req| resolver.resolve_role_password(ARN, "app", req, &creds);
    assert!(
        matches!(lookup(RolePasswordRequest::Observe).await.unwrap(),RolePassword::Current(version) if version=="v2")
    );
    assert!(
        lookup(RolePasswordRequest::Apply {
            expected_version: "v1"
        })
        .await
        .is_err()
    );
    let RolePassword::Verified { version, verifier } = lookup(RolePasswordRequest::Apply {
        expected_version: "v2",
    })
    .await
    .unwrap() else {
        panic!("missing verifier")
    };
    assert_eq!(version, "v2");
    let scram = contracts::rdb::ScramVerifier::parse(&verifier).unwrap();
    assert!(scram.verify_cleartext("rotated"));
    assert!(!scram.verify_cleartext("old"));
    assert_eq!(roles.lock().as_slice(), &[PeerRole::GatewayRdb; 3]);
    stop.send(true).unwrap();
}
