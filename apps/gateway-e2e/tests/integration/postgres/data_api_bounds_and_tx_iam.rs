//! Live transaction ownership, bounded rollback and catalog rotation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;

use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sts::assume::AssumeRoleRequest,
};
use bytes::Bytes;
use common::{DataApiClient, LiveRdbStack, mint_akia_key};
use gamja_gateway::rdb::{
    auth::RdsDataVerifier,
    data_api::{
        DataApiOptions, RdsDataApiApp,
        error::DataApiError,
        secret::{ResolvedDbSecret, SecretLookupCreds, SecretResolver},
    },
};
use gateway_kit::{PlaneIsolation, PlaneIsolationLimits};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use model::time::now_secs;
use parking_lot::Mutex;
use serde_json::json;
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;

use contracts::test_support::NoopRdbPort;
const DATA_CLUSTER: &str = "arn:aws:rds:us-east-1:000000000000:cluster:default";
const DATA_SECRET: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres";

#[tokio::test]
async fn data_api_tx_ownership_and_denied_rollback_isolation() {
    let stack = LiveRdbStack::data_api(1, DATA_SECRET).await;
    let authority = stack.authority();

    let full_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let no_rollback_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:BeginTransaction","rds-data:ExecuteStatement","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let (alice_ak, alice_sk) = mint_akia_key(&authority, "rdb-tx-alice", full_policy).await;
    let (bob_ak, bob_sk) = mint_akia_key(&authority, "rdb-tx-bob", full_policy).await;
    let (no_rb_ak, no_rb_sk) =
        mint_akia_key(&authority, "rdb-live-no-rb", no_rollback_policy).await;

    // 1. Cross-caller AKIA TX token rejection.
    let alice = DataApiClient::new(
        &stack,
        DATA_CLUSTER,
        DATA_SECRET,
        &alice_ak,
        &alice_sk,
        None,
    );
    let bob = DataApiClient::new(&stack, DATA_CLUSTER, DATA_SECRET, &bob_ak, &bob_sk, None);
    assert_transaction_owner("cross-caller", &alice, &bob).await;

    // 2. Cross-STS session TX token sharing credential.principal & namespace but distinct userid.
    let role_name = "rdb-tx-shared-sts-role";
    let role_arn = format!("arn:gamja:iam::root:role/{role_name}");
    let policy_name = "rdb-tx-shared-sts-pol";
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
                policy_json: full_policy.into(),
            },
        )
        .unwrap();
    authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "root".into(),
                name: role_name.into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#.into(),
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

    let sts_cli_a = DataApiClient::new(
        &stack,
        DATA_CLUSTER,
        DATA_SECRET,
        &sts_a.credentials.access_key_id,
        sts_a.credentials.secret_access_key.expose_secret(),
        Some(&sts_a.credentials.session_token),
    );
    let sts_cli_b = DataApiClient::new(
        &stack,
        DATA_CLUSTER,
        DATA_SECRET,
        &sts_b.credentials.access_key_id,
        sts_b.credentials.secret_access_key.expose_secret(),
        Some(&sts_b.credentials.session_token),
    );
    assert_transaction_owner("cross-STS session", &sts_cli_a, &sts_cli_b).await;

    // 3. Live denied rollback aborts owner tx, preserves foreign tx, and allows normal rollback.
    let no_rb = DataApiClient::new(
        &stack,
        DATA_CLUSTER,
        DATA_SECRET,
        &no_rb_ak,
        &no_rb_sk,
        None,
    );
    let (st, _, begin_json) = no_rb.begin_tx().await;
    assert_eq!(st, 200, "BeginTransaction failed: {begin_json}");
    let owner_tx = begin_json["transactionId"].as_str().unwrap().to_owned();
    assert_eq!(
        no_rb
            .execute("SELECT 1", json!({"transactionId": owner_tx}))
            .await
            .0,
        200
    );
    let (st, err_type, rb_json) = no_rb.finish_tx("/RollbackTransaction", &owner_tx).await;
    assert_eq!(
        (st, err_type.as_deref()),
        (403, Some("AccessDeniedException"))
    );
    assert!(
        rb_json["RequestId"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "{rb_json}"
    );
    let (st, _, after_json) = no_rb
        .execute("SELECT 1", json!({"transactionId": owner_tx}))
        .await;
    assert_eq!(st, 400, "{after_json}");
    assert!(
        after_json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not active")
    );

    let (st, _, alice_begin) = alice.begin_tx().await;
    assert_eq!(st, 200, "{alice_begin}");
    let alice_tx = alice_begin["transactionId"].as_str().unwrap().to_owned();
    let (st, err_type, _) = no_rb.finish_tx("/RollbackTransaction", &alice_tx).await;
    assert_eq!(
        (st, err_type.as_deref()),
        (403, Some("AccessDeniedException"))
    );
    assert_eq!(
        alice
            .execute("SELECT 1", json!({"transactionId": alice_tx}))
            .await
            .0,
        200
    );
    let (st, _, alice_rb) = alice.finish_tx("/RollbackTransaction", &alice_tx).await;
    assert_eq!(st, 200, "{alice_rb}");
    assert_eq!(alice_rb["transactionStatus"], "Rollback Complete");
    let (st, _, alice_after) = alice
        .execute("SELECT 1", json!({"transactionId": alice_tx}))
        .await;
    assert_eq!(st, 400);
    assert!(
        alice_after["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not active")
    );

    stack.shutdown().await;
}

async fn assert_transaction_owner(
    case: &str,
    owner: &DataApiClient<'_>,
    other: &DataApiClient<'_>,
) {
    let (st, _, begin) = owner.begin_tx().await;
    assert_eq!(st, 200, "{case} begin: {begin}");
    let id = begin["transactionId"].as_str().unwrap();
    assert!(id.starts_with("tx-"), "{case}");
    let mut ctx = json!({"resourceArn": owner.resource_arn, "secretArn": owner.secret_arn, "transactionId": id});
    let mut execute = ctx.clone();
    execute["database"] = json!(owner.database);
    execute["sql"] = json!("SELECT 1");
    let mut batch = execute.clone();
    batch["parameterSets"] = json!([[]]);
    ctx.as_object_mut().unwrap().remove("database");
    for (path, body) in [
        ("/Execute", &execute),
        ("/BatchExecute", &batch),
        ("/CommitTransaction", &ctx),
        ("/RollbackTransaction", &ctx),
    ] {
        let (st, err, resp) = other.call(path, body).await;
        assert_eq!(
            (st, err.as_deref()),
            (403, Some("AccessDeniedException")),
            "{case} {path}: {resp}"
        );
    }
    for (path, body) in [("/Execute", &execute), ("/CommitTransaction", &ctx)] {
        let (st, _, resp) = owner.call(path, body).await;
        assert_eq!(st, 200, "{case} owner {path}: {resp}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standard_drivers_reconcile_signed_catalog() {
    use contracts::table::{PlatformTableClient, platform_specs::*};
    use gamja_gateway::rdb::data_api::secret::{RolePassword, RolePasswordRequest};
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
        version: Arc<AtomicUsize>,
    }
    impl SecretResolver for Vault {
        fn resolve_db_secret<'a>(
            &'a self,
            arn: &'a str,
            _: &'a SecretLookupCreds,
        ) -> Pin<Box<dyn Future<Output = Result<ResolvedDbSecret, DataApiError>> + Send + 'a>>
        {
            assert_eq!(arn, ADMIN);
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
        version: Arc::new(AtomicUsize::new(1)),
    });
    let app = RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(verifier)).with_stack_pool(pool)),
        Some(vault.clone()),
        DataApiOptions {
            cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x44; 32]),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 65536,
            max_inflight_body_bytes: 65536,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    stack_catalog_lifecycle(&stack, app, vault.version.clone()).await;
    stack.shutdown().await;
}

fn assert_no_catalog_secrets(bytes: &[u8]) {
    let s = String::from_utf8_lossy(bytes);
    for forbidden in ["private-login", "catalog-admin", "SCRAM-SHA-256"] {
        assert!(!s.contains(forbidden));
    }
}

async fn pg_app_login(stack: &LiveRdbStack, pw: &str) -> bool {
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
}

async fn stack_catalog_lifecycle(
    stack: &LiveRdbStack,
    app: Arc<RdsDataApiApp>,
    version: Arc<AtomicUsize>,
) {
    use crate::data_gateways::{Caller, graph};
    use contracts::stack_rpc::mutation::{Action, Kind, MutationContext};
    use stack::engine::*;
    use stack_client::{DriverSet, StackRegistryClient};
    use std::io::Write;
    use transport::{
        http_client::{HttpClient, HttpClientConfig},
        public_client::{PublicClient, credentials::Credentials},
    };
    const SPEC: &str = r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[rdb.shop]
adminSecret={secretArn="arn:gamja:secretsmanager:us-east-1:root:secret:admin"}
extensions=["vector"]
[rdb.shop.roles.reader]
[rdb.shop.roles.app]
login=true
password={secretArn="arn:gamja:secretsmanager:us-east-1:root:secret:app"}
memberOf=["reader"]
"#;
    #[derive(Default)]
    struct Trace {
        requests: Mutex<Vec<(MutationContext, Bytes)>>,
        rotate_on_update: std::sync::atomic::AtomicBool,
        lose: Mutex<Option<(Kind, Action)>>,
    }

    let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
    let authority = stack.authority();
    let (ak, sk) = mint_akia_key(
        &authority,
        "deployer",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
    )
    .await;
    authority.authorizer().record_security_sync();
    let tables = Arc::new(stack.id_pool.pooled_platform_table());
    let ids = id_vault::tables::ensure_vault_tables(tables.as_ref(), tables.as_ref()).unwrap();
    let vault = id_vault::IdVaultService::new(
        id_vault::tables::VaultStore::new(tables, ids),
        authority.clone(),
        Arc::new(id_vault::crypto::StaticAutoUnseal::from_bytes([42; 32])),
        Default::default(),
        None,
    )
    .with_stack_pool(stack.id_pool.clone());
    vault.bootstrap_auto_unseal().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let client = |ak: String, sk: String| {
        Arc::new(
            PublicClient::new(
                &endpoint,
                "us-east-1",
                Arc::new(Caller(Credentials {
                    access_key_id: ak,
                    secret_access_key: sk.into(),
                    session_token: None,
                    expires_at: None,
                })),
                Arc::new(auth::sigv4::SigV4Signer),
                HttpClient::new(HttpClientConfig::default()).unwrap(),
            )
            .unwrap(),
        )
    };
    let api = client(ak, sk);
    let trace = Arc::new(Trace::default());
    let (log, secret) = (trace.clone(), version.clone());
    let (stop, rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(gateway_kit::http::serve_api_http(
        listener,
        None,
        gateway_kit::http::HttpServerConfig::api(
            8,
            Duration::from_secs(5),
            Duration::from_millis(200),
        ),
        rx,
        move |request, peer| {
            let (vault, app, log, secret) =
                (vault.clone(), app.clone(), log.clone(), secret.clone());
            async move {
                if request.uri().path() != "/Execute" {
                    return id_vault::http::handle_hyper_request(
                        vault,
                        request,
                        peer.map(|p| p.ip()),
                        None,
                    )
                    .await;
                }
                let (parts, body) = request.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                assert_no_catalog_secrets(&body);
                let c = MutationContext::decode(
                    parts.headers[contracts::headers::STACK_MUTATION]
                        .to_str()
                        .unwrap(),
                    &body,
                )
                .unwrap();
                if c.kind == Kind::RdbRole
                    && matches!(c.action, Action::Update(_))
                    && log.rotate_on_update.swap(false, Ordering::SeqCst)
                {
                    secret.fetch_add(1, Ordering::SeqCst);
                }
                log.requests.lock().push((c.clone(), body.clone()));
                let mut response = app
                    .handle_http_body(Request::from_parts(parts, Full::new(body)))
                    .await;
                let mut lose = log.lose.lock();
                if response.status().is_success() && lose.as_ref() == Some(&(c.kind, c.action)) {
                    lose.take();
                    *response.status_mut() = StatusCode::BAD_GATEWAY;
                    *response.body_mut() = Full::new(Bytes::new());
                }
                response
            }
        },
    ));
    let registry = || {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(SPEC.as_bytes()).unwrap();
        StackRegistryClient::public(api.clone(), gzip.finish().unwrap())
    };
    let (state, target, drivers) = (
        registry(),
        StackTarget::new("root", "shop", "main"),
        DriverSet::standard(api.clone()),
    );
    let (desired, empty, opts, po) = (
        graph(SPEC),
        ResourceGraph::new(vec![]).unwrap(),
        ApplyOptions::default(),
        PlanOptions::default(),
    );
    let initial = state.load(&target).await.unwrap();
    let lease = state
        .acquire_lease(&target, "other", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    assert!(matches!(
        plan(&target, &desired, &state, &drivers, &po).await,
        Err(EngineError::StackBusy { .. })
    ));
    state.release_lease(&target, &lease).await.unwrap();
    let before = state.get(&target).await.unwrap().0;
    let (deny_ak, deny_sk) = mint_akia_key(&authority, "denied", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"rds-data:*","Resource":"*"}]}"#).await;
    let denied = DriverSet::standard(client(deny_ak, deny_sk));
    assert!(matches!(
        plan(&target, &desired, &state, &denied, &po).await,
        Err(EngineError::Driver {
            source: DriverError::AccessDenied { .. },
            ..
        })
    ));
    assert_eq!(before, state.get(&target).await.unwrap().0);
    let first = plan(&target, &desired, &state, &drivers, &po)
        .await
        .unwrap();
    assert_no_catalog_secrets(&serde_json::to_vec(&first).unwrap());
    assert_eq!(before, state.get(&target).await.unwrap().0);
    assert_eq!(initial, state.load(&target).await.unwrap());
    assert!(
        trace
            .requests
            .lock()
            .iter()
            .all(|(c, _)| c.action == Action::Recover)
    );
    version.store(2, Ordering::SeqCst);
    assert!(matches!(
        apply(
            &target,
            &desired,
            &state,
            &drivers,
            &ApplyOptions::with_expected_plan(&first)
        )
        .await,
        Err(EngineError::PlanStale { .. })
    ));
    assert_eq!(initial, state.load(&target).await.unwrap());
    *trace.lose.lock() = Some((Kind::RdbDatabase, Action::Create));
    let lost = apply(&target, &desired, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(
        !lost.is_success() && trace.lose.lock().is_none(),
        "{lost:?}"
    );
    let report = apply(
        &target,
        &desired,
        &registry(),
        &DriverSet::standard(api.clone()),
        &opts,
    )
    .await
    .unwrap();
    assert!(
        report.is_success() && report.resumed_pending == 1,
        "{report:?}"
    );
    assert!(pg_app_login(stack, "private-login-2").await);
    let noop = apply(&target, &desired, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(noop.is_success() && noop.applied.is_empty(), "{noop:?}");
    let settled = state.get(&target).await.unwrap().0;
    assert_eq!(settled.state, contracts::stack_rpc::Status::Idle);
    assert!(plan(&target, &desired, &state, &denied, &po).await.is_err());
    assert_eq!(settled, state.get(&target).await.unwrap().0);
    version.store(3, Ordering::SeqCst);
    trace.rotate_on_update.store(true, Ordering::SeqCst);
    assert!(
        !apply(&target, &desired, &state, &drivers, &opts)
            .await
            .unwrap()
            .is_success()
    );
    assert!(pg_app_login(stack, "private-login-2").await);
    let stale_record = state.load(&target).await.unwrap();
    let pending = stale_record.pending().values().next().unwrap();
    assert_eq!(pending.desired["publication"]["versionId"], "version-3");
    assert_eq!(
        pending.operation_id.0,
        trace.requests.lock().last().unwrap().0.operation_id
    );
    let rotation = plan(&target, &desired, &state, &drivers, &po)
        .await
        .unwrap();
    assert_no_catalog_secrets(&serde_json::to_vec(&rotation).unwrap());
    let rotated = apply(
        &target,
        &desired,
        &state,
        &drivers,
        &ApplyOptions::with_expected_plan(&rotation),
    )
    .await
    .unwrap();
    assert!(
        rotated.is_success() && rotated.applied.len() == 1,
        "{rotated:?}"
    );
    assert!(
        !pg_app_login(stack, "private-login-2").await
            && pg_app_login(stack, "private-login-4").await
    );
    let app_id = state.load(&target).await.unwrap().inventory()
        [&ResourceAddr::rdb_role("shop", "app").unwrap()]
        .id
        .clone();
    version.store(5, Ordering::SeqCst);
    *trace.lose.lock() = Some((Kind::RdbRole, Action::Update(app_id.0)));
    assert!(
        !apply(&target, &desired, &state, &drivers, &opts)
            .await
            .unwrap()
            .is_success()
            && trace.lose.lock().is_none()
    );
    assert!(pg_app_login(stack, "private-login-5").await);
    let recovered = apply(&target, &desired, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(
        recovered.is_success() && recovered.applied.is_empty(),
        "{recovered:?}"
    );
    let mut pg = stack.connect_postgres_iam("shop").await;
    for sql in [
        "REVOKE reader FROM app",
        "ALTER ROLE app NOLOGIN",
        "CREATE EXTENSION aws_commons",
    ] {
        let r = pg.simple_query(sql).await;
        assert_eq!(r.error_sqlstate, None, "{sql} {:?}", r.error_message);
    }
    drop(pg);
    let drift = plan(&target, &desired, &state, &drivers, &po)
        .await
        .unwrap();
    assert!(
        drift
            .errors
            .iter()
            .any(|e| matches!(e, PlanError::ImmutableChange { .. }))
    );
    for field in ["memberOf", "login", "extensions"] {
        assert!(
            drift
                .changes
                .iter()
                .flat_map(|c| c.fields.iter())
                .any(|f| f.path.ends_with(field)),
            "{drift:?}"
        );
    }
    let expanded = graph(&SPEC.replace("[\"vector\"]", "[\"vector\",\"aws_commons\",\"aws_sqs\"]"));
    let fixed = apply(&target, &expanded, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(fixed.is_success() && fixed.applied.len() == 2, "{fixed:?}");
    assert_no_catalog_secrets(&serde_json::to_vec(&state.load(&target).await.unwrap()).unwrap());
    assert!(
        trace
            .requests
            .lock()
            .iter()
            .all(|(c, _)| !matches!(c.action, Action::Delete(_)))
    );
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await
            .unwrap()
            .is_success()
    );
    assert!(
        trace
            .requests
            .lock()
            .iter()
            .all(|(c, _)| c.kind != Kind::RdbDatabase || !matches!(c.action, Action::Delete(_)))
    );
    drop(stack.connect_postgres_iam("shop").await);

    let disposable = graph(
        &SPEC
            .split("[rdb.shop.roles")
            .next()
            .unwrap()
            .replace("[rdb.shop]", "[rdb.scratch]\ndeletionPolicy=\"delete\""),
    );
    let created = apply(&target, &disposable, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(created.is_success(), "{created:?}");
    let old = created.applied[0].id.clone().unwrap();
    *trace.lose.lock() = Some((Kind::RdbDatabase, Action::Delete(old.0.clone())));
    let lost = apply(&target, &empty, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(
        !lost.is_success() && trace.lose.lock().is_none(),
        "{lost:?}"
    );
    let journal = state.load(&target).await.unwrap();
    let pending = journal.pending().values().next().unwrap();
    assert_eq!(pending.desired["publication"]["revision"], 1);
    let (mut create, body) = trace
        .requests
        .lock()
        .iter()
        .find(|(c, _)| c.name == "scratch" && c.action == Action::Create)
        .unwrap()
        .clone();
    create.lease = state
        .acquire_lease(&target, "recreate", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    create.operation_id = "cd".repeat(32);
    let replacement = api
        .stack_resource(
            &create,
            Request::post("/Execute")
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .unwrap(),
        )
        .await
        .unwrap();
    let new: serde_json::Value = serde_json::from_slice(&replacement.body).unwrap();
    assert_ne!(new["incarnation"], old.0);
    state.release_lease(&target, &create.lease).await.unwrap();
    let (restarted, fresh) = (registry(), DriverSet::standard(api.clone()));
    assert!(matches!(
        plan(&target, &empty, &restarted, &fresh, &po).await,
        Err(EngineError::ApplyRequired(_))
    ));
    let done = apply(&target, &empty, &restarted, &fresh, &opts)
        .await
        .unwrap();
    assert!(done.is_success() && done.resumed_pending == 1, "{done:?}");
    assert!(restarted.load(&target).await.unwrap().pending().is_empty());
    let check = plan(&target, &disposable, &restarted, &fresh, &po)
        .await
        .unwrap();
    assert!(check.errors.iter().any(|e| matches!(e, PlanError::NotOwned { existing_id, .. } if new["incarnation"] == existing_id.0)));
    let deletes: Vec<_> = trace
        .requests
        .lock()
        .iter()
        .filter(|(c, _)| c.name == "scratch" && matches!(c.action, Action::Delete(_)))
        .cloned()
        .collect();
    assert_eq!(deletes.len(), 2);
    assert_eq!(deletes[0].0.operation_id, pending.operation_id.0);
    assert_eq!(deletes[1].0.operation_id, pending.operation_id.0);
    assert_eq!(
        deletes[0].0.intent_digest().unwrap(),
        deletes[1].0.intent_digest().unwrap()
    );
    assert_ne!(
        deletes[0].0.lease.acquisition_id(),
        deletes[1].0.lease.acquisition_id()
    );
    let logs = capture.snapshot();
    assert!(logs.contains("sending signed public API request"));
    assert_no_catalog_secrets(logs.as_bytes());
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
}
