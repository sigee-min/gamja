use super::*;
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
fn clean(bytes: &[u8]) {
    let s = String::from_utf8_lossy(bytes);
    for forbidden in ["private-login", "catalog-admin", "SCRAM-SHA-256"] {
        assert!(!s.contains(forbidden));
    }
}

#[derive(Default)]
struct Trace {
    requests: Mutex<Vec<(MutationContext, Bytes)>>,
    rotate_on_update: std::sync::atomic::AtomicBool,
    lose: Mutex<Option<(Kind, Action)>>,
}

pub(super) async fn lifecycle(
    stack: &LiveRdbStack,
    app: Arc<RdsDataApiApp>,
    version: Arc<AtomicUsize>,
) {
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
    let log = trace.clone();
    let secret = version.clone();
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
            let vault = vault.clone();
            let app = app.clone();
            let log = log.clone();
            let secret = secret.clone();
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
                clean(&body);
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
    let state = registry();
    let target = StackTarget::new("root", "shop", "main");
    let drivers = DriverSet::standard(api.clone());
    let desired = graph(SPEC);
    let empty = ResourceGraph::new(vec![]).unwrap();
    let opts = ApplyOptions::default();
    let po = PlanOptions::default();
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
    let (deny_ak,deny_sk)=mint_akia_key(&authority,"denied",r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"rds-data:*","Resource":"*"}]}"#).await;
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
    clean(&serde_json::to_vec(&first).unwrap());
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
    assert!(!lost.is_success());
    assert!(trace.lose.lock().is_none(), "{lost:?}");
    let report = apply(
        &target,
        &desired,
        &registry(),
        &DriverSet::standard(api.clone()),
        &opts,
    )
    .await
    .unwrap();
    assert!(report.is_success(), "{report:?}");
    assert_eq!(report.resumed_pending, 1);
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
    assert!(login("private-login-2").await);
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
    let stale = apply(&target, &desired, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(!stale.is_success());
    assert!(login("private-login-2").await);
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
    clean(&serde_json::to_vec(&rotation).unwrap());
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
    assert!(!login("private-login-2").await);
    assert!(login("private-login-4").await);
    let app_addr = ResourceAddr::rdb_role("shop", "app").unwrap();
    let app_id = state.load(&target).await.unwrap().inventory()[&app_addr]
        .id
        .clone();
    version.store(5, Ordering::SeqCst);
    *trace.lose.lock() = Some((Kind::RdbRole, Action::Update(app_id.0)));
    let interrupted = apply(&target, &desired, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(!interrupted.is_success() && trace.lose.lock().is_none());
    assert!(login("private-login-5").await);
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
    let record = state.load(&target).await.unwrap();
    clean(&serde_json::to_vec(&record).unwrap());
    assert!(
        trace
            .requests
            .lock()
            .iter()
            .all(|(c, _)| !(matches!(c.action, Action::Delete(_))))
    );
    let retained = apply(&target, &empty, &state, &drivers, &opts)
        .await
        .unwrap();
    assert!(retained.is_success(), "{retained:?}");
    assert!(
        trace
            .requests
            .lock()
            .iter()
            .all(|(c, _)| c.kind != Kind::RdbDatabase || !matches!(c.action, Action::Delete(_)))
    );
    drop(stack.connect_postgres_iam("shop").await);
    // Lose the terminal drop reply. A new client must replay the exact
    // journaled intent even after the service has reused the name.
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
    let restarted = registry();
    let fresh = DriverSet::standard(api.clone());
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
    assert!(check.errors.iter().any(
        |e| matches!(e,PlanError::NotOwned{existing_id,..} if new["incarnation"]==existing_id.0)
    ));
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
    clean(logs.as_bytes());
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
}
