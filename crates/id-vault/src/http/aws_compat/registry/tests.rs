use super::*;
use crate::{
    crypto::StaticAutoUnseal,
    tests::{k4::K4TableCluster, open_test_vault},
};
use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput},
    sigv4::{SigV4Request, SigV4Signer, SigV4Verifier, sign_request},
    static_key::CreateStaticKeyRequest,
};
use contracts::{
    public_api::STACK_PATH, stack_rpc::Request, table::platform_specs::stack_registry_spec,
};
use gateway_kit::http::{HttpServerConfig, serve_api_http, test_support::ClusterTestPki};
use http_body_util::BodyExt;
use model::time::now_secs;
use pki::PeerRole;
use stack::engine::{StackStatePort, StateError};
use stack_client::{StackRegistryClient, conformance};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig,
    ext_rpc::stack::{Extension, Handler},
    http_client::{HttpClient, HttpClientConfig},
    public_client::{
        PublicClient,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
    start_multiplex_tls,
};

const REGION: &str = "us-east-1";
const TENANT: &str = "suite";

#[derive(Clone)]
struct Key(Credentials);
#[async_trait::async_trait]
impl CredentialProvider for Key {
    async fn credentials(&self) -> std::result::Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

impl Key {
    async fn new(
        svc: &IdVaultService,
        ns: &str,
        name: &str,
        statements: serde_json::Value,
    ) -> Result<Self> {
        let key = svc
            .authority
            .create_static_key_as_root(CreateStaticKeyRequest {
                name: name.into(),
                namespace: Some(ns.into()),
                role_arn: Some(Arn::iam_role(ns, "StackRole").to_gamja_arn()),
                policy_json: Some(
                    serde_json::json!({"Version":"2012-10-17","Statement":statements}).to_string(),
                ),
                ..Default::default()
            })
            .await?;
        Ok(Self(Credentials {
            access_key_id: key.access_key,
            secret_access_key: key.secret_access_key,
            session_token: None,
            expires_at: None,
        }))
    }
    fn signed(&self, req: &Call<Registry>, service: &str, now: u64) -> http::Request<Bytes> {
        let mut request = http::Request::post(STACK_PATH)
            .header("host", "edge.test")
            .body(stack_rpc::encode(req).unwrap().into())
            .unwrap();
        sign_request(&mut request, &self.0, REGION, service, now).unwrap();
        request
    }
    fn client(&self, endpoint: &str) -> StackRegistryClient {
        let http = PublicClient::new(
            endpoint,
            REGION,
            Arc::new(self.clone()),
            Arc::new(SigV4Signer),
            HttpClient::new(HttpClientConfig::default()).unwrap(),
        )
        .unwrap();
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast())
            .finish()
            .unwrap();
        StackRegistryClient::public(Arc::new(http), gz)
    }
}

fn target(stack: &str) -> StackTarget {
    StackTarget::new(TENANT, stack, "main")
}
fn acquire(destroy: bool) -> Call<Registry> {
    Request {
        target: target("secure"),
        op: Operation::AcquireLease {
            intent: contracts::stack_rpc::LeaseIntent::Apply,
            holder: "owner".into(),
            manager: "cli".into(),
            ttl_ms: MAX_LEASE_TTL_MS,
            takeover: false,
            destroy,
        },
    }
}
fn allow(action: &str, resource: &str) -> serde_json::Value {
    serde_json::json!({"Effect":"Allow","Action":action,"Resource":resource})
}
async fn send(svc: &IdVaultService, request: http::Request<Bytes>, expected: StatusCode) -> Bytes {
    let (parts, body) = request.into_parts();
    let reply = svc
        .handle_raw(&parts.method, parts.uri.path(), &parts.headers, body, None)
        .await;
    let status = reply.status();
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
    bytes
}

fn example_key() -> Key {
    Key(Credentials {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: contracts::SecretString::new("secret"),
        session_token: None,
        expires_at: None,
    })
}

#[tokio::test]
async fn lost_exchange_rechecks_the_lease_but_never_replays_release() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let client = example_key().client(&endpoint);
    let lease = stack_rpc::Lease {
        token: "token".into(),
        holder: "owner".into(),
        expires_at_ms: 123,
    };
    let server = tokio::spawn(async move {
        // Lose the response after receiving the complete POST. A fresh check
        // must honor the current fence even if the original check succeeded.
        for attempt in 0..3 {
            let (socket, _) = streaming::net::accept_resilient(&listener).await;
            let service = hyper::service::service_fn(
                move |req: http::Request<hyper::body::Incoming>| async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let call: Call<Registry> = stack_rpc::decode(&body).unwrap();
                    if attempt == 0 {
                        assert!(matches!(call.op, Operation::ReleaseLease { .. }));
                    } else {
                        assert!(matches!(call.op, Operation::CheckLease { .. }));
                    }
                    if attempt < 2 {
                        return Err(std::io::Error::other("drop response"));
                    }
                    Ok(response(Err(StateError::LeaseLost {
                        holder: "owner".into(),
                    }))
                    .unwrap())
                },
            );
            let result = transport::http_server::hardened_http1_builder()
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
                .await;
            assert_eq!(result.is_err(), attempt < 2);
        }
    });
    let t = target("secure");
    assert!(matches!(
        client.release_lease(&t, &lease).await,
        Err(StateError::Storage(_))
    ));
    assert_eq!(
        client.check_lease(&t, &lease).await,
        Err(StateError::LeaseLost {
            holder: lease.holder
        })
    );
    server.await.unwrap();
}

#[test]
fn exact_skew_boundaries() {
    let key = example_key();
    let now = 1_800_000_000;
    let service = ServiceId::Stack.sigv4_name();
    let request = key.signed(&acquire(false), service, now);
    let verifier = SigV4Verifier::new(REGION, &[service], 300);
    for (at, ok) in [
        (now - 301, false),
        (now - 300, true),
        (now, true),
        (now + 300, true),
        (now + 301, false),
    ] {
        let input = SigV4Request {
            method: "POST",
            path: STACK_PATH,
            query: "",
            headers: request.headers(),
            body: request.body(),
        };
        assert_eq!(verifier.verify_at("secret", input, at).is_ok(), ok);
    }
}

#[tokio::test]
async fn every_typed_error_round_trips_with_its_status() {
    use StackError::*;
    let errors: [(StateError, u16); 10] = [
        (
            ManagedElsewhere {
                manager: "cli".into(),
            },
            409,
        ),
        (
            OwnedByOther {
                stack: "s".into(),
                target: "main".into(),
            },
            409,
        ),
        (NotEmpty, 409),
        (SpecTooLarge { bytes: 2, limit: 1 }, 413),
        (
            StackBusy {
                holder: "h".into(),
                expires_at_ms: 9,
            },
            409,
        ),
        (LeaseLost { holder: "h".into() }, 409),
        (
            GenerationConflict {
                expected: 1,
                actual: 2,
            },
            409,
        ),
        (PendingNotEmpty(1), 409),
        (
            PhysicalOwnershipConflict {
                addr: conformance::addr(1),
                other: conformance::addr(2),
                id: "id".into(),
            },
            409,
        ),
        (Storage("unavailable".into()), 500),
    ];
    for (error, status) in errors {
        let reply = response(Err(error.clone())).unwrap();
        assert_eq!(reply.status().as_u16(), status);
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        let decoded: Reply<Registry> = stack_rpc::decode(&bytes).unwrap();
        assert_eq!(decoded.unwrap_err(), error);
    }
}

struct Routed {
    cluster: K4TableCluster,
    id: contracts::table::TableId,
    calls: JournalCalls,
}
impl Handler for Routed {
    type Api = Registry;
    fn handle(&self, req: Call<Registry>) -> Reply<Registry> {
        if let Operation::Journal { entries, .. } = &req.op {
            self.calls.lock().push(entries.len());
        }
        let shard = self.cluster.shard_for_pk(&req.target.account);
        gamja_agent::TestRegistry(
            Arc::new(self.cluster.primary_engines[shard].clone()),
            self.id,
        )
        .handle(req)
    }
}

fn namespace(svc: &IdVaultService, name: &str) -> Result<()> {
    svc.authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: name.into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    svc.authority.authz_store().upsert_role(&ActorAuthority::root(),auth::authz::UpsertRoleInput{
        namespace:name.into(), name:"StackRole".into(), description:None,
        trust_policy_json:serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"https://id.gamja.test"},"Action":"sts:AssumeRoleWithWebIdentity"}]}).to_string(),
        attached_policies:vec![],
        inline_policy_json:Some(serde_json::json!({"Version":"2012-10-17","Statement":[allow(actions::ALL,"*")]}).to_string()),
        permission_boundary:None,max_session_secs:3600,allow_console_admin:false,enabled:true,
    })?;
    svc.authority.sync_authz_epoch()?;
    Ok(())
}

type JournalCalls = Arc<parking_lot::Mutex<Vec<usize>>>;

fn start_agent(
    cluster: K4TableCluster,
    id: contracts::table::TableId,
    calls: JournalCalls,
) -> Result<(transport::ServerHandle, AgentPool)> {
    let ext = Extension(Arc::new(Routed { cluster, id, calls }));
    let services = MultiplexServices::builder().with_extension(&ext)?.build();
    let pki = ClusterTestPki::new();
    let (cert, key) = pki.leaf(PeerRole::Agent, "agent");
    let ca = pki.ca_pem().as_bytes();
    let server = start_multiplex_tls(
        ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into()),
        services,
        cert.as_bytes(),
        key.as_bytes(),
        ca,
    )?;
    let pool = |role| -> Result<AgentPool> {
        let (cert, key) = pki.leaf(role, "client");
        AgentPool::direct(
            AgentEndpoint::direct(server.address()),
            AgentPoolConfig::mtls(ca, cert.as_bytes(), key.as_bytes())?,
        )
    };
    let vault = pool(PeerRole::IdVault)?;
    assert!(transport::ext_rpc::stack::call::<Registry>(&vault, &acquire(false)).is_err());
    assert!(delegated_call::<Registry>(&pool(PeerRole::CliAdmin)?, &acquire(false)).is_err());
    Ok((server, vault))
}

async fn with_registry(
    ns: &str,
    run: impl AsyncFnOnce(Arc<IdVaultService>, String, Key, JournalCalls) -> Result<()>,
) -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([45; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    namespace(&h.svc, ns)?;
    let spec = stack_registry_spec();
    let id = h.platform_tables.ensure_table(&spec)?;
    let cluster = K4TableCluster::new("stack-http")?;
    assert!(cluster.shard_count() >= 4);
    for engine in &cluster.primary_engines {
        engine.create_table(&spec.to_table_schema(id, model::time::now_ms())?)?;
    }
    let calls = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (server, vault) = start_agent(cluster, id, calls.clone())?;
    let svc = h.svc.clone().with_stack_pool(vault);
    let full = Key::new(
        &svc,
        ns,
        "all",
        serde_json::json!([allow(actions::ALL, "*")]),
    )
    .await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let http_svc = svc.clone();
    let http = tokio::spawn(serve_api_http(
        listener,
        None,
        HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_millis(200)),
        stopping,
        move |request, peer| {
            crate::http::handle_hyper_request(
                http_svc.clone(),
                request,
                peer.map(|addr| addr.ip()),
                None,
            )
        },
    ));
    let result = Box::pin(run(svc, endpoint, full, calls)).await;
    stop.send(true).expect("stop HTTP listener");
    http.await.unwrap()?;
    server.shutdown()?;
    result
}

const RECOVERY_ROOT: &str = "STACK_HTTP_RECOVERY_ROOT";

async fn recovery_fixture(
    root: Option<&std::path::Path>,
    promote: bool,
) -> Result<(
    Arc<IdVaultService>,
    transport::ServerHandle,
    Option<tempfile::TempDir>,
)> {
    let mut cluster = K4TableCluster::open_at("stack-http", root, promote)?;
    assert_eq!(cluster.shard_count(), 4);
    let dir = cluster._owned_dir.take();
    // Keep the vault (including replay tokens and tenant keys) on a separate
    // replicated shard from the registry header. Rebuild both on each open.
    let vault_shard = (cluster.shard_for_pk(TENANT) + 1) % cluster.shard_count();
    let h = crate::tests::test_vault_on_engine(
        None,
        Arc::new(cluster.primary_engines[vault_shard].clone()),
        Arc::new(StaticAutoUnseal::from_bytes([45; 32])),
        None,
        |_| {},
    )
    .await?;
    h.svc.bootstrap_auto_unseal()?;
    let spec = stack_registry_spec();
    let id = h.platform_tables.ensure_table(&spec)?;
    if root.is_none() {
        namespace(&h.svc, TENANT)?;
        let schema = h.engine.get_table_schema(id)?;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            if shard != vault_shard {
                engine.create_table(&schema)?;
            }
        }
    }
    let (server, pool) = start_agent(cluster, id, JournalCalls::default())?;
    let svc = h.svc.clone().with_stack_pool(pool);
    Ok((svc, server, dir))
}

// Only signed POSTs cross the process boundary. Keep the signing secret in the parent.
#[derive(Serialize, serde::Deserialize)]
struct SignedPost {
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl SignedPost {
    fn capture(req: &http::Request<Bytes>) -> Self {
        Self {
            headers: req
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                .collect(),
            body: req.body().to_vec(),
        }
    }

    fn request(self) -> http::Request<Bytes> {
        let mut req = http::Request::post(STACK_PATH);
        for (k, v) in self.headers {
            req = req.header(k, v);
        }
        req.body(self.body.into()).unwrap()
    }
}

async fn check_recovery(svc: &IdVaultService) -> Result<()> {
    let [replay, stale, swapped, live]: [SignedPost; 4] =
        serde_json::from_reader(std::io::stdin()).unwrap();
    send(svc, replay.request(), StatusCode::FORBIDDEN).await;
    send(svc, swapped.request(), StatusCode::FORBIDDEN).await;
    let body = send(svc, stale.request(), StatusCode::CONFLICT).await;
    assert!(matches!(
        stack_rpc::decode::<Reply<Registry>>(&body)?,
        Err(StackError::LeaseLost { .. })
    ));
    // A successful renewal at the same signing time also rules out skew and IAM denial.
    let body = send(svc, live.request(), StatusCode::OK).await;
    assert!(matches!(
        stack_rpc::decode::<Reply<Registry>>(&body)?,
        Ok(Response::Lease(_))
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_registry_restart_and_follower_promotion() -> Result<()> {
    use std::process::{Command, Stdio};
    let root = std::env::var_os(RECOVERY_ROOT).map(std::path::PathBuf::from);
    let promote = std::env::var_os("STACK_HTTP_PROMOTE").is_some();
    let (svc, server, dir) = recovery_fixture(root.as_deref(), promote).await?;
    if let Some(root) = root {
        check_recovery(&svc).await?;
        server.shutdown()?;
        let phase = if promote { "promoted" } else { "restarted" };
        return model::fs::atomic_write(&root.join(phase), b"ok", Some(0o600));
    }
    let service = ServiceId::Stack.sigv4_name();
    let key = Key::new(
        &svc,
        TENANT,
        "all",
        serde_json::json!([allow(actions::ALL, "*")]),
    )
    .await?;
    let signed_at = now_secs();
    let sign = |req| key.signed(&req, service, signed_at);
    let acquire_signed = async |request| {
        let body = send(&svc, request, StatusCode::OK).await;
        let Ok(Response::Lease(lease)) = stack_rpc::decode::<Reply<Registry>>(&body).unwrap()
        else {
            panic!("expected a lease")
        };
        lease
    };
    let stale = acquire_signed(sign(acquire(false))).await;
    send(
        &svc,
        sign(Request {
            target: target("secure"),
            op: Operation::ReleaseLease {
                lease: stale.clone(),
            },
        }),
        StatusCode::OK,
    )
    .await;
    // Reuse the holder name to prove the token itself is fenced.
    let signed = sign(acquire(true));
    let live = acquire_signed(signed.clone()).await;
    assert_ne!(live.acquisition_id(), stale.acquisition_id());
    let mut swapped = live.clone();
    swapped.token = live
        .token
        .replace(live.sealed_token()?, stale.sealed_token()?);
    drop(svc);
    server.shutdown()?;

    let dir = dir.unwrap();
    let module = module_path!().split_once("::").unwrap().1;
    for phase in ["restarted", "promoted"] {
        let mut command = Command::new(std::env::current_exe()?);
        if phase == "promoted" {
            command.env("STACK_HTTP_PROMOTE", "1");
        }
        let mut child = command
            .arg("--exact")
            .arg(format!(
                "{module}::signed_registry_restart_and_follower_promotion"
            ))
            .env(RECOVERY_ROOT, dir.path())
            .stdin(Stdio::piped())
            .spawn()?;
        // Vary the renewal body across phases so replay protection cannot mask the fence.
        let renew = |lease: &stack_rpc::Lease| {
            SignedPost::capture(&sign(Request {
                target: target("secure"),
                op: Operation::RenewLease {
                    lease: lease.clone(),
                    ttl_ms: MAX_LEASE_TTL_MS - u64::from(phase == "promoted"),
                },
            }))
        };
        serde_json::to_writer(
            child.stdin.take().unwrap(),
            &[
                SignedPost::capture(&signed),
                renew(&stale),
                renew(&swapped),
                renew(&live),
            ],
        )
        .unwrap();
        assert!(child.wait()?.success(), "failed phase {phase}");
        assert!(
            model::time::now_ms() < stale.expires_at_ms,
            "stale lease expired during recovery"
        );
        assert!(now_secs().abs_diff(signed_at) <= 300);
        assert!(dir.path().join(phase).is_file(), "child test did not run");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_registry_boundary() -> Result<()> {
    with_registry(TENANT, check_boundary).await
}

async fn check_boundary(
    svc: Arc<IdVaultService>,
    endpoint: String,
    full: Key,
    calls: JournalCalls,
) -> Result<()> {
    let arn = Arn::stack(REGION, TENANT, "secure", None).to_gamja_arn();
    let read = Key::new(
        &svc,
        TENANT,
        "read",
        serde_json::json!([
            allow(actions::GET_STACK, &arn),
            allow(actions::LIST_STACKS, "*")
        ]),
    )
    .await?;
    let apply = Key::new(
        &svc,
        TENANT,
        "apply",
        serde_json::json!([allow(actions::APPLY_STACK, &arn)]),
    )
    .await?;
    let service = ServiceId::Stack.sigv4_name();
    let now = now_secs();
    let req = acquire(false);
    let deny = StatusCode::FORBIDDEN;
    for invalid in [
        full.signed(&req, "kms", now),
        full.signed(&req, service, now - 301),
        read.signed(&req, service, now),
        apply.signed(&acquire(true), service, now),
    ] {
        send(&svc, invalid, deny).await;
    }
    let mut bad = full.signed(&req, service, now);
    *bad.body_mut() = stack_rpc::encode(&acquire(true))?.into();
    send(&svc, bad, deny).await;
    let mut bad_key = full.clone();
    bad_key.0.secret_access_key = contracts::SecretString::new("wrong");
    send(&svc, bad_key.signed(&req, service, now), deny).await;
    let mut unsigned = full.signed(&req, service, now);
    unsigned.headers_mut().remove(http::header::AUTHORIZATION);
    send(&svc, unsigned, deny).await;
    let mut foreign = acquire(false);
    foreign.target.account = "other".into();
    send(&svc, full.signed(&foreign, service, now), deny).await;
    let mut excessive = acquire(false);
    let Operation::AcquireLease { ttl_ms, .. } = &mut excessive.op else {
        unreachable!()
    };
    *ttl_ms += 1;
    send(
        &svc,
        apply.signed(&excessive, service, now),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let signed = apply.signed(&req, service, now);
    let body = send(&svc, signed.clone(), StatusCode::OK).await;
    send(&svc, signed, deny).await;
    let Ok(Response::Lease(lease)) = stack_rpc::decode::<Reply<Registry>>(&body)? else {
        panic!("lease")
    };
    let first = lease.clone();
    let renew = |ttl_ms| Request {
        target: target("secure"),
        op: Operation::RenewLease {
            lease: lease.clone(),
            ttl_ms,
        },
    };
    send(
        &svc,
        apply.signed(&renew(MAX_LEASE_TTL_MS + 1), service, now),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let body = send(
        &svc,
        apply.signed(&renew(MAX_LEASE_TTL_MS), service, now),
        StatusCode::OK,
    )
    .await;
    let Ok(Response::Lease(lease)) = stack_rpc::decode::<Reply<Registry>>(&body)? else {
        panic!("renewed lease")
    };
    assert_eq!(lease.acquisition_id(), first.acquisition_id());
    assert!(lease.token != first.token);
    let swapped = lease
        .token
        .replace(lease.sealed_token()?, first.sealed_token()?);
    for invalid in [
        stack_rpc::Lease {
            token: swapped,
            ..lease.clone()
        },
        stack_rpc::Lease {
            token: lease.sealed_token()?.to_owned(),
            ..lease.clone()
        },
        stack_rpc::Lease {
            expires_at_ms: lease.expires_at_ms + 1,
            ..lease.clone()
        },
    ] {
        let check = Request {
            target: target("secure"),
            op: Operation::CheckLease { lease: invalid },
        };
        send(&svc, apply.signed(&check, service, now), deny).await;
    }
    for op in [
        Operation::Journal {
            lease: lease.clone(),
            entries: vec![conformance::publish(0, "id")],
        },
        Operation::Commit {
            lease: lease.clone(),
            generation: 1,
            spec_digest: "spec".into(),
            spec_toml_gz: vec![],
        },
    ] {
        let mut r = Request {
            target: target("secure"),
            op,
        };
        send(&svc, full.signed(&r, service, now), deny).await;
        r.target = target("other");
        send(&svc, apply.signed(&r, service, now), deny).await;
    }
    let client = full.client(&endpoint);
    conformance::lifecycle(&client).await.unwrap();
    let reader = read.client(&endpoint);
    reader.get(&target("secure")).await.unwrap();
    assert!(reader.get(&target("a")).await.is_err());
    let (items, _) = reader.list(TENANT, String::new(), None).await.unwrap();
    assert_eq!(
        items
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["secure/main"]
    );
    apply
        .client(&endpoint)
        .release_lease(&target("secure"), &lease)
        .await
        .unwrap();
    for n in [24, 25, 48, 49] {
        let ns = format!("packing-{n}");
        namespace(&svc, &ns)?;
        let key = Key::new(
            &svc,
            &ns,
            &ns,
            serde_json::json!([allow(actions::ALL, "*")]),
        )
        .await?;
        conformance::packing_case(
            &key.client(&endpoint),
            || std::mem::take(&mut *calls.lock()),
            n,
        )
        .await
        .unwrap();
    }
    Ok(())
}

mod scale {
    use super::*;
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    // Small fixed per-wave concurrency across 4 independent 25-graph waves
    // (24 concurrent graphs total) so graphs overlap disk-sync waits and avoid
    // serializing all 100 graphs on one vault idp_tokens write lock or wave
    // straggler barriers, without starving the heavy profile's other soak tests.
    const WORKERS_PER_WAVE: usize = 6;
    const WAVE_GRAPHS: usize = 25;

    // Sparse image capacity for one 25-graph wave's replay tokens and tables.
    const SCALE_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

    struct ScaleRouted {
        engine: Arc<table::engine::TableEngine>,
        tables: parking_lot::RwLock<HashMap<String, contracts::table::TableId>>,
    }

    impl Handler for ScaleRouted {
        type Api = Registry;
        fn handle(&self, req: Call<Registry>) -> Reply<Registry> {
            let id = *self
                .tables
                .read()
                .get(&req.target.account)
                .unwrap_or_else(|| panic!("missing scale registry for {}", req.target.account));
            gamja_agent::TestRegistry(
                Arc::clone(&self.engine) as Arc<dyn contracts::table::TablePort>,
                id,
            )
            .handle(req)
        }
    }

    struct ScalePki {
        ca: Vec<u8>,
        agent_cert: Vec<u8>,
        agent_key: Vec<u8>,
        vault_cert: Vec<u8>,
        vault_key: Vec<u8>,
        cli_cert: Vec<u8>,
        cli_key: Vec<u8>,
    }

    impl ScalePki {
        fn new() -> Self {
            let pki = ClusterTestPki::new();
            let (agent_cert, agent_key) = pki.leaf_bytes(PeerRole::Agent, "agent");
            let (vault_cert, vault_key) = pki.leaf_bytes(PeerRole::IdVault, "client");
            let (cli_cert, cli_key) = pki.leaf_bytes(PeerRole::CliAdmin, "client");
            Self {
                ca: pki.ca_pem().as_bytes().to_vec(),
                agent_cert,
                agent_key,
                vault_cert,
                vault_key,
                cli_cert,
                cli_key,
            }
        }

        fn vault_pool(&self, addr: std::net::SocketAddr) -> Result<AgentPool> {
            AgentPool::direct(
                AgentEndpoint::direct(addr),
                AgentPoolConfig::mtls(&self.ca, &self.vault_cert, &self.vault_key)?,
            )
        }

        fn cli_pool(&self, addr: std::net::SocketAddr) -> Result<AgentPool> {
            AgentPool::direct(
                AgentEndpoint::direct(addr),
                AgentPoolConfig::mtls(&self.ca, &self.cli_cert, &self.cli_key)?,
            )
        }
    }

    fn open_scale_engine(
        name: &str,
    ) -> Result<(tempfile::TempDir, Arc<table::engine::TableEngine>)> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join(name);
        let group = volume::device::Group::create_image(&img, SCALE_IMAGE_BYTES)?;
        let vol = Arc::new(volume::Store::new(
            group,
            volume::Limits::for_memory_budget(64 * 1024 * 1024)?,
        )?);
        let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
            vol.block_container(),
            Some(Arc::clone(&vol)),
        )?);
        Ok((dir, Arc::new(table::engine::TableEngine::new(vol, slab))))
    }

    async fn run_wave(seeds: std::ops::Range<usize>, pki: &Arc<ScalePki>) -> Result<()> {
        let (vault_dir, vault_engine) =
            tokio::task::spawn_blocking(|| open_scale_engine("vault.img"))
                .await
                .unwrap()?;
        let h = crate::tests::test_vault_on_engine(
            Some(vault_dir),
            vault_engine,
            Arc::new(StaticAutoUnseal::from_bytes([45; 32])),
            None,
            |_| {},
        )
        .await?;
        let spec = stack_registry_spec();
        let base_id = h.platform_tables.ensure_table(&spec)?;
        let svc_setup = Arc::clone(&h.svc);
        let pki_setup = Arc::clone(pki);
        let (_registry_dir, routed, server, vault) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                svc_setup.bootstrap_auto_unseal()?;
                let (registry_dir, engine) = open_scale_engine("registry.img")?;
                let routed = Arc::new(ScaleRouted {
                    engine,
                    tables: parking_lot::RwLock::new(HashMap::new()),
                });
                let ext = Extension(Arc::clone(&routed));
                let services = MultiplexServices::builder().with_extension(&ext)?.build();
                let mut server_cfg = ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into());
                server_cfg.max_workers = WORKERS_PER_WAVE.max(8);
                let server = start_multiplex_tls(
                    server_cfg,
                    services,
                    &pki_setup.agent_cert,
                    &pki_setup.agent_key,
                    &pki_setup.ca,
                )?;
                let vault = pki_setup.vault_pool(server.address())?;
                assert!(
                    transport::ext_rpc::stack::call::<Registry>(&vault, &acquire(false)).is_err()
                );
                assert!(
                    delegated_call::<Registry>(
                        &pki_setup.cli_pool(server.address())?,
                        &acquire(false)
                    )
                    .is_err()
                );
                Ok((registry_dir, routed, server, vault))
            })
            .await
            .unwrap()?;

        let svc = h.svc.clone().with_stack_pool(vault);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let http_svc = svc.clone();
        let http = tokio::spawn(serve_api_http(
            listener,
            None,
            HttpServerConfig::api(
                WORKERS_PER_WAVE * 2,
                Duration::from_secs(5),
                Duration::from_millis(200),
            ),
            stopping,
            move |request, peer| {
                crate::http::handle_hyper_request(
                    http_svc.clone(),
                    request,
                    peer.map(|addr| addr.ip()),
                    None,
                )
            },
        ));

        let next_seed = Arc::new(AtomicUsize::new(seeds.start));
        let end_seed = seeds.end;
        let ns_lock = Arc::new(tokio::sync::Mutex::new(()));
        let workers = WORKERS_PER_WAVE.min(seeds.len().max(1));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..workers {
            let svc = Arc::clone(&svc);
            let routed = Arc::clone(&routed);
            let endpoint = endpoint.clone();
            let spec = spec.clone();
            let next_seed = Arc::clone(&next_seed);
            let ns_lock = Arc::clone(&ns_lock);
            tasks.spawn(async move {
                loop {
                    let seed = next_seed.fetch_add(1, Ordering::Relaxed);
                    if seed >= end_seed {
                        break;
                    }
                    let ns = format!("prop-{seed}");
                    let table_id =
                        contracts::table::TableId(base_id.0 + (seed - seeds.start) as u64);
                    let engine = Arc::clone(&routed.engine);
                    let spec_clone = spec.clone();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let mut schema =
                            spec_clone.to_table_schema(table_id, model::time::now_ms())?;
                        schema.name = format!("{}-{seed}", schema.name);
                        engine.create_table(&schema)
                    })
                    .await
                    .unwrap()?;
                    routed.tables.write().insert(ns.clone(), table_id);

                    let graph_res = async {
                        {
                            let _guard = ns_lock.lock().await;
                            let svc_ns = Arc::clone(&svc);
                            let ns_name = ns.clone();
                            tokio::task::spawn_blocking(move || namespace(&svc_ns, &ns_name))
                                .await
                                .unwrap()?;
                        }
                        let full = Key::new(
                            &svc,
                            &ns,
                            "all",
                            serde_json::json!([allow(actions::ALL, "*")]),
                        )
                        .await?;
                        let graph = full.client(&endpoint);
                        conformance::property::run_range(|| graph.clone(), seed..seed + 1)
                            .await
                            .unwrap_or_else(|e| panic!("HTTP graph {seed}: {e:?}"));
                        Ok::<(), Error>(())
                    }
                    .await;
                    routed.tables.write().remove(&ns);
                    graph_res?;
                }
                Ok::<(), Error>(())
            });
        }

        let mut first_err: Option<Error> = None;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => std::panic::resume_unwind(e.into_panic()),
            }
        }
        stop.send(true).expect("stop HTTP listener");
        http.await.unwrap()?;
        server.shutdown()?;
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    async fn check_graphs(count: usize) -> Result<()> {
        // Share immutable PKI across all graphs and run independent 25-graph
        // waves concurrently with bounded worker concurrency, giving every
        // graph its own fresh, empty registry table, namespace, and static key.
        let pki = Arc::new(ScalePki::new());
        let mut waves = tokio::task::JoinSet::new();
        let mut start = 0;
        while start < count {
            let end = (start + WAVE_GRAPHS).min(count);
            let pki = Arc::clone(&pki);
            waves.spawn(async move { run_wave(start..end, &pki).await });
            start = end;
        }
        let mut first_err: Option<Error> = None;
        while let Some(joined) = waves.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => std::panic::resume_unwind(e.into_panic()),
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn convergence() -> Result<()> {
        check_graphs(5).await
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "heavy: 100 independent transport graphs"]
    async fn convergence_100_graphs() -> Result<()> {
        check_graphs(100).await
    }
}
