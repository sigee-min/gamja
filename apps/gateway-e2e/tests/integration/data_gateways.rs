//! Signed operations through the ordinary gateway and agent constructors.
#![cfg(test)]

mod adopted;
mod kv;
mod notification;
use crate::cluster;
use gamja_agent::test_support::replicated_pair;
use replicated_pair::{K4ReplicatedAgentPair, k4_storage};

use contracts::{
    headers,
    stack_rpc::mutation::{Action, MutationContext},
    table::PlatformTableClient,
};
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gw_s3::{S3GatewayConfig, S3GatewayNode};
use gamja_gw_sqs::{SqsGatewayConfig, SqsGatewayNode};
use gamja_gw_table::{TableGatewayConfig, TableGatewayNode};
use gateway_kit::http::{ClusterTlsReloader, PeerRole};
use model::time::{Clock, now_ms};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

struct FixtureTime(AtomicU64);
impl Clock for FixtureTime {
    fn now_ms(&self) -> u64 {
        self.0.load(SeqCst)
    }
}
use parking_lot::Mutex;
use stack::{
    engine::*,
    lower::{MainTarget, lower},
    spec::{parse_toml, validate},
};
use stack_client::{DriverSet, StackRegistryClient};
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    http_client::{Bytes, HttpClient, HttpClientConfig},
    public_client::{
        PublicApiError, PublicClient, RequestSigner, ServiceId,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const REGION: &str = "us-east-1";
const SHOP: &str = r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[buckets.assets]
name = "shop-assets"
policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"$READ","Resource":["$OBJECT","ref:table.orders","ref:queue.jobs"]}]}'
[tables.orders]
name="shop-orders"
deletionPolicy = "delete"
partitionKey = { name = "pk", type = "S" }
stream = "newAndOldImages"
[queues.jobs]
name="shop-jobs"
deletionPolicy = "delete"
attributes = { VisibilityTimeout = "42" }
"#;

pub(crate) struct Caller(pub(crate) Credentials);
#[async_trait::async_trait]
impl CredentialProvider for Caller {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

struct RegistrySigner {
    gateway: Arc<FixtureTime>,
    storage: Arc<FixtureTime>,
}

impl RequestSigner for RegistrySigner {
    fn sign(
        &self,
        req: &mut http::Request<Bytes>,
        creds: &Credentials,
        region: &str,
        service: &str,
        seconds: u64,
    ) -> Result<(), PublicApiError> {
        use contracts::stack_rpc::{Call, Operation::AcquireLease};
        let call: Call<stack::registry::Registry> =
            contracts::stack_rpc::decode(req.body()).unwrap();
        // The agent issues leases on storage time, but ID Vault checks them
        // against wall time. Rebase at acquisition, before any fenced work.
        // Keep both clocks fixed during publication and the deadline probes.
        if matches!(call.op, AcquireLease { .. }) {
            let now = seconds * 1000;
            self.gateway.0.fetch_max(now, SeqCst);
            self.storage.0.fetch_max(now, SeqCst);
        }
        auth::sigv4::SigV4Signer.sign(req, creds, region, service, seconds)
    }
}

#[derive(Default)]
struct Log(
    Mutex<Vec<(String, Option<MutationContext>)>>,
    Mutex<Option<Arc<PublicClient>>>,
);
impl RequestSigner for Log {
    fn sign(
        &self,
        req: &mut http::Request<Bytes>,
        creds: &Credentials,
        region: &str,
        service: &str,
        seconds: u64,
    ) -> Result<(), PublicApiError> {
        let context = req
            .headers()
            .get(headers::STACK_MUTATION)
            .map(|raw| MutationContext::decode(raw.to_str().unwrap(), req.body()).unwrap());
        let op = req
            .headers()
            .get(headers::amz::TARGET)
            .map(|v| v.to_str().unwrap())
            .unwrap_or(req.method().as_str());
        if context.as_ref().is_some_and(|c| c.action == Action::Create) {
            let winner = self.1.lock().take();
            if let Some(client) = winner {
                let put = http::Request::put(req.uri().path())
                    .body(Bytes::new())
                    .unwrap();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(client.call(ServiceId::S3, put))
                })
                .unwrap();
            }
        }
        self.0.lock().push((op.into(), context));
        auth::sigv4::SigV4Signer.sign(req, creds, region, service, seconds)
    }
}

pub(crate) fn graph(text: &str) -> ResourceGraph {
    lower(
        &validate(&parse_toml(text).unwrap()).unwrap(),
        &MainTarget {
            region: REGION,
            account: "root",
        },
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_data_lifecycle() -> TestResult {
    Box::pin(exercise(None, None)).await
}

const CHILD: &str = "STACK_TEST_REPLICA_ROOT";
const LOST: i32 = 73;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_recovery_after_process_exit_and_promotion() -> TestResult {
    if let Some(root) = std::env::var_os(CHILD) {
        return Box::pin(exercise(Some((root.as_ref(), false)), None)).await;
    }
    let dir = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "data_gateways::signed_recovery_after_process_exit_and_promotion",
            "--nocapture",
        ])
        .env(CHILD, dir.path())
        .env("TMPDIR", dir.path())
        .status()?;
    assert_eq!(status.code(), Some(LOST));
    Box::pin(exercise(Some((dir.path(), true)), None)).await
}

fn sync_follower(pair: &K4ReplicatedAgentPair) -> model::Result<()> {
    let follower = pair.follower().microstore_router();
    let replicas = follower.shards();
    for shard in pair.primary().microstore_router().shards().iter() {
        let runtime = shard.runtime();
        let committed = runtime.quorum().unwrap().committed_order();
        runtime.read_fence()?;
        let replica = &replicas[runtime.shard_id() as usize];
        assert_eq!(replica.runtime().shard_id(), runtime.shard_id());
        assert!(replica.runtime().projected_order() >= committed);
    }
    Ok(())
}

enum Standalone {
    Adopted,
    Notification,
}

async fn exercise(
    restart: Option<(&std::path::Path, bool)>,
    standalone: Option<Standalone>,
) -> TestResult {
    // Simulate setup taking a full lease term even with fast sync.
    let start = now_ms() / 1000 * 1000 - DEFAULT_LEASE_TTL.as_secs() * 1000;
    let gateway = Arc::new(FixtureTime(AtomicU64::new(start)));
    let storage = Arc::new(FixtureTime(AtomicU64::new(start)));
    let dir = tempfile::tempdir()?;
    let (ctrl, ca_root, seed) = cluster::controller(&dir)?;
    let ca = ca_root.cert_pem().as_bytes();
    let serial = std::cell::Cell::new(300);
    let leaf = |role, name: &str| -> model::Result<_> {
        let path = dir.path().join(name);
        serial.set(serial.get() + 1);
        cluster::sign_and_write_leaf(&ca_root, &path, serial.get(), role, name)?;
        Ok(path)
    };
    let material = |role, name: &str| -> model::Result<_> {
        let dir = leaf(role, name)?;
        Ok((
            model::fs::read_bounded(&dir.join("tls.crt"), 65536)?,
            model::fs::read_bounded(&dir.join("tls.key"), 65536)?,
        ))
    };
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let pki = leaf(PeerRole::Agent, "agent-1")?;
    let mut cfg = replicated_pair::k4_agent_cfg(
        "agent-1",
        "rack-a",
        &dir.path().join("data"),
        bind,
        false,
        32,
    );
    cfg.security.tls_dir = None;
    cfg.cluster = Some(toml::from_str(&format!(
        "controller_seeds=[{seed:?}]
pki_dir={pki:?}"
    ))?);
    if standalone.is_some() {
        cfg.cluster = None;
        cfg.security.tls_dir = Some(pki.clone());
    }
    let mut single = None;
    let mut pair = None;
    let addr = if let Some((root, promoted)) = restart {
        pair.insert(K4ReplicatedAgentPair::start_with_runtime(
            root,
            "stack",
            91,
            if promoted { 2 } else { 1 },
            promoted,
            [1, 2],
            (&pki, storage.clone()),
        )?)
        .primary()
        .rpc_addr()
    } else {
        single
            .insert(gamja_agent::AgentNode::start_with_clock(
                cfg,
                storage.clone(),
            )?)
            .rpc_addr()
    };
    let (cert, key) = material(PeerRole::Controller, "ctrl-1")?;
    let controller = transport::DirectPeerPool::new_mtls(ca, &cert, &key)?;
    let platform = PlatformTableClient::from_unified(Arc::new(
        controller
            .table_client(addr, Duration::from_secs(30))?
            .with_platform(),
    ));
    use contracts::table::platform_specs::{
        auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec, shield_quarantine_spec,
    };
    platform.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        auth_sessions_spec(),
        shield_quarantine_spec(),
    ])?;
    let origin = "http://127.0.0.1:9000";
    let password = "Driver-Test-Admin-Password-1234!";
    let mut cfg = auth::Config::new(origin)?;
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password = Some(password.to_owned().into());
    let authority = auth::Authority::new(platform, cfg).await?;
    let admin = authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            password.to_owned().into(),
        )
        .await?;
    let mut s3 = S3GatewayConfig::default();
    let mut table = TableGatewayConfig::default();
    let mut sqs = SqsGatewayConfig::default();
    for (base, auth, role, name) in [
        (
            &mut s3.base,
            &mut s3.access.auth,
            PeerRole::GatewayS3,
            "gw-s3-1",
        ),
        (
            &mut table.base,
            &mut table.auth,
            PeerRole::GatewayTable,
            "gw-table-1",
        ),
        (
            &mut sqs.base,
            &mut sqs.auth,
            PeerRole::GatewaySqs,
            "gw-sqs-1",
        ),
    ] {
        base.bind = bind;
        base.metrics_bind = None;
        base.bootstrap = Some(transport::BootstrapSettings {
            agent_addr: Some(addr.to_string()),
            tls_dir: Some(leaf(role, name)?),
            ..Default::default()
        });
        auth.public_origin = origin.into();
        auth.allow_insecure_loopback = true;
    }
    let (dry_stop, dry_rx) = tokio::sync::watch::channel(false);
    let validation = if matches!(standalone, Some(Standalone::Notification)) {
        let (cert, key) = material(PeerRole::GatewayFunction, "gw-function-1")?;
        let tls = ClusterTlsReloader::new().install_material(&cert, &key, ca)?;
        let listener = tokio::net::TcpListener::bind(bind).await?;
        s3.function_endpoint = Some(format!("https://{}", listener.local_addr()?));
        let auth = authority.clone();
        Some(tokio::spawn(gateway_kit::http::serve_api_http(
            listener,
            Some(tls),
            gateway_kit::http::HttpServerConfig::api(
                8,
                Duration::from_secs(5),
                Duration::from_millis(200),
            ),
            dry_rx,
            move |req, _| notification::dry_run(auth.clone(), req),
        )))
    } else {
        None
    };
    let s3 = S3GatewayNode::start_with_clock(s3, gateway.clone()).await?;
    let table = TableGatewayNode::start_with_clock(table, gateway.clone()).await?;
    let sqs = SqsGatewayNode::start_with_clock(sqs, gateway.clone()).await?;
    let edge = EdgeUnderTest::start(
        EdgeRole::Data,
        {
            let (cert, key) = material(PeerRole::Edge, "edge-1")?;
            ClusterTlsReloader::new().install_material(&cert, &key, ca)?
        },
        |up| {
            up.gw_s3 = UpstreamTarget::new(s3.s3_addr().to_string(), "localhost");
            up.gw_table = UpstreamTarget::new(table.http_addr().to_string(), "localhost");
            up.gw_sqs = UpstreamTarget::new(sqs.http_addr().to_string(), "localhost");
        },
    )
    .await;
    let log = Arc::new(Log::default());
    use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
    let actor = ActorAuthority::root();
    let store = authority.authz_store();
    let promoted = matches!(restart, Some((_, true)));
    if promoted {
        assert!(store.get_namespace("root")?.unwrap().display_name.is_none());
    }
    let before = store.epoch_pair()?.0;
    let (namespace, epoch) = store.upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: promoted.then(|| "Promoted".into()),
            description: None,
            boundary_policy_json: None,
        },
    )?;
    assert_eq!(epoch, before + 1);
    assert_eq!(store.epoch_pair()?.0, epoch);
    assert_eq!(
        namespace.display_name.as_deref(),
        promoted.then_some("Promoted")
    );
    assert_eq!(store.get_namespace("root")?, Some(namespace));
    let edge_addr = edge.addr;
    let client = async |name: &str,
                        actions: &str|
           -> TestResult<(Arc<PublicClient>, Arc<Caller>)> {
        let key=authority.create_static_key(&admin.cookie,&admin.csrf_token,auth::static_key::CreateStaticKeyRequest{
            name:name.into(),description:"driver tests".into(),namespace:None,role_arn:None,
            policy_json:Some(serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":contracts::iam_actions::sts::ASSUME_ROLE,"Resource":"*"}]}).to_string()),
            expires_at:None,
        }).await?;
        let role = contracts::authz::Arn::iam_role("root", name).to_gamja_arn();
        assert!(store.get_role("root", name)?.is_none());
        let before = store.epoch_pair()?.0;
        let (created, epoch) = store.upsert_role(&actor,UpsertRoleInput{
            namespace:"root".into(),name:name.into(),description:None,
            trust_policy_json:serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":contracts::iam_actions::sts::ASSUME_ROLE}]}).to_string(),
            inline_policy_json:Some(serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":actions,"Resource":"*"}]}).to_string()),
            attached_policies:vec![],permission_boundary:None,max_session_secs:3600,allow_console_admin:false,enabled:true,
        })?;
        assert_eq!(epoch, before + 1);
        assert_eq!(store.epoch_pair()?.0, epoch);
        assert_eq!(store.get_role("root", name)?, Some(created));
        let session = authority.signing_session(&key.access_key).await?.unwrap();
        let sts = authority
            .assume_role_with_session(
                &key.access_key,
                &session,
                auth::sts::assume::AssumeRoleRequest {
                    role_arn: &role,
                    role_session_name: name,
                    duration_seconds: Some(900),
                    ..Default::default()
                },
            )
            .await?
            .credentials;
        let creds = Credentials {
            access_key_id: sts.access_key_id,
            secret_access_key: sts.secret_access_key,
            session_token: Some(sts.session_token.into()),
            expires_at: Some(sts.expiration),
        };
        let caller = Arc::new(Caller(creds));
        Ok((
            Arc::new(PublicClient::new(
                &format!("http://{edge_addr}"),
                REGION,
                caller.clone(),
                log.clone(),
                HttpClient::new(HttpClientConfig::default())?,
            )?),
            caller,
        ))
    };
    let (api, caller) = client(if promoted { "successor" } else { "driver" }, "*").await?;
    let drivers = DriverSet::standard(api.clone());
    let (cert, key) = material(PeerRole::IdVault, "vault-1")?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(addr),
        AgentPoolConfig::mtls(ca, &cert, &key)?,
    )?;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let spec = SHOP
        .replace("$READ", contracts::iam_actions::s3::GET_OBJECT)
        .replace(
            "$OBJECT",
            &contracts::authz::Arn::s3_object("shop-assets", "*").to_aws_arn(),
        );
    gzip.write_all(spec.as_bytes())?;
    let vault_tables = Arc::new(pool.pooled_platform_table());
    let ids = id_vault::tables::ensure_vault_tables(vault_tables.as_ref(), vault_tables.as_ref())?;
    let vault = id_vault::IdVaultService::new(
        id_vault::tables::VaultStore::new(vault_tables, ids),
        authority.clone(),
        Arc::new(id_vault::crypto::StaticAutoUnseal::from_bytes([42; 32])),
        Default::default(),
        None,
    )
    .with_stack_pool(pool);
    vault.bootstrap_auto_unseal()?;
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let registry = PublicClient::new(
        &format!("http://{}", listener.local_addr()?),
        REGION,
        caller.clone(),
        Arc::new(RegistrySigner {
            gateway: gateway.clone(),
            storage: storage.clone(),
        }),
        HttpClient::new(HttpClientConfig::default())?,
    )?;
    let (stop, rx) = tokio::sync::watch::channel(false);
    let http = tokio::spawn(gateway_kit::http::serve_api_http(
        listener,
        None,
        gateway_kit::http::HttpServerConfig::api(
            8,
            Duration::from_secs(5),
            Duration::from_millis(200),
        ),
        rx,
        move |request, peer| {
            id_vault::http::handle_hyper_request(
                vault.clone(),
                request,
                peer.map(|addr| addr.ip()),
                None,
            )
        },
    ));
    let state = StackRegistryClient::public(Arc::new(registry), gzip.finish()?);
    if restart.is_none() && standalone.is_none() {
        let (cert, key) = material(PeerRole::Edge, "edge-control")?;
        let tls = ClusterTlsReloader::new().install_material(&cert, &key, ca)?;
        let mut cfg = gamja_gw_kvstore::KvGatewayConfig {
            api_bind: bind,
            public_endpoint_host: "127.0.0.1".into(),
            public_endpoint_port: 6379,
            ..Default::default()
        };
        cfg.base.bind = bind;
        cfg.base.metrics_bind = None;
        cfg.base.bootstrap = Some(transport::BootstrapSettings {
            agent_addr: Some(addr.to_string()),
            tls_dir: Some(leaf(PeerRole::GatewayKvstore, "gw-kvstore-1")?),
            ..Default::default()
        });
        cfg.auth.public_origin = origin.into();
        cfg.auth.allow_insecure_loopback = true;
        Box::pin(kv::lifecycle(cfg, tls, gateway.clone(), caller, &state)).await?;
    }
    let target = StackTarget::new("root", "shop", "main");
    let shop = graph(&spec);
    let opts = ApplyOptions::default();
    if let Some(server) = validation {
        Box::pin(notification::lifecycle(
            &api,
            &state,
            &drivers,
            &target,
            single.as_ref().unwrap(),
        ))
        .await?;
        dry_stop.send(true)?;
        server.await??;
    }
    let shutdown = async move |pair: Option<K4ReplicatedAgentPair>| -> TestResult {
        stop.send(true)?;
        http.await??;
        edge.stop().await;
        s3.shutdown().await?;
        table.shutdown().await?;
        sqs.shutdown().await?;
        tokio::task::spawn_blocking(move || -> model::Result<()> {
            if let Some(pair) = pair {
                pair.primary().retire_pending_datasets(256)?;
                sync_follower(&pair)?;
                for agent in [pair.primary(), pair.follower()] {
                    k4_storage::assert_zero_residual_storage(
                        agent,
                        k4_storage::AGENT_ZERO_RESIDUAL_PREFIXES,
                    )?;
                }
                pair.shutdown()?;
            } else if let Some(agent) = single {
                agent.retire_pending_datasets(256)?;
                k4_storage::assert_zero_residual_storage(
                    &agent,
                    k4_storage::AGENT_ZERO_RESIDUAL_PREFIXES,
                )?;
                agent.shutdown()?;
            }
            ctrl.shutdown()
        })
        .await??;
        Ok(())
    };
    if let Some(case) = standalone {
        if matches!(case, Standalone::Adopted) {
            Box::pin(adopted::lifecycle(&api, &state, &drivers, &target)).await?;
        }
        return shutdown(pair).await;
    }
    if let Some((root, _)) = restart {
        let graph = lost_graph();
        let node = graph.nodes().values().next().unwrap();
        let idfile = root.join("incarnation");
        if !promoted {
            let (id, _) = publish_lost(&target, &state, &drivers, &log, node).await?;
            model::fs::atomic_write(&idfile, id.as_str().as_bytes(), None)?;
            // The configured successor boots before its peer can vote on a new-term
            // barrier. Propagate every commit index so the follower has applied
            // the publication's 2PC lock releases before the abrupt exit.
            sync_follower(pair.as_ref().unwrap())?;
            std::process::exit(LOST)
        }
        let id = model::fs::read_text(&idfile, 1024)?;
        let before = state.load(&target).await?;
        assert_eq!(before.pending().len(), 1);
        assert!(before.inventory().is_empty());
        let report = apply(&target, &graph, &state, &drivers, &opts).await?;
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.resumed_pending, 1);
        let after = state.load(&target).await?;
        assert!(after.pending().is_empty());
        assert_eq!(after.inventory()[&node.addr].id.as_str(), id);
        assert!(
            log.0
                .lock()
                .iter()
                .any(|(_, c)| c.as_ref().is_some_and(|c| c.action == Action::Recover))
        );
        assert!(
            !log.0
                .lock()
                .iter()
                .any(|(_, c)| c.as_ref().is_some_and(|c| c.action == Action::Create))
        );
        let empty = ResourceGraph::new(vec![])?;
        let delete = apply(&target, &empty, &state, &drivers, &opts).await?;
        assert!(delete.is_success(), "{delete:?}");
        assert!(state.load(&target).await?.inventory().is_empty());
        return shutdown(pair).await;
    }
    let first = apply(&target, &shop, &state, &drivers, &opts).await?;
    assert!(first.is_success(), "{first:?}");
    let created = state.load(&target).await?;
    assert_eq!(created.inventory().len(), 4);
    let next = Holder(
        &target,
        state
            .acquire_lease(
                &target,
                "receipt-reader",
                LeaseIntent::Apply,
                DEFAULT_LEASE_TTL,
            )
            .await?,
        &state,
    );
    let calls = std::mem::take(&mut *log.0.lock());
    for (addr, item) in created.inventory() {
        let operation = canonical_json_digest(&(
            &target,
            &calls
                .iter()
                .filter_map(|(_, c)| c.as_ref())
                .next()
                .unwrap()
                .lease
                .acquisition_id(),
            addr,
            PendingOp::Create,
        ))?;
        assert!(
            calls
                .iter()
                .any(|(_, c)| c.as_ref().is_some_and(|c| c.operation_id == operation.0))
        );
        let live = drivers
            .get(addr.kind)?
            .recover_create(&shop.nodes()[addr], &operation, &item.bindings, Some(&next))
            .await?;
        assert!(matches!(live,Live::Present{id,..} if id==item.id));
    }
    assert!(
        log.0
            .lock()
            .iter()
            .filter_map(|(_, c)| c.as_ref())
            .all(|c| c.action == Action::Recover)
    );
    state.release_lease(&target, &next.1).await?;
    log.0.lock().clear();
    let second = apply(&target, &shop, &state, &drivers, &opts).await?;
    assert!(second.is_success(), "{second:?}");
    let calls = std::mem::take(&mut *log.0.lock());
    assert!(!calls.is_empty());
    for (op, action) in calls {
        assert!(action.is_none());
        assert!(
            matches!(
                op.rsplit('.').next(),
                Some("GET" | "HEAD" | "DescribeTable" | "GetQueueUrl" | "GetQueueAttributes")
            ),
            "{op}"
        );
    }
    let defaults = PlanOptions::default();
    let original = state.load(&target).await?;
    let policy = ResourceAddr::new(ResourceKind::BucketPolicy, "assets");
    let table_addr = ResourceAddr::new(ResourceKind::Table, "orders");
    let bucket = ResourceAddr::new(ResourceKind::Bucket, "assets");
    assert_eq!(original.inventory()[&policy].bindings.len(), 3);
    let mut changed = shop.nodes()[&policy].desired.clone();
    changed["Statement"][0]["Sid"] = "Drift".into();
    let put = http::Request::put("/shop-assets?policy")
        .body(Bytes::from(canonical_json_bytes(&changed)?))?;
    api.call(ServiceId::S3, put).await?;
    let report = drift(&target, &shop, &state, &drivers, &defaults).await?;
    assert_eq!(report.drifted.len(), 1);
    assert_eq!(report.drifted[0].addr, policy);
    assert_eq!(report.drifted[0].fields.len(), 1);
    assert_eq!(report.drifted[0].fields[0].path, "/buckets/assets/policy");
    assert!(
        apply(&target, &shop, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(
        !drift(&target, &shop, &state, &drivers, &defaults)
            .await?
            .has_drift
    );
    let capacity = graph(&spec.replace(
        "[tables.orders]",
        "[tables.orders]\nthroughput={readCapacityUnits=5,writeCapacityUnits=5}",
    ));
    let immutable = plan(&target, &capacity, &state, &drivers, &defaults).await?;
    assert!(
        matches!(&immutable.errors[..],[PlanError::ImmutableChange{addr,fields}] if addr==&table_addr && fields==&["/tables/orders/throughput"])
    );
    let gsi = graph(&spec.replace(
        "[tables.orders]",
        r#"[tables.orders]
gsis = [{name="byUser",keySchema={partitionKey={name="user",type="S"}},projection="all"}]"#,
    ));
    let immutable = plan(&target, &gsi, &state, &drivers, &defaults).await?;
    assert!(
        matches!(&immutable.errors[..],[PlanError::ImmutableChange{addr,fields}] if addr==&table_addr && fields==&["/tables/orders/gsis"])
    );
    let updated = graph(
        &spec
            .replace("newAndOldImages", "keysOnly")
            .replace("\"42\"", "\"27\""),
    );
    let planned = plan(&target, &updated, &state, &drivers, &defaults).await?;
    assert_eq!(
        planned
            .changes
            .iter()
            .filter(|c| c.action == ChangeAction::Update)
            .count(),
        2
    );
    assert!(
        apply(&target, &updated, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(
        !drift(&target, &updated, &state, &drivers, &defaults)
            .await?
            .has_drift
    );
    let after = state.load(&target).await?;
    for (addr, item) in original.inventory() {
        assert_eq!(after.inventory()[addr].id, item.id);
    }

    // Removing the retained bucket drops ownership only. The dependent
    // policy, table and queue are deleted through their own drivers.
    let empty = ResourceGraph::new(vec![])?;
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&target).await?.inventory().is_empty());
    for (addr, node) in shop.nodes() {
        let observed = drivers
            .get(addr.kind)?
            .describe(node, None, &mut Review::default())
            .await?;
        assert_eq!(
            matches!(observed, Live::Present { .. }),
            addr == &bucket,
            "{addr}"
        );
    }
    let single = || {
        let mut node = shop.nodes()[&bucket].clone();
        node.deletion = DeletionPolicy::Delete;
        ResourceGraph::new(vec![node]).unwrap()
    };
    let unowned = plan(&target, &single(), &state, &drivers, &defaults).await?;
    assert!(matches!(&unowned.errors[..],[PlanError::NotOwned{addr,..}] if addr==&bucket));
    let race = graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.race]
name="shop-race"
"#,
    );
    *log.1.lock() = Some(api.clone());
    let result = apply(&target, &race, &state, &drivers, &opts).await;
    assert!(
        matches!(&result,Err(EngineError::PlanErrors(errors)) if matches!(&errors[..],[PlanError::NotOwned{..}])),
        "{result:?}"
    );
    // Resolve the losing create's journal entry under a lease.
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&target).await?.pending().is_empty());
    let adoption = |adopt, deletion| {
        let mut node = race.nodes().values().next().unwrap().clone();
        node.adopt = adopt;
        node.deletion = deletion;
        ResourceGraph::new(vec![node]).unwrap()
    };
    let adopted = adoption(true, DeletionPolicy::Retain);
    let winner = adopted.nodes().values().next().unwrap();
    let id = match drivers
        .get(winner.addr.kind)?
        .describe(winner, None, &mut Review::default())
        .await?
    {
        Live::Present { id, .. } => id,
        Live::Absent => panic!("concurrent create did not persist"),
    };
    log.0.lock().clear();
    let reject_delete = async |adopt| -> TestResult {
        let graph = adoption(adopt, DeletionPolicy::Delete);
        let before = state.load(&target).await?;
        assert!(
            matches!(&plan(&target, &graph, &state, &drivers, &defaults).await?.errors[..],
            [PlanError::AdoptionRequiresRetainedBucket { addr }] if addr == &winner.addr)
        );
        assert!(matches!(
            apply(&target, &graph, &state, &drivers, &opts).await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!(state.load(&target).await?, before);
        Ok(())
    };
    reject_delete(true).await?;
    assert!(
        apply(&target, &adopted, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert_eq!(state.load(&target).await?.inventory()[&winner.addr].id, id);
    let noop = plan(&target, &adopted, &state, &drivers, &defaults).await?;
    assert!(noop.errors.is_empty());
    assert!(matches!(
        &noop.changes[..],
        [Change {
            action: ChangeAction::NoOp,
            ..
        }]
    ));
    reject_delete(false).await?;
    let other = StackTarget::new("root", "other", "main");
    let collision = apply(&other, &adopted, &state, &drivers, &opts).await;
    assert!(
        matches!(
            &collision,
            Err(EngineError::State(StateError::OwnedByOther { .. }))
        ),
        "{collision:?}"
    );
    assert!(state.load(&other).await?.pending().is_empty());
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&target).await?.inventory().is_empty());
    // A second stack can claim precisely the same incarnation after release.
    assert!(
        apply(&other, &adopted, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert_eq!(state.load(&other).await?.inventory()[&winner.addr].id, id);
    let destroy = state.clone().managed("cli".into(), false, true);
    assert!(
        apply(&other, &empty, &destroy, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&other).await?.inventory().is_empty());
    assert!(matches!(
        drivers
            .get(winner.addr.kind)?
            .describe(winner, Some(&id), &mut Review::default())
            .await?,
        Live::Present { .. }
    ));
    assert!(
        log.0
            .lock()
            .iter()
            .all(|(_, c)| c.as_ref().is_none_or(|ctx| ctx.action == Action::Recover))
    );
    let holder = Holder(
        &target,
        state
            .acquire_lease(&target, "mismatch", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        &state,
    );
    let denied = drivers
        .get(winner.addr.kind)?
        .delete(winner, &id, None, &holder)
        .await;
    assert!(
        matches!(denied, Err(DriverError::AccessDenied { .. })),
        "{denied:?}"
    );
    state.release_lease(&target, &holder.1).await?;
    let lost = lost_reply(
        &target,
        &state,
        &drivers,
        &log,
        &shop.nodes()[&bucket],
        &storage,
        &gateway,
    )
    .await?;
    let object = "/shop-lost/data";

    api.call(
        ServiceId::S3,
        http::Request::put(object).body(Bytes::from_static(b"kept"))?,
    )
    .await?;
    let blocked = apply(&target, &empty, &state, &drivers, &opts).await?;
    assert_eq!(
        blocked.failed.unwrap().error,
        DriverError::NotEmpty.to_string()
    );
    assert_eq!(
        api.call(
            ServiceId::S3,
            http::Request::get(object).body(Bytes::new())?
        )
        .await?
        .body
        .as_ref(),
        b"kept"
    );
    api.call(
        ServiceId::S3,
        http::Request::delete(object).body(Bytes::new())?,
    )
    .await?;
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(matches!(
        drivers
            .get(bucket.kind)?
            .describe(&lost, None, &mut Review::default())
            .await?,
        Live::Absent
    ));

    // Retiring a dataset advances the catalog epoch. Keep cleanup of
    // unrelated buckets out of the lost-reply and bound-delete scenarios.
    for path in ["/shop-race", "/shop-assets"] {
        api.call(
            ServiceId::S3,
            http::Request::delete(path).body(Bytes::new())?,
        )
        .await?;
    }

    let reader = DriverSet::standard(
        client("reader", contracts::iam_actions::s3::LIST_BUCKET)
            .await?
            .0,
    );
    let denied = graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.first]
name="shop-first"
[buckets.second]
name="shop-second"
"#,
    );
    log.0.lock().clear();
    assert!(opts.concurrency > 1);
    let failure = apply(&target, &denied, &state, &reader, &opts)
        .await?
        .failed
        .unwrap();
    assert_eq!(
        failure.error,
        DriverError::AccessDenied {
            action: contracts::iam_actions::s3::CREATE_BUCKET.into(),
            arn: contracts::authz::Arn::s3_bucket("shop-first").to_gamja_arn(),
        }
        .to_string()
    );
    assert_eq!(
        log.0
            .lock()
            .iter()
            .filter(|(_, action)| action.is_some())
            .count(),
        1
    );
    let pending = state.load(&target).await?;
    assert_eq!(pending.pending().len(), 1);
    assert_eq!(pending.pending().keys().next().unwrap().logical, "first");
    shutdown(pair).await
}

struct Holder<'a>(&'a StackTarget, Lease, &'a StackRegistryClient);

#[async_trait::async_trait]
impl MutationFence for Holder<'_> {
    fn target(&self) -> &StackTarget {
        self.0
    }
    fn lease(&self) -> Lease {
        self.1.clone()
    }
    async fn checkpoint(&self) -> Result<(), StateError> {
        self.2.check_lease(self.0, &self.1).await
    }
}

fn lost_graph() -> ResourceGraph {
    graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.lost]
name="shop-lost"
deletionPolicy="delete"
"#,
    )
}
async fn publish_lost(
    target: &StackTarget,
    state: &StackRegistryClient,
    drivers: &DriverRegistry,
    log: &Log,
    node: &ResourceNode,
) -> TestResult<(PhysicalId, Digest)> {
    let driver = drivers.get(node.addr.kind)?;
    let original = Holder(
        target,
        state
            .acquire_lease(target, "original", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        state,
    );
    let op = PendingOp::Create;
    let operation_id =
        canonical_json_digest(&(target, original.1.acquisition_id(), &node.addr, &op))?;
    let pending = Pending {
        addr: node.addr.clone(),
        physical: node.physical.clone(),
        deletion: node.deletion,
        desired: node.desired.clone(),
        desired_digest: node.desired_digest.clone(),
        deps: vec![],
        bindings: vec![],
        op,
        operation_id: operation_id.clone(),
    };
    state
        .journal(target, &original.1, JournalEntry::Pending(pending))
        .await?;
    log.0.lock().clear();
    // Discard the committed reply before journaling. Only the test knows the ID.
    let id = driver.create(node, &[], &operation_id, &original).await?;
    state.release_lease(target, &original.1).await?;
    Ok((id, operation_id))
}
async fn lost_reply(
    target: &StackTarget,
    state: &StackRegistryClient,
    drivers: &DriverRegistry,
    log: &Log,
    unowned: &ResourceNode,
    storage: &FixtureTime,
    gateway: &FixtureTime,
) -> TestResult<ResourceNode> {
    let graph = lost_graph();
    let node = graph.nodes().values().next().unwrap();
    let driver = drivers.get(node.addr.kind)?;
    let (id, operation_id) = publish_lost(target, state, drivers, log, node).await?;
    assert!(
        matches!(plan(target,&graph,state,drivers,&PlanOptions::default()).await, Err(EngineError::ApplyRequired(addr)) if addr==node.addr)
    );
    assert_eq!(log.0.lock().len(), 1);
    let mut opts = ApplyOptions {
        holder: "successor".into(),
        expected_plan_digest: Some(Digest::from("stale")),
        ..Default::default()
    };
    let Err(EngineError::PlanStale { actual, .. }) =
        apply(target, &graph, state, drivers, &opts).await
    else {
        panic!("expected projected digest")
    };
    let invalid = ResourceGraph::new(vec![node.clone(), unowned.clone()])?;
    assert!(
        matches!(apply(target,&invalid,state,drivers,&ApplyOptions::default()).await,Err(EngineError::PlanErrors(errors)) if matches!(&errors[..],[PlanError::NotOwned{..}]))
    );
    assert!(state.load(target).await?.pending().contains_key(&node.addr));
    opts.expected_plan_digest = Some(actual);
    let report = apply(target, &graph, state, drivers, &opts).await?;
    assert!(report.is_success());
    assert_eq!(report.resumed_pending, 1);
    assert_eq!(state.load(target).await?.inventory()[&node.addr].id, id);

    let next = Holder(
        target,
        state
            .acquire_lease(target, "verify", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        state,
    );
    // A valid new lease cannot make the released lease usable.
    let stale = Holder(target, next.1.clone(), state);
    state.release_lease(target, &next.1).await?;
    let next = Holder(
        target,
        state
            .acquire_lease(target, "current", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        state,
    );
    assert!(
        driver
            .recover_create(node, &operation_id, &[], Some(&stale))
            .await
            .is_err()
    );
    let deadline = gateway.now_ms() + 1000;
    for instant in [deadline - 1, deadline, deadline + 1] {
        storage.0.store(instant, SeqCst);
        let result = driver
            .recover_create(node, &operation_id, &[], Some(&next))
            .await;
        if instant < deadline {
            assert!(
                matches!(&result,Ok(Live::Present{id:observed,..}) if observed==&id),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(DriverError::AccessDenied { .. })),
                "{result:?}"
            );
        }
        assert_eq!(gateway.now_ms(), deadline - 1000);
    }
    gateway.0.store(storage.now_ms(), SeqCst);
    state.release_lease(target, &next.1).await?;
    assert_eq!(
        log.0
            .lock()
            .iter()
            .filter(|(_, a)| a.as_ref().is_some_and(|c| c.action == Action::Create))
            .count(),
        1
    );
    Ok(node.clone())
}

#[test]
fn concurrent_volume_decisions_use_their_own_clock() -> TestResult {
    use volume::{
        DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Limits, Store, StoreRuntimeProfile, device::Group,
    };
    let dir = tempfile::tempdir()?;
    let open = |name: &str, clock: Arc<FixtureTime>| {
        let limits = Limits::default();
        let profile = StoreRuntimeProfile {
            decision_clock: clock,
            ..StoreRuntimeProfile::from_limits(&limits)
        };
        Store::new_with_profile(
            Group::create_image(dir.path().join(name), 16 << 20)?,
            limits,
            &profile,
        )
    };
    let early = Arc::new(FixtureTime(AtomicU64::new(99)));
    let expired = Arc::new(FixtureTime(AtomicU64::new(100)));
    let a = open("early", early.clone())?;
    let b = open("expired", expired.clone())?;
    let commit = |store: &Store, id| {
        store.commit_kv_ops_before(
            1,
            model::KvCommitDeadline {
                before_ms: 100,
                operation: model::OperationId(id),
            },
            &[],
            &[KvOp::Put(b"key", b"value")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
    };
    std::thread::scope(|scope| -> model::Result<()> {
        let other = scope.spawn(|| commit(&b, 1));
        assert!(commit(&a, 1)?);
        assert!(!other.join().unwrap()?);
        Ok(())
    })?;
    expired.0.store(101, SeqCst);
    assert!(!commit(&b, 2)?);
    assert!(b.get(b"key")?.is_none());
    assert_eq!(a.get(b"key")?.unwrap().as_slice(), b"value");
    assert_eq!(early.now_ms(), 99);
    Ok(())
}
