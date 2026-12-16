//! End-to-end tests for Phase S9 (#1508): Event Trigger Drivers (SQS, S3 Object Events,
//! Table Streams, Schedules) with OnFailure Routing, signed commit fencing, crash resume,
//! and S3 destination authorization prerequisite.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
use bytes::Bytes;
use contracts::{
    headers,
    replication::{ReplicaGroupId, ReplicaId},
    stack_rpc::{
        self,
        mutation::{Action, Kind, MutationContext, ServiceReply},
    },
    table::{
        PlatformTableClient,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    },
};
use function::{
    dlq::DeadLetterQueue,
    esm::{
        EventSourcePoller, PollOutcome, schedule::ScheduleEventSourcePoller,
        table_stream::TableStreamPoller,
    },
    ports::{AsyncInvocationQueue, EventSourceMappingStore},
    runtime::SandboxWorkerSpec,
    store::{PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use gamja_agent::{AgentNode, test_support::replicated_pair};
use gamja_console::{ConsoleAdminNode, ConsoleConfig};
use gamja_controller::{
    ControllerNode,
    config::{
        ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
        DEFAULT_STATE_CAPACITY_BYTES, init_cluster,
    },
    election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS,
    },
};
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gw_function::{
    FunctionGatewayConfig,
    gateway::{
        AsyncWorkerConfig, AsyncWorkerPool, FunctionGatewayApp, GatewayService, IdVaultRoleAssumer,
        build_service, serve_http,
    },
};
use gamja_gw_s3::{S3GatewayConfig, S3GatewayNode};
use gamja_gw_sqs::{SqsGatewayConfig, SqsGatewayNode};
use gamja_gw_table::{TableGatewayConfig, TableGatewayNode};
use gateway_kit::{
    http::{
        ClusterTlsReloader, ClusterTlsSlot, PeerRole, function_events::HttpFunctionEventInvoker,
        test_support::id_vault::MockIdVault,
    },
    sigv4::GatewaySigV4Authorizer,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use model::time::{Clock, now_ms, now_secs};
use parking_lot::Mutex;
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use rawzip::ZipArchiveWriter;
use serde_json::{Value, json};
use stack::{
    engine::*,
    lower::{MainTarget, lower},
    spec::{parse_toml, validate},
};
use stack_client::{DriverSet, StackRegistryClient};
use std::{
    collections::BTreeMap,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    http_client::{HttpClient, HttpClientConfig, HttpRequest},
    public_client::{
        PublicApiError, PublicClient, RequestSigner, ServiceId,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const REGION: &str = "us-east-1";
const WORKER_ENV: &str = "GAMJA_STACK_TRIGGERS_SANDBOX_WORKER";
const EXEC_ROLE_NAME: &str = "lambda-exec";
const ADMIN_PASSWORD: &str = "Stack-Triggers-E2E-Password-1234!";

fn sandbox_worker() -> SandboxWorkerSpec {
    SandboxWorkerSpec {
        program: std::env::current_exe().unwrap(),
        args: ["--exact", "sandbox_worker_entry", "--nocapture"]
            .map(String::from)
            .into(),
        denied_read_paths: Vec::new(),
        extra_env: vec![(WORKER_ENV.into(), "1".into())],
    }
}

#[test]
fn sandbox_worker_entry() {
    if std::env::var_os(WORKER_ENV).is_some() {
        assert_eq!(
            function::runtime::run_sandbox_worker_stdio(),
            std::process::ExitCode::SUCCESS
        );
    }
}

struct ManualClock(AtomicU64);
impl ManualClock {
    fn new(now: u64) -> Self {
        Self(AtomicU64::new(now))
    }
    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}
impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct StaticCreds(Credentials);
#[async_trait]
impl CredentialProvider for StaticCreds {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

/// Deterministic clock matching `data_gateways.rs`: rebases on `AcquireLease` so cold debug
/// `CreateTable` calls (which can take >1s for Raft shard provisioning) stay inside the 1s
/// authorization evidence window.
struct FixtureClock(AtomicU64);
impl Clock for FixtureClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct RegistrySigner {
    clock: Arc<FixtureClock>,
}

impl RequestSigner for RegistrySigner {
    fn sign(
        &self,
        req: &mut Request<Bytes>,
        creds: &Credentials,
        region: &str,
        service: &str,
        seconds: u64,
    ) -> Result<(), PublicApiError> {
        use contracts::stack_rpc::{Call, Operation::AcquireLease};
        let call: Call<stack::registry::Registry> =
            contracts::stack_rpc::decode(req.body()).unwrap();
        if matches!(call.op, AcquireLease { .. }) {
            self.clock.0.fetch_max(seconds * 1000, Ordering::SeqCst);
        }
        auth::sigv4::SigV4Signer.sign(req, creds, region, service, seconds)
    }
}

#[derive(Default)]
struct RequestLog(Mutex<Vec<(String, String, Option<Action>)>>);

impl RequestLog {
    fn take(&self) -> Vec<(String, String, Option<Action>)> {
        std::mem::take(&mut *self.0.lock())
    }
}

impl RequestSigner for RequestLog {
    fn sign(
        &self,
        req: &mut Request<Bytes>,
        creds: &Credentials,
        region: &str,
        service: &str,
        seconds: u64,
    ) -> Result<(), PublicApiError> {
        let action = req
            .headers()
            .get(headers::STACK_MUTATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| MutationContext::decode(raw, req.body()).ok())
            .map(|c| c.action);
        self.0.lock().push((
            req.method().as_str().to_owned(),
            req.uri().path().to_owned(),
            action,
        ));
        auth::sigv4::SigV4Signer.sign(req, creds, region, service, seconds)
    }
}

fn zip_bytes(files: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut archive = ZipArchiveWriter::new(&mut buf);
    for (name, content) in files {
        let (mut entry, config) = archive.new_file(name).start().unwrap();
        let mut writer = config.wrap(&mut entry);
        writer.write_all(content.as_bytes()).unwrap();
        let (_, desc) = writer.finish().unwrap();
        entry.finish(desc).unwrap();
    }
    archive.finish().unwrap();
    buf
}

fn target() -> StackTarget {
    StackTarget::new("root", "shop", "main")
}

fn graph(toml: &str) -> ResourceGraph {
    lower(
        &validate(&parse_toml(toml).unwrap()).unwrap(),
        &MainTarget {
            region: REGION,
            account: "root",
        },
    )
    .unwrap()
}

struct StackHarness {
    front_stop: watch::Sender<bool>,
    front_task: JoinHandle<model::Result<()>>,
    _edge_data: EdgeUnderTest,
    _edge_control: EdgeUnderTest,
    _console: ConsoleAdminNode,
    workers: Option<AsyncWorkerPool>,
    fn_stop: watch::Sender<bool>,
    fn_task: JoinHandle<model::Result<()>>,
    vault_stop: watch::Sender<bool>,
    vault_task: JoinHandle<model::Result<()>>,
    _s3: S3GatewayNode,
    _table: TableGatewayNode,
    _sqs: SqsGatewayNode,
    _id_vault: MockIdVault,
    fn_service: Arc<GatewayService>,
    dlq_queue: Arc<SqsAsyncInvocationQueue>,
    api: Arc<PublicClient>,
    log: Arc<RequestLog>,
    state: StackRegistryClient,
    drivers: DriverRegistry,
    _authority: Arc<auth::Authority>,
    _fn_pool: AgentPool,
    agent: AgentNode,
    _ctrl: ControllerNode,
    _dir: tempfile::TempDir,
    code_bucket: String,
}

impl Drop for StackHarness {
    fn drop(&mut self) {
        let _ = self.front_stop.send(true);
        self.front_task.abort();
        let _ = self.fn_stop.send(true);
        self.fn_task.abort();
        let _ = self.vault_stop.send(true);
        self.vault_task.abort();
    }
}

fn start_controller(dir: &tempfile::TempDir) -> TestResult<(ControllerNode, CaAuthority, String)> {
    let ctrl_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let ctrl_seed = format!("https://127.0.0.1:{ctrl_port}");
    let ctrl_cfg = ControllerConfig {
        cluster_id: "stack-triggers-e2e".to_owned(),
        group_id: ReplicaGroupId([9; 16]),
        replica_id: ReplicaId([9; 16]),
        node_id: "ctrl-1".to_owned(),
        bind: format!("127.0.0.1:{ctrl_port}").parse()?,
        advertise_addr: ctrl_seed.clone(),
        metrics_bind: None,
        state_dir: dir.path().join("ctrl-state"),
        peers: Vec::new(),
        cert_dns_names: vec!["localhost".to_owned()],
        cert_ip_addrs: vec!["127.0.0.1".to_owned()],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let _init = init_cluster(std::slice::from_ref(&ctrl_cfg))?;
    let root: Value =
        serde_json::from_str(&model::fs::read_text(&ctrl_cfg.ca_seed_path(), 1 << 20)?)?;
    let root_key: Vec<u8> = serde_json::from_value(root["root_key_pkcs8_der"].clone())?;
    let ca = CaAuthority::from_parts(
        root["cluster_id"].as_str().unwrap().to_owned(),
        root["root_cert_pem"].as_str().unwrap(),
        &root_key,
    )?;
    Ok((ControllerNode::start(ctrl_cfg)?, ca, ctrl_seed))
}

impl StackHarness {
    async fn start() -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let (ctrl, ca_root, ctrl_seed) = start_controller(&dir)?;
        let ca = ca_root.cert_pem().as_bytes();
        let serial = std::cell::Cell::new(100u64);
        let sign_leaf = |role: PeerRole, name: &str| -> TestResult<(String, String)> {
            serial.set(serial.get() + 1);
            let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
            let dns = vec!["localhost".to_owned()];
            let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
            let leaf = ca_root.sign_leaf(&LeafCertSpec {
                serial: serial.get(),
                role,
                node_id: name,
                dns_names: &dns,
                ip_addrs: &ips,
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now_secs(),
            })?;
            Ok((leaf.cert_pem, kp.key_pem.to_string()))
        };
        let write_tls = |role: PeerRole, name: &str| -> TestResult<std::path::PathBuf> {
            let path = dir.path().join(name);
            let (cert, key) = sign_leaf(role, name)?;
            transport::bootstrap::write_pki_files_atomic(
                &path,
                ca,
                cert.as_bytes(),
                key.as_bytes(),
            )?;
            Ok(path)
        };
        let slot = |role: PeerRole, name: &str| -> TestResult<ClusterTlsSlot> {
            let (cert, key) = sign_leaf(role, name)?;
            Ok(ClusterTlsReloader::new().install_material(cert.as_bytes(), key.as_bytes(), ca)?)
        };

        let start_ms = now_ms() / 1000 * 1000;
        let clock = Arc::new(FixtureClock(AtomicU64::new(start_ms)));

        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let front_listener = TcpListener::bind(bind).await?;
        let front_addr = front_listener.local_addr()?;
        let origin = format!("http://{front_addr}");
        let agent_tls = write_tls(PeerRole::Agent, "agent-1")?;
        let mut agent_cfg = replicated_pair::k4_agent_cfg(
            "agent-1",
            "rack-a",
            &dir.path().join("data"),
            bind,
            false,
            256,
        );
        agent_cfg.security.tls_dir = None;
        agent_cfg.cluster = Some(toml::from_str(&format!(
            "controller_seeds = [{ctrl_seed:?}]\npki_dir = {agent_tls:?}"
        ))?);
        let agent = AgentNode::start_with_clock(agent_cfg, clock.clone())?;
        let agent_addr = agent.rpc_addr();

        let (ctrl_cert, ctrl_key) = sign_leaf(PeerRole::Controller, "ctrl-client")?;
        let ctrl_pool =
            transport::DirectPeerPool::new_mtls(ca, ctrl_cert.as_bytes(), ctrl_key.as_bytes())?;
        let platform = PlatformTableClient::from_unified(Arc::new(
            ctrl_pool
                .table_client(agent_addr, Duration::from_secs(30))?
                .with_platform(),
        ));
        platform.ensure_tables(&[
            auth_policies_spec(),
            auth_resource_policies_spec(),
            auth_sessions_spec(),
            shield_quarantine_spec(),
        ])?;

        let mut auth_cfg = auth::Config::new(&origin)?;
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password = Some(ADMIN_PASSWORD.to_owned().into());
        let authority = auth::Authority::new(platform.clone(), auth_cfg).await?;
        let actor = ActorAuthority::root();
        authority.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;

        // Create operator STS credentials BEFORE starting gateways/console so every node's initial
        // authz sync loads the operator role immediately.
        let admin = authority
            .local_login(
                Ipv4Addr::LOCALHOST.into(),
                "admin",
                ADMIN_PASSWORD.to_owned().into(),
            )
            .await?;
        let key = authority
            .create_static_key(
                &admin.cookie,
                &admin.csrf_token,
                auth::static_key::CreateStaticKeyRequest {
                    name: "stack-operator".into(),
                    description: "trigger e2e".into(),
                    namespace: None,
                    role_arn: None,
                    policy_json: Some(
                        json!({
                            "Version": "2012-10-17",
                            "Statement": [{
                                "Effect": "Allow",
                                "Action": contracts::iam_actions::sts::ASSUME_ROLE,
                                "Resource": "*"
                            }]
                        })
                        .to_string(),
                    ),
                    expires_at: None,
                },
            )
            .await?;
        let op_role = contracts::authz::Arn::iam_role("root", "stack-operator").to_gamja_arn();
        authority.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "stack-operator".into(),
                description: None,
                trust_policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": contracts::iam_actions::sts::ASSUME_ROLE
                    }]
                })
                .to_string(),
                inline_policy_json: Some(
                    json!({
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                    })
                    .to_string(),
                ),
                attached_policies: vec![],
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
        let session = authority.signing_session(&key.access_key).await?.unwrap();
        let sts = authority
            .assume_role_with_session(
                &key.access_key,
                &session,
                auth::sts::assume::AssumeRoleRequest {
                    role_arn: &op_role,
                    role_session_name: "stack-operator",
                    duration_seconds: Some(900),
                    ..Default::default()
                },
            )
            .await?
            .credentials;
        let creds = Arc::new(StaticCreds(Credentials {
            access_key_id: sts.access_key_id,
            secret_access_key: sts.secret_access_key,
            session_token: Some(sts.session_token.into()),
            expires_at: Some(sts.expiration),
        }));

        // Start ConsoleAdminNode so signed IAM role/policy publication & iam::binding work natively.
        let console_listener = TcpListener::bind(bind).await?;
        let console_addr = console_listener.local_addr()?;
        let console_cfg = ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bootstrap: Some(transport::BootstrapSettings {
                    controller_seeds: vec![ctrl_seed.clone()],
                    pki_dir: Some(write_tls(PeerRole::Console, "console-admin-1")?),
                    node_id: Some("console-admin-1".into()),
                    ..Default::default()
                }),
                ..gateway_kit::BaseConfig::with_bind(console_addr)
            },
            public_origin: origin.clone(),
            allow_insecure_loopback: true,
            ..Default::default()
        };
        let console = ConsoleAdminNode::start_with_listener(console_cfg, console_listener).await?;

        // Start gw-table and gw-sqs first so gw-function can reach them over cluster mTLS.
        let mut table_cfg = TableGatewayConfig::default();
        let mut sqs_cfg = SqsGatewayConfig::default();
        for (base, auth_s, role, name) in [
            (
                &mut table_cfg.base,
                &mut table_cfg.auth,
                PeerRole::GatewayTable,
                "gw-table-1",
            ),
            (
                &mut sqs_cfg.base,
                &mut sqs_cfg.auth,
                PeerRole::GatewaySqs,
                "gw-sqs-1",
            ),
        ] {
            base.bind = bind;
            base.metrics_bind = None;
            base.bootstrap = Some(transport::BootstrapSettings {
                agent_addr: Some(agent_addr.to_string()),
                tls_dir: Some(write_tls(role, name)?),
                ..Default::default()
            });
            auth_s.public_origin = origin.clone();
            auth_s.allow_insecure_loopback = true;
        }
        let table_node = TableGatewayNode::start_with_clock(table_cfg, clock.clone()).await?;
        let sqs_node = SqsGatewayNode::start_with_clock(sqs_cfg, clock.clone()).await?;

        // Start MockIdVault so V8FunctionRuntime can assume the function execution role.
        let id_vault =
            MockIdVault::spawn(authority.clone(), slot(PeerRole::IdVault, "id-vault-1")?).await;

        // Bind gw-function listener ahead of gw-s3 so s3.function_endpoint points to real gw-function.
        let fn_listener = TcpListener::bind(bind).await?;
        let fn_addr = fn_listener.local_addr()?;

        // Start gw-s3 wired to real gw-function for signed DryRun validation.
        let mut s3_cfg = S3GatewayConfig::default();
        s3_cfg.base.bind = bind;
        s3_cfg.base.metrics_bind = None;
        s3_cfg.base.bootstrap = Some(transport::BootstrapSettings {
            agent_addr: Some(agent_addr.to_string()),
            tls_dir: Some(write_tls(PeerRole::GatewayS3, "gw-s3-1")?),
            ..Default::default()
        });
        s3_cfg.access.auth.public_origin = origin.clone();
        s3_cfg.access.auth.allow_insecure_loopback = true;
        s3_cfg.function_endpoint = Some(format!("https://{fn_addr}"));
        let s3_node = S3GatewayNode::start_with_clock(s3_cfg, clock.clone()).await?;

        // Build real gw-function wired to AgentNode, gw-s3, gw-sqs, gw-table, and MockIdVault.
        let (fn_cert, fn_key) = sign_leaf(PeerRole::GatewayFunction, "gw-function-1")?;
        let fn_pool = AgentPool::direct(
            AgentEndpoint::direct(agent_addr),
            AgentPoolConfig::mtls(ca, fn_cert.as_bytes(), fn_key.as_bytes())?,
        )?;
        let fn_tls = ClusterTlsReloader::new().install_material(
            fn_cert.as_bytes(),
            fn_key.as_bytes(),
            ca,
        )?;
        let fn_tables = fn_pool.platform_tables();
        let metadata =
            tokio::task::spawn_blocking(move || PlatformFunctionMetadataStore::new(fn_tables))
                .await??;
        let objects = Arc::new(fn_pool.pooled_objects(None, Some("protocol:function"))?);
        let sqs_port: Arc<dyn contracts::sqs::SqsPort> = Arc::new(fn_pool.sqs_client()?);
        let dlq_queue = Arc::new(SqsAsyncInvocationQueue::ensure(sqs_port, REGION).await?);
        let async_queue: Arc<dyn AsyncInvocationQueue> = dlq_queue.clone();

        // Start both Data and Control edges so DriverSet::standard can reach S3/DynamoDB/SQS/Lambda AND IAM.
        let edge_data =
            EdgeUnderTest::start(EdgeRole::Data, slot(PeerRole::Edge, "edge-data-1")?, |up| {
                up.gw_s3 = UpstreamTarget::new(s3_node.s3_addr().to_string(), "localhost");
                up.gw_table = UpstreamTarget::new(table_node.http_addr().to_string(), "localhost");
                up.gw_sqs = UpstreamTarget::new(sqs_node.http_addr().to_string(), "localhost");
                up.gw_function = UpstreamTarget::new(fn_addr.to_string(), "localhost");
            })
            .await;
        let edge_control = EdgeUnderTest::start(
            EdgeRole::Control,
            slot(PeerRole::Edge, "edge-ctrl-1")?,
            |up| {
                up.admin_console = UpstreamTarget::new(console_addr.to_string(), "localhost");
            },
        )
        .await;

        // Loopback front-router dispatching `/auth/v1/authz/...` to Control edge and data APIs to Data edge,
        // preserving the signed `Host` header verbatim.
        let (front_stop, front_rx) = watch::channel(false);
        let proxy_client = HttpClient::new(HttpClientConfig::default())?;
        let data_origin = format!("http://{}", edge_data.addr);
        let ctrl_origin = format!("http://{}", edge_control.addr);
        let front_task = tokio::spawn(gateway_kit::http::serve_api_http(
            front_listener,
            None,
            gateway_kit::http::HttpServerConfig::api(
                32,
                Duration::from_secs(30),
                Duration::from_millis(200),
            ),
            front_rx,
            move |req, _| {
                let proxy = proxy_client.clone();
                let data_origin = data_origin.clone();
                let ctrl_origin = ctrl_origin.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = body.collect().await.unwrap().to_bytes();
                    let pq = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
                    let base = if parts.uri.path().starts_with("/auth/v1/authz/") {
                        &ctrl_origin
                    } else {
                        &data_origin
                    };
                    let mut out = HttpRequest::new(parts.method, format!("{base}{pq}"));
                    out.headers = parts.headers;
                    out.headers.insert(
                        http::header::HeaderName::from_static("x-forwarded-proto"),
                        http::HeaderValue::from_static("https"),
                    );
                    out.body = body;
                    match proxy.send(out).await {
                        Ok(resp) => {
                            let mut builder = Response::builder().status(resp.status);
                            for (k, v) in &resp.headers {
                                if k != http::header::CONTENT_LENGTH
                                    && k != http::header::TRANSFER_ENCODING
                                {
                                    builder = builder.header(k, v);
                                }
                            }
                            builder.body(Full::new(resp.body)).unwrap()
                        }
                        Err(_) => Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    }
                }
            },
        ));

        let mut fn_cfg = FunctionGatewayConfig::default();
        fn_cfg.region = REGION.into();
        fn_cfg.id_vault_url = Some(id_vault.url());
        fn_cfg.internal_gateways.s3_endpoint = Some(format!("http://{}", edge_data.addr));
        fn_cfg.internal_gateways.sqs_endpoint = Some(format!("https://{}", sqs_node.http_addr()));
        fn_cfg.internal_gateways.table_endpoint =
            Some(format!("https://{}", table_node.http_addr()));

        let fn_service = build_service(
            &fn_cfg,
            metadata,
            objects,
            Arc::new(IdVaultRoleAssumer::new(
                fn_cfg.id_vault_url.as_deref(),
                Some(fn_tls.clone()),
            )?),
            sandbox_worker(),
            async_queue,
            Some(fn_tls.clone()),
        )?;
        let mut verifier =
            GatewaySigV4Authorizer::new(REGION, &["lambda"], 300, Some(authority.clone()));
        verifier.stack_pool = Some(fn_pool.clone());
        let fn_app = FunctionGatewayApp::new(fn_service.clone(), verifier, &fn_cfg)?;
        let (fn_stop, fn_stopping) = watch::channel(false);
        let fn_task = tokio::spawn(serve_http(
            fn_listener,
            Some(fn_tls),
            fn_app,
            64,
            Duration::from_secs(30),
            Duration::from_secs(1),
            fn_stopping,
        ));

        // Wire Agent's S3 event outbox dispatcher to real gw-function over mTLS!
        let ag_tls = slot(PeerRole::Agent, "agent-outbox")?;
        let invoker = Arc::new(HttpFunctionEventInvoker::new(
            &format!("https://{fn_addr}"),
            Some(ag_tls),
        )?);
        invoker.attach_tokio_handle(tokio::runtime::Handle::current());
        agent
            .s3_event_dispatcher()
            .unwrap()
            .set_function_invoker(Some(invoker));

        // Start fast AsyncWorkerPool for schedule & S3 async invocations.
        let workers = Some(AsyncWorkerPool::spawn(
            fn_service.clone(),
            AsyncWorkerConfig {
                worker_count: 1,
                poll_wait_secs: 1,
                visibility_timeout_secs: 30,
                base_backoff_secs: 0,
                error_backoff: Duration::from_millis(100),
            },
        ));

        let log = Arc::new(RequestLog::default());
        let api = Arc::new(PublicClient::new(
            &format!("http://{front_addr}"),
            REGION,
            creds.clone(),
            log.clone(),
            HttpClient::new(HttpClientConfig::default())?,
        )?);
        let drivers = DriverSet::standard(api.clone());

        // Start real IdVaultService for signed public stack registry & lease derivation.
        let (vault_cert, vault_key) = sign_leaf(PeerRole::IdVault, "stack-vault-1")?;
        let vault_pool = AgentPool::direct(
            AgentEndpoint::direct(agent_addr),
            AgentPoolConfig::mtls(ca, vault_cert.as_bytes(), vault_key.as_bytes())?,
        )?;
        let vault_tables = Arc::new(vault_pool.pooled_platform_table());
        let vault_ids =
            id_vault::tables::ensure_vault_tables(vault_tables.as_ref(), vault_tables.as_ref())?;
        let vault = id_vault::IdVaultService::new(
            id_vault::tables::VaultStore::new(vault_tables, vault_ids),
            authority.clone(),
            Arc::new(id_vault::crypto::StaticAutoUnseal::from_bytes([42; 32])),
            Default::default(),
            None,
        )
        .with_stack_pool(vault_pool);
        vault.bootstrap_auto_unseal()?;
        let vault_listener = TcpListener::bind(bind).await?;
        let vault_addr = vault_listener.local_addr()?;
        let (vault_stop, vault_rx) = watch::channel(false);
        let vault_task = tokio::spawn(gateway_kit::http::serve_api_http(
            vault_listener,
            None,
            gateway_kit::http::HttpServerConfig::api(
                8,
                Duration::from_secs(5),
                Duration::from_millis(200),
            ),
            vault_rx,
            move |request, peer| {
                id_vault::http::handle_hyper_request(
                    vault.clone(),
                    request,
                    peer.map(|addr| addr.ip()),
                    None,
                )
            },
        ));
        let registry_client = Arc::new(PublicClient::new(
            &format!("http://{vault_addr}"),
            REGION,
            creds,
            Arc::new(RegistrySigner {
                clock: clock.clone(),
            }),
            HttpClient::new(HttpClientConfig::default())?,
        )?);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(
            &mut gz,
            b"apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n",
        )?;
        let state = StackRegistryClient::public(registry_client, gz.finish()?);

        // Create a code bucket for Lambda function ZIP uploads.
        let code_bucket = "stack-code-bucket".to_owned();
        api.call(
            ServiceId::S3,
            Request::put(format!("/{code_bucket}")).body(Bytes::new())?,
        )
        .await?;

        Ok(Self {
            front_stop,
            front_task,
            _edge_data: edge_data,
            _edge_control: edge_control,
            _console: console,
            _dir: dir,
            _ctrl: ctrl,
            agent,
            _s3: s3_node,
            _table: table_node,
            _sqs: sqs_node,
            _id_vault: id_vault,
            fn_stop,
            fn_task,
            vault_stop,
            vault_task,
            workers,
            fn_service,
            dlq_queue,
            api,
            log,
            state,
            drivers,
            _authority: authority,
            _fn_pool: fn_pool,
            code_bucket,
        })
    }

    async fn shutdown(mut self) {
        if let Some(workers) = self.workers.take() {
            workers.shutdown(Duration::from_secs(5)).await;
        }
    }

    /// Upload a JS handler ZIP to S3 and return its `(bucket, key)`.
    async fn upload_code(&self, key: &str, js: &str) -> TestResult<(String, String)> {
        let zip = zip_bytes(&[("index.js", js)]);
        self.api
            .call(
                ServiceId::S3,
                Request::put(format!("/{}/{key}", self.code_bucket)).body(Bytes::from(zip))?,
            )
            .await?;
        Ok((self.code_bucket.clone(), key.to_owned()))
    }

    /// Call the public Lambda AddPermission API as the function owner (outside the stack driver).
    async fn add_s3_permission(
        &self,
        function_name: &str,
        statement_id: &str,
        bucket_arn: &str,
        source_account: &str,
    ) -> TestResult<()> {
        let body = json!({
            "StatementId": statement_id,
            "Action": "lambda:InvokeFunction",
            "Principal": "s3.amazonaws.com",
            "SourceArn": bucket_arn,
            "SourceAccount": source_account,
        });
        let req = Request::post(format!("/2015-03-31/functions/{function_name}/policy"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(serde_json::to_vec(&body)?))?;
        let resp = self.api.call(ServiceId::Lambda, req).await?;
        assert_eq!(resp.status, StatusCode::CREATED);
        Ok(())
    }

    async fn get_policy(&self, function_name: &str) -> TestResult<Value> {
        let req = Request::get(format!("/2015-03-31/functions/{function_name}/policy"))
            .body(Bytes::new())?;
        let resp = self.api.call(ServiceId::Lambda, req).await?;
        Ok(resp.json()?)
    }

    async fn list_esms(&self, fn_name: &str) -> TestResult<Vec<Value>> {
        let req = Request::get(format!(
            "/2015-03-31/event-source-mappings?FunctionName={fn_name}"
        ))
        .body(Bytes::new())?;
        let resp = self.api.call(ServiceId::Lambda, req).await?;
        let body: Value = resp.json()?;
        Ok(body["EventSourceMappings"].as_array().unwrap().clone())
    }

    async fn get_esm(&self, uuid: &str) -> Result<Value, PublicApiError> {
        let req = Request::get(format!("/2015-03-31/event-source-mappings/{uuid}"))
            .body(Bytes::new())
            .unwrap();
        let resp = self.api.call(ServiceId::Lambda, req).await?;
        Ok(resp.json().unwrap())
    }

    async fn get_notifications(&self, bucket: &str) -> TestResult<(u64, String)> {
        let req = Request::get(format!("/{bucket}?notification")).body(Bytes::new())?;
        let resp = self.api.call(ServiceId::S3, req).await?;
        let rev = resp.headers[headers::RESOURCE_REVISION]
            .to_str()?
            .parse::<u64>()?;
        Ok((rev, String::from_utf8(resp.body.to_vec())?))
    }

    async fn receive_sqs(&self, queue_name: &str) -> TestResult<Vec<Value>> {
        let req = Request::post("/")
            .header(headers::amz::TARGET, "AmazonSQS.ReceiveMessage")
            .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
            .body(Bytes::from(serde_json::to_vec(&json!({
                "QueueUrl": format!("/root/{queue_name}"),
                "MaxNumberOfMessages": 10,
                "WaitTimeSeconds": 0,
            }))?))?;
        let resp = self.api.call(ServiceId::Sqs, req).await?;
        let body: Value = resp.json()?;
        Ok(body
            .get("Messages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    async fn list_dead_letters(&self, fn_name: &str) -> TestResult<Vec<Value>> {
        let resp = self
            .dlq_queue
            .list_dead_letters("root", Some(fn_name), None, 50)
            .await?;
        let val = serde_json::to_value(resp.dead_letters)?;
        Ok(val.as_array().cloned().unwrap_or_default())
    }

    async fn put_table_item(&self, table: &str, pk: &str) -> TestResult<()> {
        let req = Request::post("/")
            .header(headers::amz::TARGET, "DynamoDB_20120810.PutItem")
            .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
            .body(Bytes::from(serde_json::to_vec(&json!({
                "TableName": table,
                "Item": { "pk": { "S": pk } }
            }))?))?;
        self.api.call(ServiceId::DynamoDb, req).await?;
        Ok(())
    }

    async fn apply_spec(&self, toml: &str) -> TestResult<ApplyReport> {
        let g = graph(toml);
        let report = apply(
            &target(),
            &g,
            &self.state,
            &self.drivers,
            &ApplyOptions::default(),
        )
        .await?;
        Ok(report)
    }

    async fn plan_spec(&self, toml: &str) -> TestResult<Plan> {
        let g = graph(toml);
        let p = plan(
            &target(),
            &g,
            &self.state,
            &self.drivers,
            &PlanOptions::default(),
        )
        .await?;
        Ok(p)
    }
}

/// Wrapper over StackRegistryClient that injects a crash on `JournalEntry::Committed` for a
/// specific trigger address right after `CreateEventSourceMapping` commits on the server.
struct CrashOnCommit {
    inner: StackRegistryClient,
    crash_addr: ResourceAddr,
    armed: AtomicBool,
}

#[async_trait]
impl StackStatePort for CrashOnCommit {
    fn publication_lock(&self) -> Option<&tokio::sync::Mutex<()>> {
        self.inner.publication_lock()
    }
    async fn load(&self, t: &StackTarget) -> Result<DeploymentRecord, StateError> {
        self.inner.load(t).await
    }
    async fn acquire_lease(
        &self,
        t: &StackTarget,
        h: &str,
        i: LeaseIntent,
        ttl: Duration,
    ) -> Result<Lease, StateError> {
        self.inner.acquire_lease(t, h, i, ttl).await
    }
    async fn renew_lease(
        &self,
        t: &StackTarget,
        l: &Lease,
        ttl: Duration,
    ) -> Result<Lease, StateError> {
        self.inner.renew_lease(t, l, ttl).await
    }
    async fn check_lease(&self, t: &StackTarget, l: &Lease) -> Result<(), StateError> {
        self.inner.check_lease(t, l).await
    }
    async fn release_lease(&self, t: &StackTarget, l: &Lease) -> Result<(), StateError> {
        self.inner.release_lease(t, l).await
    }
    async fn journal(
        &self,
        t: &StackTarget,
        l: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError> {
        if let JournalEntry::Committed { ref addr, .. } = entry
            && *addr == self.crash_addr
            && self.armed.swap(false, Ordering::SeqCst)
        {
            return Err(StateError::Storage(
                "injected crash after CreateEventSourceMapping before journal commit".into(),
            ));
        }
        self.inner.journal(t, l, entry).await
    }
    async fn finalize_unchanged(
        &self,
        t: &StackTarget,
        l: &Lease,
        g: u64,
        d: &Digest,
    ) -> Result<(), StateError> {
        self.inner.finalize_unchanged(t, l, g, d).await
    }
    async fn commit(
        &self,
        t: &StackTarget,
        l: &Lease,
        g: u64,
        d: &Digest,
    ) -> Result<DeploymentRecord, StateError> {
        self.inner.commit(t, l, g, d).await
    }
}

impl StackHarness {
    async fn start_with_seeded_role() -> TestResult<Self> {
        let h = Box::pin(Self::start()).await?;
        // Apply IAM policy & execution role first so authz_epoch settles before concurrent
        // data-plane CreateTable publications check EpochGuards.
        let iam_only = format!(
            r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"

[iam.policies]
exec-pol = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"*","Resource":"*"}}]}}'

[iam.roles.exec]
name = "{EXEC_ROLE_NAME}"
deletionPolicy = "retain"
policies = ["exec-pol"]
trust = {{ document = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Service":"lambda.amazonaws.com"}},"Action":"sts:AssumeRole"}}]}}' }}
"#
        );
        let r = h.apply_spec(&iam_only).await?;
        assert!(r.is_success(), "IAM bootstrap apply failed: {r:?}");
        Ok(h)
    }
}

fn base_iam_and_fn(code_bucket: &str, code_key: &str) -> String {
    format!(
        r#"
[iam.policies]
exec-pol = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"*","Resource":"*"}}]}}'

[iam.roles.exec]
name = "{EXEC_ROLE_NAME}"
deletionPolicy = "retain"
policies = ["exec-pol"]
trust = {{ document = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Service":"lambda.amazonaws.com"}},"Action":"sts:AssumeRole"}}]}}' }}

[functions.worker]
name = "worker"
runtime = "nodejs22.x"
handler = "index.handler"
role = "exec"
timeoutS = 5
[functions.worker.code]
bucket = "{code_bucket}"
key = "{code_key}"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac1_ac2_all_four_trigger_kinds_idempotency_disable_and_crash_resume() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, key) = h
        .upload_code(
            "worker.zip",
            "exports.handler = async () => ({ ok: true });",
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &key);

    // First apply creates bucket, table (with stream), queues, and function so owner can provision S3 permission.
    let infra_spec = format!(
        r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
{fn_block}
[buckets.events]
name = "shop-events"
deletionPolicy = "delete"

[tables.orders]
name = "shop-orders"
deletionPolicy = "delete"
partitionKey = {{ name = "pk", type = "S" }}
stream = "newAndOldImages"

[queues.jobs]
name = "shop-jobs"

[queues.dlq]
name = "shop-dlq"

[queues.crash]
name = "shop-crash"
"#
    );
    let r = h.apply_spec(&infra_spec).await?;
    assert!(r.is_success(), "{r:?}");

    // Function owner independently provisions S3 invoke permission via public AddPermission API.
    h.add_s3_permission(
        "worker",
        "allow-shop-events",
        "arn:aws:s3:::shop-events",
        "root",
    )
    .await?;

    // AC 1: Create one trigger of each source kind (SQS, S3, TableStream, Schedule).
    let full_spec = format!(
        r#"{infra_spec}
[triggers.on-sqs]
function = "worker"
onFailure = "dlq"
batchSize = 5
[triggers.on-sqs.source.sqs]
queue = "jobs"

[triggers.on-s3]
function = "worker"
[triggers.on-s3.source.s3]
bucket = "events"
events = ["s3:ObjectCreated:Put"]
prefix = "in/"

[triggers.on-stream]
function = "worker"
batchSize = 20
[triggers.on-stream.source.tableStream]
table = "orders"
startingPosition = "trimHorizon"

[triggers.on-schedule]
function = "worker"
[triggers.on-schedule.source.schedule]
expression = "rate(5 minutes)"
"#
    );
    // Verify lowered nodes without `onFailure` explicitly show `onFailure: "default-dlq"`.
    let g = graph(&full_spec);
    assert_eq!(
        g.nodes()[&ResourceAddr::new(ResourceKind::Trigger, "on-stream")].desired["onFailure"],
        json!("default-dlq")
    );
    assert_eq!(
        g.nodes()[&ResourceAddr::new(ResourceKind::Trigger, "on-schedule")].desired["onFailure"],
        json!("default-dlq")
    );
    assert_eq!(
        g.nodes()[&ResourceAddr::new(ResourceKind::Trigger, "on-sqs")].desired["onFailure"],
        json!("arn:gamja:sqs:us-east-1:root:shop-dlq")
    );

    let r1 = h.apply_spec(&full_spec).await?;
    assert!(r1.is_success(), "{r1:?}");
    assert_eq!(r1.applied.len(), 4, "expected 4 triggers created: {r1:?}");

    let esms = h.list_esms("worker").await?;
    assert_eq!(
        esms.len(),
        3,
        "expected 3 ESMs (SQS, TableStream, Schedule)"
    );
    let (rev, xml) = h.get_notifications("shop-events").await?;
    assert_eq!(rev, 1);
    assert!(xml.contains("stack:shop:on-s3"), "{xml}");

    // Second apply makes ZERO mutations.
    let plan2 = h.plan_spec(&full_spec).await?;
    assert!(!plan2.has_changes(), "expected NoOp plan: {plan2:?}");
    let r2 = h.apply_spec(&full_spec).await?;
    assert!(r2.is_success(), "{r2:?}");
    assert!(
        r2.applied.is_empty(),
        "second apply must not mutate: {r2:?}"
    );

    // Disabling SQS trigger & updating schedule expression + onFailure are in-place updates.
    let sqs_uuid_before = h.state.load(&target()).await?.inventory()
        [&ResourceAddr::new(ResourceKind::Trigger, "on-sqs")]
        .id
        .clone();
    let sched_uuid_before = h.state.load(&target()).await?.inventory()
        [&ResourceAddr::new(ResourceKind::Trigger, "on-schedule")]
        .id
        .clone();

    let updated_spec = format!(
        r#"{infra_spec}
[triggers.on-sqs]
function = "worker"
onFailure = "dlq"
batchSize = 5
enabled = false
[triggers.on-sqs.source.sqs]
queue = "jobs"

[triggers.on-s3]
function = "worker"
[triggers.on-s3.source.s3]
bucket = "events"
events = ["s3:ObjectCreated:Put"]
prefix = "in/"

[triggers.on-stream]
function = "worker"
batchSize = 20
[triggers.on-stream.source.tableStream]
table = "orders"
startingPosition = "trimHorizon"

[triggers.on-schedule]
function = "worker"
onFailure = "dlq"
[triggers.on-schedule.source.schedule]
expression = "rate(10 minutes)"
"#
    );
    let update_plan = h.plan_spec(&updated_spec).await?;
    let sqs_change = update_plan
        .changes
        .iter()
        .find(|c| c.addr == ResourceAddr::new(ResourceKind::Trigger, "on-sqs"))
        .unwrap();
    assert_eq!(sqs_change.action, ChangeAction::Update);
    let sched_change = update_plan
        .changes
        .iter()
        .find(|c| c.addr == ResourceAddr::new(ResourceKind::Trigger, "on-schedule"))
        .unwrap();
    assert_eq!(sched_change.action, ChangeAction::Update);
    // Plan explicitly shows `onFailure: "default-dlq"` -> queue ARN!
    assert!(
        sched_change.fields.iter().any(|f| {
            f.path == "/triggers/on-schedule/onFailure"
                && f.before == json!("default-dlq")
                && f.after == json!("arn:gamja:sqs:us-east-1:root:shop-dlq")
        }),
        "{:?}",
        sched_change.fields
    );

    let r3 = h.apply_spec(&updated_spec).await?;
    assert!(r3.is_success(), "{r3:?}");
    let sqs_live = h.get_esm(&sqs_uuid_before.0).await?;
    assert_eq!(sqs_live["State"], "Disabled");
    let sched_live = h.get_esm(&sched_uuid_before.0).await?;
    assert_eq!(sched_live["ScheduleExpression"], "rate(10 minutes)");
    assert_eq!(
        sched_live["DestinationConfig"]["OnFailure"]["Destination"],
        "arn:gamja:sqs:us-east-1:root:shop-dlq"
    );

    // Clearing onFailure back to default-dlq is also an in-place update showing `after: "default-dlq"`.
    let cleared_plan = h.plan_spec(&full_spec).await?;
    let sched_clear = cleared_plan
        .changes
        .iter()
        .find(|c| c.addr == ResourceAddr::new(ResourceKind::Trigger, "on-schedule"))
        .unwrap();
    assert_eq!(sched_clear.action, ChangeAction::Update);
    assert!(
        sched_clear.fields.iter().any(|f| {
            f.path == "/triggers/on-schedule/onFailure"
                && f.before == json!("arn:gamja:sqs:us-east-1:root:shop-dlq")
                && f.after == json!("default-dlq")
        }),
        "{:?}",
        sched_clear.fields
    );
    let r_clear = h.apply_spec(&full_spec).await?;
    assert!(r_clear.is_success(), "{r_clear:?}");
    let sched_cleared = h.get_esm(&sched_uuid_before.0).await?;
    assert!(sched_cleared.get("DestinationConfig").is_none());

    // AC 2: Inject crash after CreateEventSourceMapping and before journal commit.
    let crash_spec = format!(
        r#"{full_spec}
[triggers.on-crash]
function = "worker"
[triggers.on-crash.source.sqs]
queue = "crash"
"#
    );
    let crash_addr = ResourceAddr::new(ResourceKind::Trigger, "on-crash");
    let crashing_state = CrashOnCommit {
        inner: h.state.clone(),
        crash_addr: crash_addr.clone(),
        armed: AtomicBool::new(true),
    };
    let crash_err = apply(
        &target(),
        &graph(&crash_spec),
        &crashing_state,
        &h.drivers,
        &ApplyOptions::default(),
    )
    .await;
    assert!(crash_err.is_err(), "expected injected crash error");

    // Verify Pending(Create) is left in state and ESM already exists on the server.
    let pending_rec = h.state.load(&target()).await?;
    assert!(pending_rec.pending().contains_key(&crash_addr));
    assert!(!pending_rec.inventory().contains_key(&crash_addr));
    let esms_after_crash = h.list_esms("worker").await?;
    assert_eq!(esms_after_crash.len(), 4);
    let created_uuid = esms_after_crash
        .iter()
        .find(|m| m["EventSourceArn"].as_str().unwrap().contains("shop-crash"))
        .unwrap()["UUID"]
        .as_str()
        .unwrap()
        .to_owned();

    // Re-apply finds and adopts the mapping via receipt recovery; exactly one mapping exists.
    let resumed = h.apply_spec(&crash_spec).await?;
    assert!(resumed.is_success(), "{resumed:?}");
    assert_eq!(resumed.resumed_pending, 1);
    let final_rec = h.state.load(&target()).await?;
    assert!(final_rec.pending().is_empty());
    assert_eq!(final_rec.inventory()[&crash_addr].id.0, created_uuid);
    let esms_final = h.list_esms("worker").await?;
    assert_eq!(esms_final.len(), 4);
    assert_eq!(
        esms_final
            .iter()
            .filter(|m| m["EventSourceArn"].as_str().unwrap().contains("shop-crash"))
            .count(),
        1
    );

    h.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac3_s3_permission_prerequisite_dry_run_delivery_drift_and_prune() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    // Function writes received S3 event key into `shop-delivered` SQS queue so we verify real delivery.
    let (bucket, key) = h
        .upload_code(
            "s3_worker.zip",
            r#"
exports.handler = async (event) => {
    const key = event.Records?.[0]?.s3?.object?.key ?? "missing";
    const resp = await gamja.fetchInternal("sqs", "/", {
        method: "POST",
        headers: {
            "content-type": "application/x-amz-json-1.0",
            "x-amz-target": "AmazonSQS.SendMessage",
        },
        body: JSON.stringify({
            QueueUrl: "/root/shop-delivered",
            MessageBody: JSON.stringify({ key }),
        }),
    });
    if (!resp.ok) throw new Error("sqs send failed: " + resp.status + " " + await resp.text());
    return { delivered: key };
};
"#,
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &key);
    let infra_spec = format!(
        r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
{fn_block}
[buckets.events]
name = "shop-events"
deletionPolicy = "delete"

[queues.foreign]
name = "shop-foreign"

[queues.delivered]
name = "shop-delivered"
"#
    );
    assert!(h.apply_spec(&infra_spec).await?.is_success());

    // Add out-of-band notification rule owned by another owner on `shop-events`.
    let foreign_xml = br#"<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>foreign-rule</Id><Queue>arn:aws:sqs:us-east-1:000000000000:shop-foreign</Queue><Event>s3:ObjectRemoved:Delete</Event></QueueConfiguration></NotificationConfiguration>"#;
    h.api
        .call(
            ServiceId::S3,
            Request::put("/shop-events?notification").body(Bytes::from_static(foreign_xml))?,
        )
        .await?;
    let (rev_initial, xml_initial) = h.get_notifications("shop-events").await?;
    assert_eq!(rev_initial, 1);
    assert!(xml_initial.contains("foreign-rule"));

    let s3_trigger_spec = format!(
        r#"{infra_spec}
[triggers.on-upload]
function = "worker"
[triggers.on-upload.source.s3]
bucket = "events"
events = ["s3:ObjectCreated:Put"]
prefix = "in/"
"#
    );
    let trigger_addr = ResourceAddr::new(ResourceKind::Trigger, "on-upload");

    // 1) Missing permission: fails DryRun with actionable error, does not mark active or change notifications.
    let missing_report = h.apply_spec(&s3_trigger_spec).await?;
    let failed = missing_report
        .failed
        .as_ref()
        .expect("missing permission must fail apply");
    assert_eq!(failed.addr, trigger_addr);
    assert!(
        failed.error.contains("AddPermission"),
        "expected actionable AddPermission error, got: {}",
        failed.error
    );
    assert!(
        !h.state
            .load(&target())
            .await?
            .inventory()
            .contains_key(&trigger_addr)
    );
    assert_eq!(h.get_notifications("shop-events").await?.0, rev_initial);

    // 2) Mismatched bucket ARN: still fails DryRun, notifications unchanged.
    h.add_s3_permission(
        "worker",
        "wrong-bucket",
        "arn:aws:s3:::other-bucket",
        "root",
    )
    .await?;
    let wrong_bucket = h.apply_spec(&s3_trigger_spec).await?;
    assert!(wrong_bucket.failed.is_some());
    assert_eq!(h.get_notifications("shop-events").await?.0, rev_initial);

    // 3) Mismatched source account: still fails DryRun, notifications unchanged.
    h.add_s3_permission(
        "worker",
        "wrong-account",
        "arn:aws:s3:::shop-events",
        "other-account",
    )
    .await?;
    let wrong_acct = h.apply_spec(&s3_trigger_spec).await?;
    assert!(wrong_acct.failed.is_some());
    assert_eq!(h.get_notifications("shop-events").await?.0, rev_initial);

    // 4) Function owner provisions exact permission via public AddPermission API.
    h.add_s3_permission("worker", "exact-bucket", "arn:aws:s3:::shop-events", "root")
        .await?;
    let policy_before = h.get_policy("worker").await?;

    // 5) Normal retry after provisioning succeeds with exactly one owned rule + preserved foreign rule.
    let ok_report = h.apply_spec(&s3_trigger_spec).await?;
    assert!(ok_report.is_success(), "{ok_report:?}");
    let (rev_after, xml_after) = h.get_notifications("shop-events").await?;
    assert_eq!(rev_after, rev_initial + 1);
    assert!(xml_after.contains("foreign-rule"), "{xml_after}");
    assert_eq!(
        xml_after.matches("stack:shop:on-upload").count(),
        1,
        "{xml_after}"
    );

    // 6) Exercise actual signed S3 object event delivery through Agent outbox -> gw-function -> V8!
    h.api
        .call(
            ServiceId::S3,
            Request::put("/shop-events/in/photo.png").body(Bytes::from_static(b"png-bytes"))?,
        )
        .await?;
    let dispatcher = h.agent.s3_event_dispatcher().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut delivered = Vec::new();
    while tokio::time::Instant::now() < deadline {
        dispatcher.drain_all_shards_once()?;
        delivered = h.receive_sqs("shop-delivered").await?;
        if !delivered.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        delivered.len(),
        1,
        "expected S3 event delivery to invoke worker"
    );
    assert!(
        delivered[0]["Body"]
            .as_str()
            .unwrap()
            .contains("in%2Fphoto.png"),
        "{:?}",
        delivered[0]
    );

    // 7) Drift repair: out-of-band deletion removes stack rule while keeping foreign rule.
    h.api
        .call(
            ServiceId::S3,
            Request::put("/shop-events?notification").body(Bytes::from_static(foreign_xml))?,
        )
        .await?;
    let (rev_drifted, xml_drifted) = h.get_notifications("shop-events").await?;
    assert!(!xml_drifted.contains("stack:shop:on-upload"));
    assert!(xml_drifted.contains("foreign-rule"));

    let repaired = h.apply_spec(&s3_trigger_spec).await?;
    assert!(repaired.is_success(), "{repaired:?}");
    let (rev_repaired, xml_repaired) = h.get_notifications("shop-events").await?;
    assert_eq!(rev_repaired, rev_drifted + 1);
    assert_eq!(xml_repaired.matches("stack:shop:on-upload").count(), 1);
    assert!(xml_repaired.contains("foreign-rule"));
    assert_eq!(h.get_policy("worker").await?, policy_before);

    // 8) Prune: removing trigger from spec removes only stack rule; foreign rule & external policy survive!
    let pruned = h.apply_spec(&infra_spec).await?;
    assert!(pruned.is_success(), "{pruned:?}");
    let (rev_pruned, xml_pruned) = h.get_notifications("shop-events").await?;
    assert_eq!(rev_pruned, rev_repaired + 1);
    assert!(!xml_pruned.contains("stack:shop:on-upload"), "{xml_pruned}");
    assert!(xml_pruned.contains("foreign-rule"), "{xml_pruned}");
    assert_eq!(h.get_policy("worker").await?, policy_before);

    h.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac4_on_failure_routes_to_explicit_dlq_or_default_dlq() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, key) = h
        .upload_code(
            "failing.zip",
            r#"exports.handler = async () => { throw new Error("boom-from-handler"); };"#,
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &key);
    let spec = format!(
        r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
{fn_block}
[queues.dlq]
name = "shop-dlq"

[triggers.sched-dlq]
function = "worker"
onFailure = "dlq"
[triggers.sched-dlq.source.schedule]
expression = "rate(1 minute)"

[triggers.sched-default]
function = "worker"
[triggers.sched-default.source.schedule]
expression = "rate(2 minutes)"
"#
    );
    let r = h.apply_spec(&spec).await?;
    assert!(r.is_success(), "{r:?}");

    let rec = h.state.load(&target()).await?;
    let dlq_uuid = rec.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "sched-dlq")]
        .id
        .0
        .clone();
    let default_uuid = rec.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "sched-default")]
        .id
        .0
        .clone();

    // Drive deterministic schedule firing with a manual clock advanced by 3 minutes.
    let clock = Arc::new(ManualClock::new(now_ms()));
    clock.advance(180_000);
    let owner = "test-schedule-poller".to_owned();
    let poller =
        ScheduleEventSourcePoller::with_clock(h.fn_service.clone(), owner.clone(), clock.clone());
    let cancel = CancellationToken::new();
    for uuid in [&dlq_uuid, &default_uuid] {
        let mapping = h
            .fn_service
            .metadata()
            .acquire_or_renew_esm_lease(function::ports::EsmLeaseRequest {
                namespace: "root",
                uuid,
                owner: &owner,
                now_ms: clock.now_ms(),
                ttl_ms: 30_000,
            })
            .await?
            .expect("acquired schedule lease");
        let outcome = poller.poll_once(&mapping, &cancel).await;
        assert!(
            matches!(outcome, PollOutcome::Processed { .. }),
            "expected schedule to fire: {outcome:?}"
        );
    }

    // Wait for AsyncWorkerPool to exhaust retries and route both terminal failures.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut dlq_msgs = Vec::new();
    let mut default_dlq = Vec::new();
    while tokio::time::Instant::now() < deadline {
        if dlq_msgs.is_empty() {
            dlq_msgs = h.receive_sqs("shop-dlq").await?;
        }
        if default_dlq.is_empty() {
            default_dlq = h.list_dead_letters("worker").await?;
        }
        if !dlq_msgs.is_empty() && !default_dlq.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        dlq_msgs.len(),
        1,
        "expected failure record in explicit onFailure DLQ"
    );
    let dlq_body: Value = serde_json::from_str(dlq_msgs[0]["Body"].as_str().unwrap())?;
    assert_eq!(dlq_body["requestContext"]["condition"], "RetriesExhausted");
    assert!(
        dlq_body["responsePayload"]["errorMessage"]
            .as_str()
            .unwrap()
            .contains("boom-from-handler"),
        "{dlq_body}"
    );

    assert_eq!(
        default_dlq.len(),
        1,
        "expected failure record without onFailure in default DLQ"
    );
    assert_eq!(default_dlq[0]["function_name"], "worker");
    assert!(
        default_dlq[0]["request_id"]
            .as_str()
            .unwrap()
            .starts_with(&default_uuid),
        "{:?}",
        default_dlq[0]
    );

    h.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac5_changing_source_table_is_create_before_delete_replace_without_event_loss() -> TestResult
{
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, key) = h
        .upload_code(
            "stream_worker.zip",
            r#"
exports.handler = async (event) => {
    for (const r of event.Records ?? []) {
        const pk = r.dynamodb?.Keys?.pk?.S ?? "unknown";
        const resp = await gamja.fetchInternal("sqs", "/", {
            method: "POST",
            headers: {
                "content-type": "application/x-amz-json-1.0",
                "x-amz-target": "AmazonSQS.SendMessage",
            },
            body: JSON.stringify({
                QueueUrl: "/root/shop-sink",
                MessageBody: JSON.stringify({ pk }),
            }),
        });
        if (!resp.ok) throw new Error("sqs send failed: " + resp.status + " " + await resp.text());
    }
    return { count: (event.Records ?? []).length };
};
"#,
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &key);
    let spec_for = |source_table: &str| {
        format!(
            r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
{fn_block}
[tables.orders_a]
name = "shop-orders-a"
deletionPolicy = "delete"
partitionKey = {{ name = "pk", type = "S" }}
stream = "newAndOldImages"

[tables.orders_b]
name = "shop-orders-b"
deletionPolicy = "delete"
partitionKey = {{ name = "pk", type = "S" }}
stream = "newAndOldImages"

[queues.sink]
name = "shop-sink"

[triggers.on-stream]
function = "worker"
[triggers.on-stream.source.tableStream]
table = "{source_table}"
startingPosition = "trimHorizon"
"#
        )
    };

    assert!(h.apply_spec(&spec_for("orders_a")).await?.is_success());
    let trigger_addr = ResourceAddr::new(ResourceKind::Trigger, "on-stream");
    let old_uuid = h.state.load(&target()).await?.inventory()[&trigger_addr]
        .id
        .0
        .clone();

    // Write event to orders_a and poll stream once.
    h.put_table_item("shop-orders-a", "a-1").await?;
    let owner = "stream-poller-1".to_owned();
    let poller = TableStreamPoller::new(
        h.fn_service.clone(),
        function::esm::EsmSupervisorConfig::from_gateway(owner.clone(), 4),
    );
    let cancel = CancellationToken::new();
    let old_mapping = h
        .fn_service
        .metadata()
        .acquire_or_renew_esm_lease(function::ports::EsmLeaseRequest {
            namespace: "root",
            uuid: &old_uuid,
            owner: &owner,
            now_ms: now_ms(),
            ttl_ms: 30_000,
        })
        .await?
        .unwrap();
    let out_a = poller.poll_once(&old_mapping, &cancel).await;
    assert!(matches!(out_a, PollOutcome::Processed { .. }), "{out_a:?}");

    // Change trigger's source table from orders_a to orders_b -> must plan as Replace.
    let spec_b = spec_for("orders_b");
    let replace_plan = h.plan_spec(&spec_b).await?;
    let change = replace_plan
        .changes
        .iter()
        .find(|c| c.addr == trigger_addr)
        .unwrap();
    assert_eq!(change.action, ChangeAction::Replace);

    // Write an event to orders_b before applying the replacement.
    h.put_table_item("shop-orders-b", "b-1").await?;

    // Apply replacement and verify Create-Before-Delete ordering from actual signed requests!
    h.log.take();
    let replaced = h.apply_spec(&spec_b).await?;
    assert!(replaced.is_success(), "{replaced:?}");
    let requests = h.log.take();
    let create_pos = requests
        .iter()
        .position(|(m, p, a)| {
            m == "POST"
                && p == "/2015-03-31/event-source-mappings"
                && matches!(a, Some(Action::Create))
        })
        .expect("expected signed ESM create during Replace");
    let delete_pos = requests
        .iter()
        .position(|(m, p, a)| {
            m == "DELETE"
                && p == &format!("/2015-03-31/event-source-mappings/{old_uuid}")
                && matches!(a, Some(Action::Delete(id)) if id == &old_uuid)
        })
        .expect("expected signed ESM delete during Replace");
    assert!(
        create_pos < delete_pos,
        "CreateBeforeDelete violated: create at {create_pos}, delete at {delete_pos}"
    );

    let new_uuid = h.state.load(&target()).await?.inventory()[&trigger_addr]
        .id
        .0
        .clone();
    assert_ne!(new_uuid, old_uuid);
    assert!(
        h.get_esm(&old_uuid).await.is_err(),
        "old ESM must be deleted"
    );
    let new_live = h.get_esm(&new_uuid).await?;
    assert_eq!(new_live["State"], "Enabled");

    // Poll new mapping and verify both a-1 and b-1 arrived in sink (zero events lost).
    let new_mapping = h
        .fn_service
        .metadata()
        .acquire_or_renew_esm_lease(function::ports::EsmLeaseRequest {
            namespace: "root",
            uuid: &new_uuid,
            owner: &owner,
            now_ms: now_ms(),
            ttl_ms: 30_000,
        })
        .await?
        .unwrap();
    let out_b = poller.poll_once(&new_mapping, &cancel).await;
    assert!(matches!(out_b, PollOutcome::Processed { .. }), "{out_b:?}");

    let mut received_pks = Vec::new();
    for msg in h.receive_sqs("shop-sink").await? {
        let body: Value = serde_json::from_str(msg["Body"].as_str().unwrap())?;
        received_pks.push(body["pk"].as_str().unwrap().to_owned());
    }
    assert!(received_pks.contains(&"a-1".to_owned()), "{received_pks:?}");
    assert!(received_pks.contains(&"b-1".to_owned()), "{received_pks:?}");

    h.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_trigger_verification_rejects_stale_lease_mismatches_conflicts_and_verifies_exact_retry()
-> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, key) = h
        .upload_code("verify.zip", "exports.handler = async () => true;")
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &key);
    let infra_spec = format!(
        r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
{fn_block}
[buckets.events]
name = "shop-events"
deletionPolicy = "delete"

[queues.jobs]
name = "shop-jobs"

[queues.other]
name = "shop-other"
"#
    );
    assert!(h.apply_spec(&infra_spec).await?.is_success());
    h.add_s3_permission("worker", "allow-events", "arn:aws:s3:::shop-events", "root")
        .await?;

    let fn_id = h.state.load(&target()).await?.inventory()
        [&ResourceAddr::new(ResourceKind::Function, "worker")]
        .id
        .0
        .clone();
    let source_arn = "arn:gamja:sqs:us-east-1:root:shop-jobs";

    // Acquire a lease, then release it to get a guaranteed stale lease token.
    let stale_lease = h
        .state
        .acquire_lease(&target(), "stale", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    h.state.release_lease(&target(), &stale_lease).await?;

    let lease = h
        .state
        .acquire_lease(&target(), "active", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;

    let create_body = Bytes::from(serde_json::to_vec(&json!({
        "EventSourceArn": source_arn,
        "FunctionName": "worker",
        "Enabled": true,
        "BatchSize": 5,
    }))?);
    let create_ctx = MutationContext {
        target: target(),
        lease: lease.clone(),
        kind: Kind::EventSourceMapping,
        logical: "sec-esm".into(),
        name: "worker".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "aa".repeat(32),
        dependencies: BTreeMap::from([
            ("sourceArn".into(), source_arn.into()),
            ("functionId".into(), fn_id.clone()),
        ]),
        payload: model::ChunkId::from_bytes(&create_body).0,
    };

    // 1) Stale lease rejected on ESM Create.
    let mut bad_lease = create_ctx.clone();
    bad_lease.lease = stale_lease.clone();
    assert!(
        h.api
            .stack_resource(
                &bad_lease,
                Request::post("/2015-03-31/event-source-mappings")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(create_body.clone())?,
            )
            .await
            .is_err()
    );

    // 2) Mismatched functionId rejected on ESM Create.
    let mut bad_fn_id = create_ctx.clone();
    bad_fn_id.operation_id = "ab".repeat(32);
    bad_fn_id
        .dependencies
        .insert("functionId".into(), "wrong-instance-id".into());
    assert!(
        h.api
            .stack_resource(
                &bad_fn_id,
                Request::post("/2015-03-31/event-source-mappings")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(create_body.clone())?,
            )
            .await
            .is_err()
    );

    // 3) Valid signed ESM Create succeeds.
    let created = h
        .api
        .stack_resource(
            &create_ctx,
            Request::post("/2015-03-31/event-source-mappings")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(create_body.clone())?,
        )
        .await?;
    let ServiceReply::Published(uuid) = stack_rpc::decode(&created.body)? else {
        panic!("expected Published(uuid)");
    };

    // 4) Exact retry of ESM Create returns same UUID without duplicate.
    let retried = h
        .api
        .stack_resource(
            &create_ctx,
            Request::post("/2015-03-31/event-source-mappings")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(create_body.clone())?,
        )
        .await?;
    assert!(matches!(
        stack_rpc::decode::<ServiceReply>(&retried.body)?,
        ServiceReply::Published(ref id) if id == &uuid
    ));
    assert_eq!(h.list_esms("worker").await?.len(), 1);

    // 5) Conflicting retry (same operation_id, different body) is rejected!
    let alt_body = Bytes::from(serde_json::to_vec(&json!({
        "EventSourceArn": source_arn,
        "FunctionName": "worker",
        "Enabled": false,
        "BatchSize": 5,
    }))?);
    let mut conflicting = create_ctx.clone();
    conflicting.payload = model::ChunkId::from_bytes(&alt_body).0;
    assert!(
        h.api
            .stack_resource(
                &conflicting,
                Request::post("/2015-03-31/event-source-mappings")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(alt_body)?,
            )
            .await
            .is_err()
    );

    // 6) Update rejecting FunctionName change, wrong sourceArn, wrong UUID, and stale lease.
    let bad_update_fn = Bytes::from(serde_json::to_vec(&json!({
        "FunctionName": "worker",
        "Enabled": false,
    }))?);
    let bad_upd_fn_ctx = MutationContext {
        target: target(),
        lease: lease.clone(),
        kind: Kind::EventSourceMapping,
        logical: "sec-esm".into(),
        name: "worker".into(),
        action: Action::Update(uuid.clone()),
        expected_revision: None,
        operation_id: "b1".repeat(32),
        dependencies: BTreeMap::from([
            ("sourceArn".into(), source_arn.into()),
            ("functionId".into(), fn_id.clone()),
        ]),
        payload: model::ChunkId::from_bytes(&bad_update_fn).0,
    };
    assert!(
        h.api
            .stack_resource(
                &bad_upd_fn_ctx,
                Request::put(format!("/2015-03-31/event-source-mappings/{uuid}"))
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(bad_update_fn)?,
            )
            .await
            .is_err()
    );

    let upd_body = Bytes::from(serde_json::to_vec(
        &json!({"Enabled": false, "BatchSize": 3}),
    )?);
    let upd_ctx = MutationContext {
        target: target(),
        lease: lease.clone(),
        kind: Kind::EventSourceMapping,
        logical: "sec-esm".into(),
        name: "worker".into(),
        action: Action::Update(uuid.clone()),
        expected_revision: None,
        operation_id: "b2".repeat(32),
        dependencies: BTreeMap::from([
            ("sourceArn".into(), source_arn.into()),
            ("functionId".into(), fn_id.clone()),
        ]),
        payload: model::ChunkId::from_bytes(&upd_body).0,
    };
    // Wrong sourceArn rejected.
    let mut wrong_src = upd_ctx.clone();
    wrong_src.operation_id = "b3".repeat(32);
    wrong_src.dependencies.insert(
        "sourceArn".into(),
        "arn:gamja:sqs:us-east-1:root:shop-other".into(),
    );
    assert!(
        h.api
            .stack_resource(
                &wrong_src,
                Request::put(format!("/2015-03-31/event-source-mappings/{uuid}"))
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(upd_body.clone())?,
            )
            .await
            .is_err()
    );

    // Valid Update + exact retry.
    let updated = h
        .api
        .stack_resource(
            &upd_ctx,
            Request::put(format!("/2015-03-31/event-source-mappings/{uuid}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(upd_body.clone())?,
        )
        .await?;
    assert!(matches!(
        stack_rpc::decode::<ServiceReply>(&updated.body)?,
        ServiceReply::Published(ref id) if id == &uuid
    ));
    let updated_retry = h
        .api
        .stack_resource(
            &upd_ctx,
            Request::put(format!("/2015-03-31/event-source-mappings/{uuid}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(upd_body.clone())?,
        )
        .await?;
    assert!(matches!(
        stack_rpc::decode::<ServiceReply>(&updated_retry.body)?,
        ServiceReply::Published(ref id) if id == &uuid
    ));

    // Destroy lease rejects ESM Create and Update, but allows ESM Delete!
    h.state.release_lease(&target(), &lease).await?;
    let destroy_state = h.state.clone().managed("cli".into(), false, true);
    let destroy_lease = destroy_state
        .acquire_lease(&target(), "destroy", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    let mut destroy_upd = upd_ctx.clone();
    destroy_upd.lease = destroy_lease.clone();
    destroy_upd.operation_id = "b4".repeat(32);
    assert!(
        h.api
            .stack_resource(
                &destroy_upd,
                Request::put(format!("/2015-03-31/event-source-mappings/{uuid}"))
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(upd_body)?,
            )
            .await
            .is_err()
    );

    let del_ctx = MutationContext {
        target: target(),
        lease: destroy_lease.clone(),
        kind: Kind::EventSourceMapping,
        logical: "sec-esm".into(),
        name: "worker".into(),
        action: Action::Delete(uuid.clone()),
        expected_revision: None,
        operation_id: "c1".repeat(32),
        dependencies: BTreeMap::from([("sourceArn".into(), source_arn.into())]),
        payload: model::ChunkId::from_bytes(b"").0,
    };
    let deleted = h
        .api
        .stack_resource(
            &del_ctx,
            Request::delete(format!("/2015-03-31/event-source-mappings/{uuid}"))
                .body(Bytes::new())?,
        )
        .await?;
    assert!(matches!(
        stack_rpc::decode::<ServiceReply>(&deleted.body)?,
        ServiceReply::Published(ref id) if id == &uuid
    ));
    // Exact retry of ESM Delete succeeds even after row removal!
    let deleted_retry = h
        .api
        .stack_resource(
            &del_ctx,
            Request::delete(format!("/2015-03-31/event-source-mappings/{uuid}"))
                .body(Bytes::new())?,
        )
        .await?;
    assert!(matches!(
        stack_rpc::decode::<ServiceReply>(&deleted_retry.body)?,
        ServiceReply::Published(ref id) if id == &uuid
    ));
    destroy_state
        .release_lease(&target(), &destroy_lease)
        .await?;

    // S3 notification signed security checks: stale lease, changed bucketGeneration,
    // unrelated rule edit, conflicting retry, and exact retry.
    let foreign_xml = br#"<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>foreign-q</Id><Queue>arn:aws:sqs:us-east-1:000000000000:shop-other</Queue><Event>s3:ObjectRemoved:Delete</Event></QueueConfiguration></NotificationConfiguration>"#;
    h.api
        .call(
            ServiceId::S3,
            Request::put("/shop-events?notification").body(Bytes::from_static(foreign_xml))?,
        )
        .await?;
    let head = h
        .api
        .call(
            ServiceId::S3,
            Request::head("/shop-events").body(Bytes::new())?,
        )
        .await?;
    let bucket_id = head.headers[headers::RESOURCE_INCARNATION]
        .to_str()?
        .to_owned();
    let bucket_gen = head.headers[headers::BUCKET_OWNER_GENERATION]
        .to_str()?
        .to_owned();

    let s3_lease = h
        .state
        .acquire_lease(&target(), "s3-sec", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    let merged_cfg = contracts::notification::BucketNotificationConfig {
        queue_configurations: vec![contracts::notification::BucketNotificationRule {
            id: Some("foreign-q".into()),
            queue_arn: "arn:gamja:sqs:us-east-1:root:shop-other".into(),
            events: vec!["s3:ObjectRemoved:Delete".into()],
            prefix: None,
            suffix: None,
        }],
        function_configurations: vec![contracts::notification::FunctionNotificationRule {
            id: Some("stack:shop:sec-s3".into()),
            function_arn: "arn:gamja:function:us-east-1:root:function:worker".into(),
            events: vec!["s3:ObjectCreated:Put".into()],
            prefix: None,
            suffix: None,
            bucket_generation: None,
        }],
    };
    let merged_body = Bytes::from(serde_json::to_vec(&merged_cfg)?);
    let s3_ctx = MutationContext {
        target: target(),
        lease: s3_lease.clone(),
        kind: Kind::Trigger,
        logical: "sec-s3".into(),
        name: "shop-events".into(),
        action: Action::Create,
        expected_revision: Some(1),
        operation_id: "d1".repeat(32),
        dependencies: BTreeMap::from([
            ("bucket".into(), bucket_id.clone()),
            ("bucketGeneration".into(), bucket_gen.clone()),
        ]),
        payload: model::ChunkId::from_bytes(&merged_body).0,
    };

    // Changed bucketGeneration rejected.
    let mut wrong_gen = s3_ctx.clone();
    wrong_gen
        .dependencies
        .insert("bucketGeneration".into(), "999999".into());
    assert!(
        h.api
            .stack_resource(
                &wrong_gen,
                Request::put("/shop-events?notification").body(merged_body.clone())?,
            )
            .await
            .is_err()
    );

    // Unrelated rule edit (dropping foreign-q) rejected with 409 Conflict!
    let mut dropped_foreign = merged_cfg.clone();
    dropped_foreign.queue_configurations.clear();
    let dropped_body = Bytes::from(serde_json::to_vec(&dropped_foreign)?);
    let mut edit_foreign_ctx = s3_ctx.clone();
    edit_foreign_ctx.operation_id = "d2".repeat(32);
    edit_foreign_ctx.payload = model::ChunkId::from_bytes(&dropped_body).0;
    assert!(matches!(
        h.api
            .stack_resource(
                &edit_foreign_ctx,
                Request::put("/shop-events?notification").body(dropped_body)?,
            )
            .await,
        Err(PublicApiError::Response {
            status: StatusCode::CONFLICT,
            ..
        })
    ));

    // Stale lease rejected.
    let mut s3_stale = s3_ctx.clone();
    s3_stale.lease = stale_lease;
    assert!(
        h.api
            .stack_resource(
                &s3_stale,
                Request::put("/shop-events?notification").body(merged_body.clone())?,
            )
            .await
            .is_err()
    );

    // Valid S3 PUT + exact retry + conflicting retry rejected.
    let s3_ok = h
        .api
        .stack_resource(
            &s3_ctx,
            Request::put("/shop-events?notification").body(merged_body.clone())?,
        )
        .await?;
    assert!(matches!(
        stack_rpc::decode::<ServiceReply>(&s3_ok.body)?,
        ServiceReply::Published(ref id) if id == &bucket_id
    ));
    let s3_retry = h
        .api
        .stack_resource(
            &s3_ctx,
            Request::put("/shop-events?notification").body(merged_body.clone())?,
        )
        .await?;
    assert!(matches!(
        stack_rpc::decode::<ServiceReply>(&s3_retry.body)?,
        ServiceReply::Published(ref id) if id == &bucket_id
    ));
    let mut s3_alt = merged_cfg.clone();
    s3_alt.function_configurations[0].events = vec!["s3:ObjectCreated:*".into()];
    let s3_alt_body = Bytes::from(serde_json::to_vec(&s3_alt)?);
    let mut s3_conflict = s3_ctx.clone();
    s3_conflict.payload = model::ChunkId::from_bytes(&s3_alt_body).0;
    assert!(
        h.api
            .stack_resource(
                &s3_conflict,
                Request::put("/shop-events?notification").body(s3_alt_body)?,
            )
            .await
            .is_err()
    );

    let (rev_final, xml_final) = h.get_notifications("shop-events").await?;
    assert_eq!(rev_final, 2);
    assert!(xml_final.contains("foreign-q"));
    assert!(xml_final.contains("stack:shop:sec-s3"));
    h.state.release_lease(&target(), &s3_lease).await?;

    h.shutdown().await;
    Ok(())
}
