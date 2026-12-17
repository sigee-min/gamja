//! End-to-end tests for Phase S9 (#1508): Event Trigger Drivers (SQS, S3 Object Events,
//! Table Streams, Schedules) with OnFailure Routing, signed commit fencing, crash resume,
//! and S3 destination authorization prerequisite.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "integration/cluster.rs"]
mod cluster;
#[path = "integration/stack_support.rs"]
mod stack_support;

use async_trait::async_trait;
use auth::authz::{ActorAuthority, UpsertNamespaceInput};
use bytes::Bytes;
use cluster::LeafIssuer;
use contracts::{
    headers,
    stack_rpc::{
        self,
        mutation::{Action, Kind, MutationContext, ServiceReply},
    },
    table::PlatformTableClient,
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
use gamja_console::{ConsoleAdminNode, ConsoleConfig, ConsoleUserNode};
use gamja_controller::ControllerNode;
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
        ClusterTlsReloader, PeerRole, function_events::HttpFunctionEventInvoker,
        test_support::id_vault::MockIdVault,
    },
    sigv4::GatewaySigV4Authorizer,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use model::time::{Clock, now_ms};
use parking_lot::Mutex;
use rawzip::ZipArchiveWriter;
use serde_json::{Value, json};
use stack::engine::*;
use stack_client::{DriverSet, StackRegistryClient};
use stack_support::{
    FixtureClock, StackRegistryServer, StaticCreds, ensure_auth_tables, lower_root_graph,
    mint_operator_sts,
};
use std::{
    collections::BTreeMap,
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    http_client::{HttpClient, HttpClientConfig, HttpRequest},
    public_client::{
        PublicApiError, PublicClient, RequestSigner, ServiceId, credentials::Credentials,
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
    lower_root_graph(toml, REGION)
}

struct StopTask {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<model::Result<()>>>,
}

impl StopTask {
    async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for StopTask {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Ordered teardown: `workers` cancel before `agent` stops so `AsyncWorkerPool` never polls a
/// closed RPC port; `agent` stops its S3 event dispatcher before `fn_server` stops so outbox
/// threads never log `Connect` errors on normal exit or unwind.
struct StackHarness {
    workers: Option<AsyncWorkerPool>,
    front: Option<StopTask>,
    registry: Option<StackRegistryServer>,
    edge_data: Option<EdgeUnderTest>,
    edge_control: Option<EdgeUnderTest>,
    console: Option<ConsoleAdminNode>,
    console_user: Option<ConsoleUserNode>,
    s3: Option<S3GatewayNode>,
    table: Option<TableGatewayNode>,
    sqs: Option<SqsGatewayNode>,
    _id_vault: MockIdVault,
    fn_service: Arc<GatewayService>,
    dlq_queue: Arc<SqsAsyncInvocationQueue>,
    api: Arc<PublicClient>,
    log: Arc<RequestLog>,
    state: StackRegistryClient,
    drivers: DriverRegistry,
    _authority: Arc<auth::Authority>,
    _fn_pool: AgentPool,
    agent: Option<AgentNode>,
    fn_server: Option<StopTask>,
    ctrl: Option<ControllerNode>,
    _dir: tempfile::TempDir,
    code_bucket: String,
}

impl Drop for StackHarness {
    fn drop(&mut self) {
        drop(self.workers.take());
        if let Some(agent) = &self.agent
            && let Some(dispatcher) = agent.s3_event_dispatcher()
        {
            dispatcher.set_function_invoker(None);
        }
    }
}

impl StackHarness {
    async fn start() -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let (ctrl, ca_root, ctrl_seed) = cluster::controller(&dir)?;
        let pki = LeafIssuer::new(dir.path(), &ca_root, 100);
        let clock = Arc::new(FixtureClock::new(now_ms() / 1000 * 1000));

        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let front_listener = TcpListener::bind(bind).await?;
        let front_addr = front_listener.local_addr()?;
        let origin = format!("http://{front_addr}");

        let agent_tls = pki.write_leaf(PeerRole::Agent, "agent-1")?;
        let mut agent_cfg = replicated_pair::k4_agent_cfg(
            "agent-1",
            "rack-a",
            &dir.path().join("data"),
            bind,
            false,
            256,
        );
        agent_cfg.security.tls_dir = None;
        // Single agent serves 6 gateways, AsyncWorkerPool long-poll, security-sync loops, and
        // 16-way parallel stack::engine describe; size RPC workers to the full 32-worker cap
        // instead of k4_agent_cfg's 4 (which shrinks to 8 workers on 4-vCPU CI runners).
        agent_cfg.network.max_blocking_workers = 16;
        agent_cfg.cluster = Some(toml::from_str(&format!(
            "controller_seeds = [{ctrl_seed:?}]\npki_dir = {agent_tls:?}"
        ))?);
        let agent = AgentNode::start_with_clock(agent_cfg, clock.clone())?;
        let agent_addr = agent.rpc_addr();

        let (ctrl_cert, ctrl_key) = pki.material(PeerRole::Controller, "ctrl-client")?;
        let ctrl_pool = transport::DirectPeerPool::new_mtls(pki.ca_bytes(), &ctrl_cert, &ctrl_key)?;
        let platform = PlatformTableClient::from_unified(Arc::new(
            ctrl_pool
                .table_client(agent_addr, Duration::from_secs(30))?
                .with_platform(),
        ));
        ensure_auth_tables(&platform)?;

        let mut auth_cfg = auth::Config::new(&origin)?;
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password = Some(ADMIN_PASSWORD.to_owned().into());
        let authority = auth::Authority::new(platform.clone(), auth_cfg).await?;
        authority.authz_store().upsert_namespace(
            &ActorAuthority::root(),
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        let admin = authority
            .local_login(
                Ipv4Addr::LOCALHOST.into(),
                "admin",
                ADMIN_PASSWORD.to_owned().into(),
            )
            .await?;
        let creds = Arc::new(StaticCreds(
            mint_operator_sts(&authority, &admin, "stack-operator", "*").await?,
        ));

        let console_listener = TcpListener::bind(bind).await?;
        let console_addr = console_listener.local_addr()?;
        let console_cfg = ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bootstrap: Some(transport::BootstrapSettings {
                    controller_seeds: vec![ctrl_seed.clone()],
                    pki_dir: Some(pki.write_leaf(PeerRole::Console, "console-admin-1")?),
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
        let user_console_cfg = ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bootstrap: Some(transport::BootstrapSettings {
                    controller_seeds: vec![ctrl_seed.clone()],
                    pki_dir: Some(pki.write_leaf(PeerRole::Console, "console-user-1")?),
                    node_id: Some("console-user-1".into()),
                    ..Default::default()
                }),
                ..gateway_kit::BaseConfig::with_bind(bind)
            },
            public_origin: origin.clone(),
            allow_insecure_loopback: true,
            ..Default::default()
        };
        let console_user = ConsoleUserNode::start(user_console_cfg).await?;

        let fn_listener = TcpListener::bind(bind).await?;
        let fn_addr = fn_listener.local_addr()?;

        let mut table_cfg = TableGatewayConfig::default();
        let mut sqs_cfg = SqsGatewayConfig::default();
        let mut s3_cfg = S3GatewayConfig {
            function_endpoint: Some(format!("https://{fn_addr}")),
            ..Default::default()
        };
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
            (
                &mut s3_cfg.base,
                &mut s3_cfg.access.auth,
                PeerRole::GatewayS3,
                "gw-s3-1",
            ),
        ] {
            base.bind = bind;
            base.metrics_bind = None;
            base.bootstrap = Some(transport::BootstrapSettings {
                agent_addr: Some(agent_addr.to_string()),
                tls_dir: Some(pki.write_leaf(role, name)?),
                ..Default::default()
            });
            auth_s.public_origin = origin.clone();
            auth_s.allow_insecure_loopback = true;
        }
        let table_node = TableGatewayNode::start_with_clock(table_cfg, clock.clone()).await?;
        let sqs_node = SqsGatewayNode::start_with_clock(sqs_cfg, clock.clone()).await?;
        let id_vault = MockIdVault::spawn(
            authority.clone(),
            pki.tls_slot(PeerRole::IdVault, "id-vault-1")?,
        )
        .await;
        let s3_node = S3GatewayNode::start_with_clock(s3_cfg, clock.clone()).await?;

        let (fn_cert, fn_key) = pki.material(PeerRole::GatewayFunction, "gw-function-1")?;
        let fn_pool = AgentPool::direct(
            AgentEndpoint::direct(agent_addr),
            AgentPoolConfig::mtls(pki.ca_bytes(), &fn_cert, &fn_key)?,
        )?;
        let fn_tls =
            ClusterTlsReloader::new().install_material(&fn_cert, &fn_key, pki.ca_bytes())?;
        let fn_tables = fn_pool.platform_tables();
        let metadata =
            tokio::task::spawn_blocking(move || PlatformFunctionMetadataStore::new(fn_tables))
                .await??;
        let objects = Arc::new(fn_pool.pooled_objects(None, Some("protocol:function"))?);
        let sqs_port: Arc<dyn contracts::sqs::SqsPort> = Arc::new(fn_pool.sqs_client()?);
        let dlq_queue = Arc::new(SqsAsyncInvocationQueue::ensure(sqs_port, REGION).await?);
        let async_queue: Arc<dyn AsyncInvocationQueue> = dlq_queue.clone();

        let edge_data = EdgeUnderTest::start(
            EdgeRole::Data,
            pki.tls_slot(PeerRole::Edge, "edge-data-1")?,
            |up| {
                up.gw_s3 = UpstreamTarget::new(s3_node.s3_addr().to_string(), "localhost");
                up.gw_table = UpstreamTarget::new(table_node.http_addr().to_string(), "localhost");
                up.gw_sqs = UpstreamTarget::new(sqs_node.http_addr().to_string(), "localhost");
                up.gw_function = UpstreamTarget::new(fn_addr.to_string(), "localhost");
                up.user_console =
                    UpstreamTarget::new(console_user.http_addr().to_string(), "localhost");
            },
        )
        .await;
        let edge_control = EdgeUnderTest::start(
            EdgeRole::Control,
            pki.tls_slot(PeerRole::Edge, "edge-ctrl-1")?,
            |up| {
                up.admin_console = UpstreamTarget::new(console_addr.to_string(), "localhost");
            },
        )
        .await;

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

        let invoker = Arc::new(HttpFunctionEventInvoker::new(
            &format!("https://{fn_addr}"),
            Some(pki.tls_slot(PeerRole::Agent, "agent-outbox")?),
        )?);
        invoker.attach_tokio_handle(tokio::runtime::Handle::current());
        agent
            .s3_event_dispatcher()
            .unwrap()
            .set_function_invoker(Some(invoker));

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

        let registry = StackRegistryServer::start(
            agent_addr,
            &pki,
            authority.clone(),
            REGION,
            creds,
            vec![clock],
            b"apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n",
        )
        .await?;
        let state = registry.client.clone();

        let code_bucket = "stack-code-bucket".to_owned();
        api.call(
            ServiceId::S3,
            Request::put(format!("/{code_bucket}")).body(Bytes::new())?,
        )
        .await?;

        Ok(Self {
            workers,
            front: Some(StopTask {
                stop: front_stop,
                task: Some(front_task),
            }),
            registry: Some(registry),
            edge_data: Some(edge_data),
            edge_control: Some(edge_control),
            console: Some(console),
            console_user: Some(console_user),
            s3: Some(s3_node),
            table: Some(table_node),
            sqs: Some(sqs_node),
            _id_vault: id_vault,
            fn_service,
            dlq_queue,
            api,
            log,
            state,
            drivers,
            _authority: authority,
            _fn_pool: fn_pool,
            agent: Some(agent),
            fn_server: Some(StopTask {
                stop: fn_stop,
                task: Some(fn_task),
            }),
            ctrl: Some(ctrl),
            _dir: dir,
            code_bucket,
        })
    }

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

    async fn shutdown(mut self) {
        if let Some(workers) = self.workers.take() {
            workers.shutdown(Duration::from_secs(5)).await;
        }
        if let Some(front) = self.front.take() {
            front.shutdown().await;
        }
        if let Some(reg) = self.registry.take() {
            let _ = reg.shutdown().await;
        }
        if let Some(edge) = self.edge_data.take() {
            edge.stop().await;
        }
        if let Some(edge) = self.edge_control.take() {
            edge.stop().await;
        }
        if let Some(console) = self.console.take() {
            let _ = console.shutdown().await;
        }
        if let Some(console_user) = self.console_user.take() {
            let _ = console_user.shutdown().await;
        }
        if let Some(s3) = self.s3.take() {
            let _ = s3.shutdown().await;
        }
        if let Some(table) = self.table.take() {
            let _ = table.shutdown().await;
        }
        if let Some(sqs) = self.sqs.take() {
            let _ = sqs.shutdown().await;
        }
        if let Some(agent) = self.agent.take() {
            if let Some(d) = agent.s3_event_dispatcher() {
                d.set_function_invoker(None);
            }
            let _ = tokio::task::spawn_blocking(move || agent.shutdown()).await;
        }
        if let Some(fn_srv) = self.fn_server.take() {
            fn_srv.shutdown().await;
        }
        if let Some(ctrl) = self.ctrl.take() {
            let _ = tokio::task::spawn_blocking(move || ctrl.shutdown()).await;
        }
    }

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
        Ok(self.api.call(ServiceId::Lambda, req).await?.json()?)
    }

    async fn list_esms(&self, fn_name: &str) -> TestResult<Vec<Value>> {
        let req = Request::get(format!(
            "/2015-03-31/event-source-mappings?FunctionName={fn_name}"
        ))
        .body(Bytes::new())?;
        let body: Value = self.api.call(ServiceId::Lambda, req).await?.json()?;
        Ok(body["EventSourceMappings"].as_array().unwrap().clone())
    }

    async fn get_esm(&self, uuid: &str) -> Result<Value, PublicApiError> {
        let req = Request::get(format!("/2015-03-31/event-source-mappings/{uuid}"))
            .body(Bytes::new())
            .unwrap();
        Ok(self.api.call(ServiceId::Lambda, req).await?.json().unwrap())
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
        self.receive_sqs_wait(queue_name, 0).await
    }

    async fn receive_sqs_wait(&self, queue_name: &str, wait_secs: u32) -> TestResult<Vec<Value>> {
        let req = Request::post("/")
            .header(headers::amz::TARGET, "AmazonSQS.ReceiveMessage")
            .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
            .body(Bytes::from(serde_json::to_vec(&json!({
                "QueueUrl": format!("/root/{queue_name}"),
                "MaxNumberOfMessages": 10,
                "WaitTimeSeconds": wait_secs,
            }))?))?;
        let body: Value = self.api.call(ServiceId::Sqs, req).await?.json()?;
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
        Ok(serde_json::to_value(resp.dead_letters)?
            .as_array()
            .cloned()
            .unwrap_or_default())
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

    async fn acquire_esm(
        &self,
        uuid: &str,
        owner: &str,
        now: u64,
    ) -> TestResult<function::esm::EventSourceMappingRecord> {
        Ok(self
            .fn_service
            .metadata()
            .acquire_or_renew_esm_lease(function::ports::EsmLeaseRequest {
                namespace: "root",
                uuid,
                owner,
                now_ms: now,
                ttl_ms: 30_000,
            })
            .await?
            .expect("acquired ESM lease"))
    }

    async fn apply_spec(&self, toml: &str) -> TestResult<ApplyReport> {
        Ok(apply(
            &target(),
            &graph(toml),
            &self.state,
            &self.drivers,
            &ApplyOptions::default(),
        )
        .await?)
    }

    async fn plan_spec(&self, toml: &str) -> TestResult<Plan> {
        Ok(plan(
            &target(),
            &graph(toml),
            &self.state,
            &self.drivers,
            &PlanOptions::default(),
        )
        .await?)
    }
}

/// Wrapper over `StackRegistryClient` that injects a crash on `JournalEntry::Committed` for a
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

    assert_eq!(
        h.list_esms("worker").await?.len(),
        3,
        "expected 3 ESMs (SQS, TableStream, Schedule)"
    );
    let (rev, xml) = h.get_notifications("shop-events").await?;
    assert_eq!(rev, 1);
    assert!(xml.contains("stack:shop:on-s3"), "{xml}");

    // Second apply makes zero mutations.
    let plan2 = h.plan_spec(&full_spec).await?;
    assert!(!plan2.has_changes(), "expected NoOp plan: {plan2:?}");
    let r2 = h.apply_spec(&full_spec).await?;
    assert!(r2.is_success(), "{r2:?}");
    assert!(
        r2.applied.is_empty(),
        "second apply must not mutate: {r2:?}"
    );

    // Disabling SQS trigger & updating schedule expression + onFailure are in-place updates.
    let inv = h.state.load(&target()).await?;
    let sqs_uuid_before = inv.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "on-sqs")]
        .id
        .clone();
    let sched_uuid_before = inv.inventory()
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
    assert_eq!(h.get_esm(&sqs_uuid_before.0).await?["State"], "Disabled");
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
    assert!(
        h.get_esm(&sched_uuid_before.0)
            .await?
            .get("DestinationConfig")
            .is_none()
    );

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

    // Re-apply adopts the mapping via receipt recovery without creating a duplicate.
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

    // 1) Missing permission: fails DryRun with actionable AddPermission error, notifications unchanged.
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

    // 2) Mismatched bucket ARN & 3) mismatched source account: both fail DryRun, notifications unchanged.
    for (sid, arn, acct) in [
        ("wrong-bucket", "arn:aws:s3:::other-bucket", "root"),
        ("wrong-account", "arn:aws:s3:::shop-events", "other-account"),
    ] {
        h.add_s3_permission("worker", sid, arn, acct).await?;
        assert!(h.apply_spec(&s3_trigger_spec).await?.failed.is_some());
        assert_eq!(h.get_notifications("shop-events").await?.0, rev_initial);
    }

    // 4-5) Exact owner permission allows retry without mutating policy, preserving foreign rule.
    h.add_s3_permission("worker", "exact-bucket", "arn:aws:s3:::shop-events", "root")
        .await?;
    let policy_before = h.get_policy("worker").await?;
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

    // 6) Signed S3 object event delivery driven by the agent's production outbox dispatcher threads
    // -> gw-function -> AsyncWorkerPool -> V8 -> shop-delivered SQS queue.
    h.api
        .call(
            ServiceId::S3,
            Request::put("/shop-events/in/photo.png").body(Bytes::from_static(b"png-bytes"))?,
        )
        .await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut delivered = Vec::new();
    while delivered.is_empty() && tokio::time::Instant::now() < deadline {
        delivered = h.receive_sqs_wait("shop-delivered", 2).await?;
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

    // 7) Drift repair: out-of-band overwrite drops stack rule; re-apply restores only stack rule.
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

    // 8) Prune: removing trigger removes only stack rule; foreign rule & external policy survive.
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

    let clock = Arc::new(FixtureClock::new(now_ms()));
    clock.advance(180_000);
    let owner = "test-schedule-poller".to_owned();
    let poller =
        ScheduleEventSourcePoller::with_clock(h.fn_service.clone(), owner.clone(), clock.clone());
    let cancel = CancellationToken::new();
    for uuid in [&default_uuid, &dlq_uuid] {
        let mapping = h.acquire_esm(uuid, &owner, clock.now_ms()).await?;
        let outcome = poller.poll_once(&mapping, &cancel).await;
        assert!(
            matches!(outcome, PollOutcome::Processed { .. }),
            "expected schedule to fire: {outcome:?}"
        );
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut dlq_msgs = Vec::new();
    let mut default_dlq = Vec::new();
    while (dlq_msgs.is_empty() || default_dlq.is_empty()) && tokio::time::Instant::now() < deadline
    {
        if dlq_msgs.is_empty() {
            dlq_msgs = h.receive_sqs_wait("shop-dlq", 1).await?;
        }
        if default_dlq.is_empty() {
            default_dlq = h.list_dead_letters("worker").await?;
        }
        if !dlq_msgs.is_empty() && default_dlq.is_empty() {
            tokio::task::yield_now().await;
        }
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

    h.put_table_item("shop-orders-a", "a-1").await?;
    let owner = "stream-poller-1".to_owned();
    let poller = TableStreamPoller::new(
        h.fn_service.clone(),
        function::esm::EsmSupervisorConfig::from_gateway(owner.clone(), 4),
    );
    let cancel = CancellationToken::new();
    let old_mapping = h.acquire_esm(&old_uuid, &owner, now_ms()).await?;
    let out_a = poller.poll_once(&old_mapping, &cancel).await;
    assert!(matches!(out_a, PollOutcome::Processed { .. }), "{out_a:?}");

    let spec_b = spec_for("orders_b");
    let replace_plan = h.plan_spec(&spec_b).await?;
    let change = replace_plan
        .changes
        .iter()
        .find(|c| c.addr == trigger_addr)
        .unwrap();
    assert_eq!(change.action, ChangeAction::Replace);

    h.put_table_item("shop-orders-b", "b-1").await?;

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
    assert_eq!(h.get_esm(&new_uuid).await?["State"], "Enabled");

    let new_mapping = h.acquire_esm(&new_uuid, &owner, now_ms()).await?;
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

    let stale_lease = h
        .state
        .acquire_lease(&target(), "stale", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    h.state.release_lease(&target(), &stale_lease).await?;
    let lease = h
        .state
        .acquire_lease(&target(), "active", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;

    let send_esm = |method: http::Method, path: String, ctx: MutationContext, body: Bytes| {
        let api = h.api.clone();
        async move {
            let mut req = Request::builder().method(method).uri(path);
            if !body.is_empty() {
                req = req.header(http::header::CONTENT_TYPE, "application/json");
            }
            api.stack_resource(&ctx, req.body(body).unwrap()).await
        }
    };
    let esm_ctx =
        |lease: &Lease, action: Action, op_byte: &str, deps: &[(&str, &str)], body: &Bytes| {
            MutationContext {
                target: target(),
                lease: lease.clone(),
                kind: Kind::EventSourceMapping,
                logical: "sec-esm".into(),
                name: "worker".into(),
                action,
                expected_revision: None,
                operation_id: op_byte.repeat(32),
                dependencies: deps
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                payload: model::ChunkId::from_bytes(body).0,
            }
        };
    let assert_published = |body: &[u8], expected: &str| {
        let reply: ServiceReply = stack_rpc::decode(body).unwrap();
        assert!(matches!(reply, ServiceReply::Published(ref id) if id == expected));
    };

    let esm_path = "/2015-03-31/event-source-mappings".to_owned();
    let create_body = Bytes::from(serde_json::to_vec(&json!({
        "EventSourceArn": source_arn,
        "FunctionName": "worker",
        "Enabled": true,
        "BatchSize": 5,
    }))?);
    let base_deps = [("sourceArn", source_arn), ("functionId", fn_id.as_str())];
    let create_ctx = esm_ctx(&lease, Action::Create, "aa", &base_deps, &create_body);

    // 1-2) Stale lease & mismatched functionId rejected on ESM Create.
    let mut bad_lease = create_ctx.clone();
    bad_lease.lease = stale_lease.clone();
    assert!(
        send_esm(
            http::Method::POST,
            esm_path.clone(),
            bad_lease,
            create_body.clone()
        )
        .await
        .is_err()
    );

    let bad_fn_id = esm_ctx(
        &lease,
        Action::Create,
        "ab",
        &[
            ("sourceArn", source_arn),
            ("functionId", "wrong-instance-id"),
        ],
        &create_body,
    );
    assert!(
        send_esm(
            http::Method::POST,
            esm_path.clone(),
            bad_fn_id,
            create_body.clone()
        )
        .await
        .is_err()
    );

    // 3-4) Valid signed ESM Create + exact retry return same UUID without duplicate.
    let created = send_esm(
        http::Method::POST,
        esm_path.clone(),
        create_ctx.clone(),
        create_body.clone(),
    )
    .await?;
    let ServiceReply::Published(uuid) = stack_rpc::decode(&created.body)? else {
        panic!("expected Published(uuid)");
    };
    let retried = send_esm(
        http::Method::POST,
        esm_path.clone(),
        create_ctx.clone(),
        create_body,
    )
    .await?;
    assert_published(&retried.body, &uuid);
    assert_eq!(h.list_esms("worker").await?.len(), 1);

    // 5) Conflicting retry (same operation_id, different body) rejected.
    let alt_body = Bytes::from(serde_json::to_vec(&json!({
        "EventSourceArn": source_arn,
        "FunctionName": "worker",
        "Enabled": false,
        "BatchSize": 5,
    }))?);
    let mut conflicting = create_ctx;
    conflicting.payload = model::ChunkId::from_bytes(&alt_body).0;
    assert!(
        send_esm(http::Method::POST, esm_path, conflicting, alt_body)
            .await
            .is_err()
    );

    // 6) Update rejects FunctionName change and wrong sourceArn; valid Update + exact retry succeed.
    let item_path = format!("/2015-03-31/event-source-mappings/{uuid}");
    let bad_upd_fn = Bytes::from(serde_json::to_vec(&json!({
        "FunctionName": "worker",
        "Enabled": false,
    }))?);
    let bad_upd_ctx = esm_ctx(
        &lease,
        Action::Update(uuid.clone()),
        "b1",
        &base_deps,
        &bad_upd_fn,
    );
    assert!(
        send_esm(
            http::Method::PUT,
            item_path.clone(),
            bad_upd_ctx,
            bad_upd_fn
        )
        .await
        .is_err()
    );

    let upd_body = Bytes::from(serde_json::to_vec(
        &json!({"Enabled": false, "BatchSize": 3}),
    )?);
    let upd_ctx = esm_ctx(
        &lease,
        Action::Update(uuid.clone()),
        "b2",
        &base_deps,
        &upd_body,
    );
    let wrong_src = esm_ctx(
        &lease,
        Action::Update(uuid.clone()),
        "b3",
        &[
            ("sourceArn", "arn:gamja:sqs:us-east-1:root:shop-other"),
            ("functionId", fn_id.as_str()),
        ],
        &upd_body,
    );
    assert!(
        send_esm(
            http::Method::PUT,
            item_path.clone(),
            wrong_src,
            upd_body.clone()
        )
        .await
        .is_err()
    );

    for _ in 0..2 {
        let resp = send_esm(
            http::Method::PUT,
            item_path.clone(),
            upd_ctx.clone(),
            upd_body.clone(),
        )
        .await?;
        assert_published(&resp.body, &uuid);
    }

    // Destroy lease rejects ESM Update, allows ESM Delete + exact retry after row removal.
    h.state.release_lease(&target(), &lease).await?;
    let destroy_state = h.state.clone().managed("cli".into(), false, true);
    let destroy_lease = destroy_state
        .acquire_lease(&target(), "destroy", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    let destroy_upd = esm_ctx(
        &destroy_lease,
        Action::Update(uuid.clone()),
        "b4",
        &base_deps,
        &upd_body,
    );
    assert!(
        send_esm(http::Method::PUT, item_path.clone(), destroy_upd, upd_body)
            .await
            .is_err()
    );

    let del_ctx = esm_ctx(
        &destroy_lease,
        Action::Delete(uuid.clone()),
        "c1",
        &[("sourceArn", source_arn)],
        &Bytes::new(),
    );
    for _ in 0..2 {
        let resp = send_esm(
            http::Method::DELETE,
            item_path.clone(),
            del_ctx.clone(),
            Bytes::new(),
        )
        .await?;
        assert_published(&resp.body, &uuid);
    }
    destroy_state
        .release_lease(&target(), &destroy_lease)
        .await?;

    // S3 notification signed security checks: changed bucketGeneration, unrelated rule edit,
    // stale lease, valid PUT + exact retry, and conflicting retry.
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
            ("bucketGeneration".into(), bucket_gen),
        ]),
        payload: model::ChunkId::from_bytes(&merged_body).0,
    };
    let put_s3 = |ctx: MutationContext, body: Bytes| {
        let api = h.api.clone();
        async move {
            api.stack_resource(
                &ctx,
                Request::put("/shop-events?notification")
                    .body(body)
                    .unwrap(),
            )
            .await
        }
    };

    let mut wrong_gen = s3_ctx.clone();
    wrong_gen
        .dependencies
        .insert("bucketGeneration".into(), "999999".into());
    assert!(put_s3(wrong_gen, merged_body.clone()).await.is_err());

    let mut dropped_foreign = merged_cfg.clone();
    dropped_foreign.queue_configurations.clear();
    let dropped_body = Bytes::from(serde_json::to_vec(&dropped_foreign)?);
    let mut edit_foreign = s3_ctx.clone();
    edit_foreign.operation_id = "d2".repeat(32);
    edit_foreign.payload = model::ChunkId::from_bytes(&dropped_body).0;
    assert!(matches!(
        put_s3(edit_foreign, dropped_body).await,
        Err(PublicApiError::Response {
            status: StatusCode::CONFLICT,
            ..
        })
    ));

    let mut s3_stale = s3_ctx.clone();
    s3_stale.lease = stale_lease;
    assert!(put_s3(s3_stale, merged_body.clone()).await.is_err());

    for _ in 0..2 {
        let resp = put_s3(s3_ctx.clone(), merged_body.clone()).await?;
        assert_published(&resp.body, &bucket_id);
    }

    let mut s3_alt = merged_cfg;
    s3_alt.function_configurations[0].events = vec!["s3:ObjectCreated:*".into()];
    let s3_alt_body = Bytes::from(serde_json::to_vec(&s3_alt)?);
    let mut s3_conflict = s3_ctx;
    s3_conflict.payload = model::ChunkId::from_bytes(&s3_alt_body).0;
    assert!(put_s3(s3_conflict, s3_alt_body).await.is_err());

    let (rev_final, xml_final) = h.get_notifications("shop-events").await?;
    assert_eq!(rev_final, 2);
    assert!(xml_final.contains("foreign-q"));
    assert!(xml_final.contains("stack:shop:sec-s3"));
    h.state.release_lease(&target(), &s3_lease).await?;

    h.shutdown().await;
    Ok(())
}

/// Phase S11 (#1510): End-to-end verification of `deploy_branch`, `plan_branch`, CoW branch
/// isolation on S3 & Table, branch-local resource creation (`orders2--pr-1`) with IAM `ref:`
/// resolution, `BranchEventSourceUnsupported` vs `onBranch = "skip"`, validation before any
/// remote call, and idempotent `destroy_branch` leaving main completely unchanged.
#[tokio::test]
async fn branch_target_full_lifecycle_cow_isolation_and_destroy() -> TestResult {
    use contracts::branch_stack::{MemberService, MemberSpec};
    use stack::{
        deploy::{BranchDeployClient, DeployError, deploy_branch, destroy_branch, plan_branch},
        spec::{parse_toml, validate},
        target::{BranchName, ResolverOptions, stack_branch_name},
    };
    use stack_client::StackDeployClient;

    let h = Box::pin(StackHarness::start()).await?;
    let (code_bucket, code_key) = h
        .upload_code(
            "branch-ingest.zip",
            "export default async () => ({ ok: true });",
        )
        .await?;

    let deploy_client = StackDeployClient::public(h.api.clone())
        .with_registry(h.registry.as_ref().unwrap().public_client.clone());

    let base_spec = |on_order_skip: bool, extra_table: bool| {
        let skip_line = if on_order_skip {
            "onBranch = \"skip\"\n"
        } else {
            ""
        };
        let extra_ref = if extra_table {
            r#", "ref:table.orders2""#
        } else {
            ""
        };
        let extra_tbl = if extra_table {
            r#"
[tables.orders2]
partitionKey = { name = "pk", type = "S" }
"#
        } else {
            ""
        };
        format!(
            r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "root"

[buckets.assets]

[tables.orders]
partitionKey = {{ name = "pk", type = "S" }}
stream = "newAndOldImages"
{extra_tbl}
[iam.policies]
reader = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","dynamodb:GetItem","dynamodb:PutItem"],"Resource":["ref:bucket.assets/*","ref:table.orders"{extra_ref}]}}]}}'

[iam.roles.worker]
policies = ["reader"]
trust = {{ document = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Service":"lambda.amazonaws.com","Gamja":"root"}},"Action":"sts:AssumeRole"}}]}}' }}

[functions.ingest]
runtime = "nodejs22.x"
handler = "index.handler"
code = {{ bucket = "{code_bucket}", key = "{code_key}" }}
role = "worker"

[triggers.on-order]
function = "ingest"
source = {{ tableStream = {{ table = "orders", startingPosition = "latest" }} }}
{skip_line}
[triggers.tick]
function = "ingest"
source = {{ schedule = {{ expression = "rate(10 minutes)" }} }}

[outputs]
appRole = "worker"
"#
        )
    };

    // 1. Deploy main fixture stack.
    let main_toml = base_spec(false, false);
    let main_apply = h.apply_spec(&main_toml).await?;
    assert!(main_apply.is_success(), "main apply failed: {main_apply:?}");
    let main_before = h.state.load(&target()).await?;
    let main_reader_before = h
        ._authority
        .authz_store()
        .get_policy("root", "reader")?
        .expect("main IAM policy exists")
        .policy_json;
    assert!(
        !main_reader_before.contains("gamja:BranchId"),
        "main policy must not carry gamja:BranchId"
    );

    // Seed baseline data on main bucket & table.
    h.api
        .call(
            ServiceId::S3,
            Request::put("/assets/main.txt").body(Bytes::from_static(b"main-data"))?,
        )
        .await?;
    h.api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.PutItem")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": "orders",
                    "Item": { "pk": { "S": "main-key" }, "v": { "S": "main-val" } }
                }))?))?,
        )
        .await?;

    let branch = BranchName::parse("pr-1").unwrap();
    let opts = ResolverOptions::default();

    // 2. AC6: Branch name exceeding a kind's name limit fails at validation BEFORE any call.
    let oversized_toml = format!(
        r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
account = "root"
[buckets.longbucket]
name = "{}"
"#,
        "b".repeat(55)
    );
    let long_branch = BranchName::parse("very-long-branch-123").unwrap();
    let _ = h.log.take();
    let err = deploy_branch(
        &deploy_client,
        &validate(&parse_toml(&oversized_toml).unwrap()).unwrap(),
        &long_branch,
        "cli",
        &opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, DeployError::Validation(_)));
    assert!(
        h.log.take().is_empty(),
        "validation failure must make zero remote calls"
    );

    // 3. AC4 (fail): Table-stream trigger on main member table fails plan & deploy with
    //    BranchEventSourceUnsupported and does NOT create a stack branch.
    let unskipped = validate(&parse_toml(&base_spec(false, false)).unwrap()).unwrap();
    let bad_plan = plan_branch(&deploy_client, &unskipped, &branch, "cli", &opts).await?;
    assert!(
        bad_plan
            .errors
            .contains(&PlanError::BranchEventSourceUnsupported {
                addr: ResourceAddr::new(ResourceKind::Trigger, "on-order"),
                source: ResourceAddr::new(ResourceKind::Table, "orders"),
            })
    );
    let err = deploy_branch(&deploy_client, &unskipped, &branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DeployError::Engine(EngineError::PlanErrors(_))
    ));
    assert!(
        deploy_client
            .get_stack_branch(&stack_branch_name("shop", &branch))
            .await?
            .is_none()
    );

    // 3b. AC0 (plan-time refusal): unsupported actions, wildcard grants, and Deny statements
    //     targeting a CoW member fail plan & deploy BEFORE creating any stack branch, role,
    //     policy, or grant.
    let bad_branch = BranchName::parse("pr-bad").unwrap();
    let unsupported_toml = base_spec(true, false).replace(
        r#""s3:GetObject","s3:PutObject""#,
        r#""s3:DeleteBucket","s3:GetObject""#,
    );
    let unsupported_spec = validate(&parse_toml(&unsupported_toml).unwrap()).unwrap();
    let unsupported_plan =
        plan_branch(&deploy_client, &unsupported_spec, &bad_branch, "cli", &opts).await?;
    assert!(unsupported_plan.changes.is_empty());
    assert!(
        unsupported_plan
            .errors
            .contains(&PlanError::BranchPolicyActionUnsupported {
                addr: ResourceAddr::new(ResourceKind::IamPolicy, "reader"),
                target: ResourceAddr::new(ResourceKind::Bucket, "assets"),
                action: "s3:DeleteBucket".into(),
            })
    );
    let err = deploy_branch(&deploy_client, &unsupported_spec, &bad_branch, "cli", &opts)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DeployError::Engine(EngineError::PlanErrors(_))
    ));
    assert!(
        deploy_client
            .get_stack_branch(&stack_branch_name("shop", &bad_branch))
            .await?
            .is_none()
    );
    assert!(
        h._authority
            .authz_store()
            .get_policy("root", "reader--pr-bad")?
            .is_none(),
        "failed plan must not create branch policy"
    );
    assert!(
        h._authority
            .authz_store()
            .get_role("root", "worker--pr-bad")?
            .is_none(),
        "failed plan must not create branch role"
    );
    assert_eq!(
        h.state
            .load(&StackTarget::new(
                "root",
                "shop",
                bad_branch.registry_target()
            ))
            .await?
            .generation,
        0
    );

    let wildcard_toml =
        base_spec(true, false).replace(r#"["ref:bucket.assets/*","ref:table.orders"]"#, r#""*""#);
    let wildcard_spec = validate(&parse_toml(&wildcard_toml).unwrap()).unwrap();
    let wildcard_plan =
        plan_branch(&deploy_client, &wildcard_spec, &bad_branch, "cli", &opts).await?;
    assert!(wildcard_plan.changes.is_empty());
    assert!(
        wildcard_plan
            .errors
            .contains(&PlanError::BranchPolicyTargetAmbiguous {
                addr: ResourceAddr::new(ResourceKind::IamPolicy, "reader"),
                resource: "*".into(),
                action: "s3:GetObject".into(),
            })
    );
    assert!(matches!(
        deploy_branch(&deploy_client, &wildcard_spec, &bad_branch, "cli", &opts).await,
        Err(DeployError::Engine(EngineError::PlanErrors(_)))
    ));
    assert!(
        h._authority
            .authz_store()
            .get_role("root", "worker--pr-bad")?
            .is_none()
    );

    // 4. AC1 + AC3 + AC4 (skip): Deploy branch `pr-1` with `onBranch = "skip"` on `on-order`
    //    and branch-local table `orders2` + IAM `ref:table.orders2`.
    let branch_spec = validate(&parse_toml(&base_spec(true, true)).unwrap()).unwrap();
    let report = deploy_branch(&deploy_client, &branch_spec, &branch, "cli", &opts).await?;
    let sb = report.stack_branch.as_ref().expect("stack branch created");
    let mut actual_members: Vec<MemberSpec> = sb
        .members
        .iter()
        .map(|m| MemberSpec::new(m.service, &m.resource))
        .collect();
    actual_members.sort();
    assert_eq!(
        actual_members,
        vec![
            MemberSpec::new(MemberService::S3, "assets"),
            MemberSpec::new(MemberService::Table, "orders"),
        ]
    );
    let expected_s3_branch_id = sb
        .members
        .iter()
        .find(|m| m.service == MemberService::S3 && m.resource == "assets")
        .expect("s3 member")
        .branch_id
        .as_str();
    let expected_table_branch_id = sb
        .members
        .iter()
        .find(|m| m.service == MemberService::Table && m.resource == "orders")
        .expect("table member")
        .branch_id
        .as_str();
    assert_eq!(report.outputs["GAMJA_TARGET"], "branch/pr-1");
    assert_eq!(report.outputs["GAMJA_BRANCH"], "pr-1");
    assert_eq!(report.outputs["GAMJA_TABLE_ORDERS2"], "orders2--pr-1");
    assert_eq!(
        report.outputs["GAMJA_TABLE_ORDERS2_ARN"],
        format!("arn:gamja:table:{REGION}:root:table/orders2--pr-1")
    );
    assert!(!report.outputs.contains_key("GAMJA_TABLE_ORDERS2_BRANCH_ID"));
    assert_eq!(report.outputs["GAMJA_BUCKET_ASSETS"], "assets");
    assert_eq!(
        report.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"],
        expected_s3_branch_id
    );
    assert_eq!(report.outputs["GAMJA_TABLE_ORDERS"], "orders");
    assert_eq!(
        report.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"],
        expected_table_branch_id
    );
    assert_eq!(report.outputs["GAMJA_FUNCTION_INGEST"], "ingest--pr-1");
    assert_eq!(
        report.outputs["AWS_ROLE_ARN"],
        "arn:gamja:iam::root:role/worker--pr-1"
    );

    // Verify branch-local table `orders2--pr-1` exists live and IAM policy `reader--pr-1`
    // bound CoW members with exact ARNs + StringEquals gamja:BranchId while leaving
    // branch-local `orders2--pr-1` without gamja:BranchId.
    let desc_resp = h
        .api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.DescribeTable")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": "orders2--pr-1"
                }))?))?,
        )
        .await?;
    assert_eq!(desc_resp.status, StatusCode::OK);

    let pol_doc = h
        ._authority
        .authz_store()
        .get_policy("root", "reader--pr-1")?
        .expect("branch IAM policy exists");
    let pol_json: Value = serde_json::from_str(&pol_doc.policy_json)?;
    assert_eq!(
        pol_json["Statement"],
        json!([
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": "arn:gamja:s3:::assets/*",
                "Condition": {
                    "StringEquals": {
                        "gamja:BranchId": report.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"]
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                "Resource": format!("arn:gamja:table:{REGION}:root:table/orders"),
                "Condition": {
                    "StringEquals": {
                        "gamja:BranchId": report.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"]
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "dynamodb:GetItem", "dynamodb:PutItem"],
                "Resource": format!("arn:gamja:table:{REGION}:root:table/orders2--pr-1")
            }
        ])
    );

    // Second run of deploy_branch makes zero mutations and preserves generation.
    let _ = h.log.take();
    let second = deploy_branch(&deploy_client, &branch_spec, &branch, "cli", &opts).await?;
    assert!(
        second.apply.applied.is_empty(),
        "second branch deploy must make zero mutations, got {:?}",
        second.apply.applied
    );
    assert_eq!(second.apply.generation, report.apply.generation);
    assert_eq!(
        second.stack_branch.as_ref().map(|b| &b.stack_id),
        report.stack_branch.as_ref().map(|b| &b.stack_id)
    );
    let second_non_inspect_mutations: Vec<_> = h
        .log
        .take()
        .into_iter()
        .filter_map(|(m, p, action)| {
            // `code = { bucket, key }` issues a read-only INSPECT code-digest probe during review.
            (action.is_some() && !p.ends_with("/code")).then_some((m, p))
        })
        .collect();
    assert!(
        second_non_inspect_mutations.is_empty(),
        "second branch deploy issued unexpected mutations: {second_non_inspect_mutations:?}"
    );

    // 5. AC0 + AC2: Deploy sibling branch `pr-2`, assume the deployed branch role `worker--pr-1`
    //    via STS, and exercise the emitted outputs against the live S3 and Table gateways:
    //    - matching branch selector succeeds (reads baseline + isolated writes);
    //    - missing selector, `main`, and sibling `pr-2` selector are all denied (403);
    //    - branch-local table `orders2--pr-1` succeeds without a selector;
    //    - writes through `pr-1` are invisible on `main`.
    let sibling_branch = BranchName::parse("pr-2").unwrap();
    let sibling_report =
        deploy_branch(&deploy_client, &branch_spec, &sibling_branch, "cli", &opts).await?;
    let sibling_s3_branch_id = &sibling_report.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"];
    let sibling_table_branch_id = &sibling_report.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"];

    let s3_branch_id = &report.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"];
    let table_branch_id = &report.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"];
    assert_ne!(s3_branch_id, sibling_s3_branch_id);
    assert_ne!(table_branch_id, sibling_table_branch_id);

    let admin_session = h
        ._authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            ADMIN_PASSWORD.to_owned().into(),
        )
        .await?;
    let assumer_key = h
        ._authority
        .create_static_key(
            &admin_session.cookie,
            &admin_session.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "branch-role-assumer".into(),
                description: "assume deployed branch role".into(),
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
    let assumer_session = h
        ._authority
        .signing_session(&assumer_key.access_key)
        .await?
        .expect("assumer signing session");
    let assumed = h
        ._authority
        .assume_role_with_session(
            &assumer_key.access_key,
            &assumer_session,
            auth::sts::assume::AssumeRoleRequest {
                role_arn: &report.outputs["AWS_ROLE_ARN"],
                role_session_name: "branch-pr-1-session",
                duration_seconds: Some(900),
                ..Default::default()
            },
        )
        .await?
        .credentials;
    let role_creds = Credentials {
        access_key_id: assumed.access_key_id,
        secret_access_key: assumed.secret_access_key,
        session_token: Some(assumed.session_token.into()),
        expires_at: Some(assumed.expiration),
    };
    let branch_role_api = PublicClient::new(
        h.api.origin(),
        REGION,
        Arc::new(StaticCreds(role_creds)),
        Arc::new(auth::sigv4::SigV4Signer),
        HttpClient::new(HttpClientConfig::default())?,
    )?;

    // S3 with deployed role + matching emitted output succeeds.
    branch_role_api
        .call(
            ServiceId::S3,
            Request::put("/assets/branch-only.txt")
                .header(headers::BRANCH, s3_branch_id.as_str())
                .body(Bytes::from_static(b"branch-data"))?,
        )
        .await?;
    let branch_obj = branch_role_api
        .call(
            ServiceId::S3,
            Request::get("/assets/branch-only.txt")
                .header(headers::BRANCH, s3_branch_id.as_str())
                .body(Bytes::new())?,
        )
        .await?;
    assert_eq!(branch_obj.body.as_ref(), b"branch-data");
    let cow_main_obj = branch_role_api
        .call(
            ServiceId::S3,
            Request::get("/assets/main.txt")
                .header(headers::BRANCH, s3_branch_id.as_str())
                .body(Bytes::new())?,
        )
        .await?;
    assert_eq!(cow_main_obj.body.as_ref(), b"main-data");

    // S3 with deployed role + missing selector, `main`, or sibling selector is DENIED (403 AccessDenied).
    for bad_selector in [None, Some("main"), Some(sibling_s3_branch_id.as_str())] {
        let mut get_req = Request::get("/assets/main.txt");
        let mut put_req = Request::put("/assets/pwn.txt");
        if let Some(sel) = bad_selector {
            get_req = get_req.header(headers::BRANCH, sel);
            put_req = put_req.header(headers::BRANCH, sel);
        }
        let get_err = branch_role_api
            .call(ServiceId::S3, get_req.body(Bytes::new())?)
            .await;
        assert!(
            matches!(
                get_err,
                Err(PublicApiError::Response {
                    status: StatusCode::FORBIDDEN,
                    code: transport::public_client::AwsErrorCode::AccessDenied,
                    ..
                })
            ),
            "S3 GetObject with selector {bad_selector:?} must be denied 403 AccessDenied, got {get_err:?}"
        );
        let put_err = branch_role_api
            .call(ServiceId::S3, put_req.body(Bytes::from_static(b"pwn"))?)
            .await;
        assert!(
            matches!(
                put_err,
                Err(PublicApiError::Response {
                    status: StatusCode::FORBIDDEN,
                    code: transport::public_client::AwsErrorCode::AccessDenied,
                    ..
                })
            ),
            "S3 PutObject with selector {bad_selector:?} must be denied 403 AccessDenied, got {put_err:?}"
        );
    }

    // Main S3 bucket does not see branch writes or denied writes.
    let main_obj_missing = h
        .api
        .call(
            ServiceId::S3,
            Request::get("/assets/branch-only.txt").body(Bytes::new())?,
        )
        .await;
    assert!(matches!(
        main_obj_missing,
        Err(PublicApiError::Response {
            status: StatusCode::NOT_FOUND,
            ..
        })
    ));

    // Table with deployed role + matching emitted output succeeds.
    branch_role_api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.PutItem")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": "orders",
                    "BranchName": table_branch_id,
                    "Item": { "pk": { "S": "branch-key" }, "v": { "S": "branch-val" } }
                }))?))?,
        )
        .await?;
    let branch_item: Value = branch_role_api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.GetItem")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": "orders",
                    "BranchName": table_branch_id,
                    "Key": { "pk": { "S": "branch-key" } }
                }))?))?,
        )
        .await?
        .json()?;
    assert_eq!(branch_item["Item"]["v"]["S"], "branch-val");

    // Table with deployed role + missing selector, `main`, or sibling selector is DENIED (400 AccessDeniedException).
    for bad_selector in [None, Some("main"), Some(sibling_table_branch_id.as_str())] {
        let mut get_body = json!({
            "TableName": "orders",
            "Key": { "pk": { "S": "main-key" } }
        });
        let mut put_body = json!({
            "TableName": "orders",
            "Item": { "pk": { "S": "pwn-key" }, "v": { "S": "pwn" } }
        });
        if let Some(sel) = bad_selector {
            get_body["BranchName"] = json!(sel);
            put_body["BranchName"] = json!(sel);
        }
        let get_err = branch_role_api
            .call(
                ServiceId::DynamoDb,
                Request::post("/")
                    .header(headers::amz::TARGET, "DynamoDB_20120810.GetItem")
                    .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                    .body(Bytes::from(serde_json::to_vec(&get_body)?))?,
            )
            .await;
        assert!(
            matches!(
                get_err,
                Err(PublicApiError::Response {
                    status: StatusCode::BAD_REQUEST,
                    code: transport::public_client::AwsErrorCode::AccessDeniedException,
                    ..
                })
            ),
            "Table GetItem with selector {bad_selector:?} must be denied AccessDeniedException, got {get_err:?}"
        );
        let put_err = branch_role_api
            .call(
                ServiceId::DynamoDb,
                Request::post("/")
                    .header(headers::amz::TARGET, "DynamoDB_20120810.PutItem")
                    .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                    .body(Bytes::from(serde_json::to_vec(&put_body)?))?,
            )
            .await;
        assert!(
            matches!(
                put_err,
                Err(PublicApiError::Response {
                    status: StatusCode::BAD_REQUEST,
                    code: transport::public_client::AwsErrorCode::AccessDeniedException,
                    ..
                })
            ),
            "Table PutItem with selector {bad_selector:?} must be denied AccessDeniedException, got {put_err:?}"
        );
    }

    // Branch-local table `orders2--pr-1` succeeds with the deployed role and NO selector (Rule 3).
    branch_role_api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.PutItem")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": report.outputs["GAMJA_TABLE_ORDERS2"],
                    "Item": { "pk": { "S": "local-key" }, "v": { "S": "local-val" } }
                }))?))?,
        )
        .await?;
    let local_item: Value = branch_role_api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.GetItem")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": report.outputs["GAMJA_TABLE_ORDERS2"],
                    "Key": { "pk": { "S": "local-key" } }
                }))?))?,
        )
        .await?
        .json()?;
    assert_eq!(local_item["Item"]["v"]["S"], "local-val");

    let main_item: Value = h
        .api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.GetItem")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": "orders",
                    "Key": { "pk": { "S": "branch-key" } }
                }))?))?,
        )
        .await?
        .json()?;
    assert!(main_item.get("Item").is_none());

    // Main's IAM policy, inventory, and live resources are completely unchanged (diff test).
    assert_eq!(
        h._authority
            .authz_store()
            .get_policy("root", "reader")?
            .expect("main policy intact")
            .policy_json,
        main_reader_before
    );
    let main_drift = drift(
        &target(),
        &graph(&main_toml),
        &h.state,
        &h.drivers,
        &PlanOptions::default(),
    )
    .await?;
    assert!(
        !main_drift.has_drift,
        "main drifted: {:?}",
        main_drift.drifted
    );
    assert_eq!(h.state.load(&target()).await?, main_before);

    // 6. AC5: destroy_branch leaves no branch-local resources, no stack branch, and no
    //    deployment record; main is untouched; a second destroy_branch is a no-op.
    let destroyed_sibling =
        destroy_branch(&deploy_client, "root", "shop", &sibling_branch, "cli").await?;
    assert!(destroyed_sibling.stack_branch_deleted);
    assert!(destroyed_sibling.deployment_deleted);
    let destroyed = destroy_branch(&deploy_client, "root", "shop", &branch, "cli").await?;
    assert!(destroyed.apply.is_some());
    assert!(destroyed.stack_branch_deleted);
    assert!(destroyed.deployment_deleted);

    // Branch-local table, IAM policy/role, stack branch, and deployment record are all gone.
    let orders2_gone = h
        .api
        .call(
            ServiceId::DynamoDb,
            Request::post("/")
                .header(headers::amz::TARGET, "DynamoDB_20120810.DescribeTable")
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(Bytes::from(serde_json::to_vec(&json!({
                    "TableName": "orders2--pr-1"
                }))?))?,
        )
        .await;
    assert!(orders2_gone.is_err());
    assert!(
        h._authority
            .authz_store()
            .get_policy("root", "reader--pr-1")?
            .is_none()
    );
    assert!(
        deploy_client
            .get_stack_branch(&stack_branch_name("shop", &branch))
            .await?
            .is_none()
    );
    let branch_rec_after = h
        .state
        .load(&StackTarget::new("root", "shop", branch.registry_target()))
        .await?;
    assert_eq!(branch_rec_after.generation, 0);
    assert!(branch_rec_after.inventory().is_empty());

    // Second destroy_branch is a no-op.
    let noop = destroy_branch(&deploy_client, "root", "shop", &branch, "cli").await?;
    assert!(noop.apply.is_none());
    assert!(!noop.stack_branch_deleted);
    assert!(!noop.deployment_deleted);

    // Main is still 100% intact.
    let main_drift_after = drift(
        &target(),
        &graph(&main_toml),
        &h.state,
        &h.drivers,
        &PlanOptions::default(),
    )
    .await?;
    assert!(!main_drift_after.has_drift);
    assert_eq!(h.state.load(&target()).await?, main_before);
    let main_obj = h
        .api
        .call(
            ServiceId::S3,
            Request::get("/assets/main.txt").body(Bytes::new())?,
        )
        .await?;
    assert_eq!(main_obj.body.as_ref(), b"main-data");

    h.shutdown().await;
    Ok(())
}
