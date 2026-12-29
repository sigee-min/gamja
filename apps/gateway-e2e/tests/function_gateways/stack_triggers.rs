//! End-to-end tests for Event Trigger Drivers (SQS, S3 Object Events, Table Streams, Schedules)
//! with OnFailure routing, signed commit fencing, crash resume, S3 permission prerequisites,
//! and branch target CoW isolation + destroy.

use crate::common::{cluster, stack_support};
use crate::sandbox_worker;
use crate::support::zip_bytes;

use async_trait::async_trait;
use auth::authz::{ActorAuthority, UpsertNamespaceInput};
use bytes::Bytes;
use cluster::LeafIssuer;
use contracts::{
    branch_stack::{MemberService, MemberSpec},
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
    ports::AsyncInvocationQueue,
    store::{PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use gamja_agent::{AgentNode, test_support::replicated_pair};
use gamja_console::{ConsoleAdminNode, ConsoleConfig, ConsoleUserNode};
use gamja_controller::ControllerNode;
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gateway::function::{
    FunctionGatewayConfig,
    gateway::{
        AsyncWorkerConfig, AsyncWorkerPool, FunctionGatewayApp, GatewayService,
        GatewayServiceExtras, IdVaultRoleAssumer, build_service, serve_http,
    },
};
use gamja_gateway::s3::{S3GatewayConfig, S3GatewayNode};
use gamja_gateway::sqs::{SqsGatewayConfig, SqsGatewayNode};
use gamja_gateway::table::{TableGatewayConfig, TableGatewayNode};
use gateway_kit::{
    http::{
        ClusterTlsReloader, PeerRole, function_events::HttpFunctionEventInvoker,
        test_support::id_vault::MockIdVault,
    },
    sigv4::GatewaySigV4Authorizer,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use model::time::{Clock, now_ms};
use parking_lot::Mutex;
use serde_json::{Value, json};
use stack::{
    deploy::{BranchDeployClient, DeployError, deploy_branch, destroy_branch, plan_branch},
    engine::*,
    spec::{parse_toml, validate},
    target::{BranchName, ResolverOptions, stack_branch_name},
};
use stack_client::{DriverSet, StackDeployClient, StackRegistryClient};
use stack_support::{
    FixtureClock, StackRegistryServer, StaticCreds, ensure_auth_tables, lower_root_graph,
    mint_operator_sts,
};
use std::{
    collections::BTreeMap,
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
    http_client::{HttpClient, HttpClientConfig, HttpRequest, HttpResponse},
    public_client::{
        AwsErrorCode, PublicApiError, PublicClient, RequestSigner, ServiceId,
        credentials::Credentials,
    },
};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const REGION: &str = "us-east-1";
const EXEC_ROLE_NAME: &str = "lambda-exec";
const ADMIN_PASSWORD: &str = "Stack-Triggers-E2E-Password-1234!";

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

fn target() -> StackTarget {
    StackTarget::new("root", "shop", "main")
}

fn graph(toml: &str) -> ResourceGraph {
    lower_root_graph(toml, REGION)
}

async fn ddb_call(
    api: &PublicClient,
    op: &str,
    body: &Value,
) -> Result<HttpResponse, PublicApiError> {
    let req = Request::post("/")
        .header(headers::amz::TARGET, format!("DynamoDB_20120810.{op}"))
        .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
        .body(Bytes::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    api.call(ServiceId::DynamoDb, req).await
}

async fn s3_call(
    api: &PublicClient,
    method: Method,
    path: &str,
    branch: Option<&str>,
    body: Bytes,
) -> Result<HttpResponse, PublicApiError> {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(sel) = branch {
        b = b.header(headers::BRANCH, sel);
    }
    api.call(ServiceId::S3, b.body(body).unwrap()).await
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

/// Ordered teardown: `workers` cancel before `agent` stops; `agent` stops its S3 event dispatcher
/// before `fn_server` stops.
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
    console_pool: AgentPool,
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
        let origin = format!("http://{}", front_listener.local_addr()?);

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
        let mk_console = |addr: SocketAddr, node: &str| -> TestResult<ConsoleConfig> {
            Ok(ConsoleConfig {
                base: gateway_kit::BaseConfig {
                    metrics_bind: None,
                    bootstrap: Some(transport::BootstrapSettings {
                        controller_seeds: vec![ctrl_seed.clone()],
                        pki_dir: Some(pki.write_leaf(PeerRole::Console, node)?),
                        node_id: Some(node.into()),
                        ..Default::default()
                    }),
                    ..gateway_kit::BaseConfig::with_bind(addr)
                },
                public_origin: origin.clone(),
                allow_insecure_loopback: true,
                ..Default::default()
            })
        };
        let console = ConsoleAdminNode::start_with_listener(
            mk_console(console_addr, "console-admin-1")?,
            console_listener,
        )
        .await?;
        let console_user = ConsoleUserNode::start(mk_console(bind, "console-user-1")?).await?;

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
                &mut s3_cfg.auth,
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
        let (console_cert, console_key) = pki.material(PeerRole::Console, "console-probe-1")?;
        let console_pool = AgentPool::direct(
            AgentEndpoint::direct(agent_addr),
            AgentPoolConfig::mtls(pki.ca_bytes(), &console_cert, &console_key)?,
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
        let (data_origin, ctrl_origin) = (
            format!("http://{}", edge_data.addr),
            format!("http://{}", edge_control.addr),
        );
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
                let (proxy, data_origin, ctrl_origin) = (
                    proxy_client.clone(),
                    data_origin.clone(),
                    ctrl_origin.clone(),
                );
                async move {
                    let (parts, body) = req.into_parts();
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
                    out.body = body.collect().await.unwrap().to_bytes();
                    match proxy.send(out).await {
                        Ok(resp) => {
                            let mut b = Response::builder().status(resp.status);
                            for (k, v) in &resp.headers {
                                if k != http::header::CONTENT_LENGTH
                                    && k != http::header::TRANSFER_ENCODING
                                {
                                    b = b.header(k, v);
                                }
                            }
                            b.body(Full::new(resp.body)).unwrap()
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
            GatewayServiceExtras {
                cluster_tls: Some(fn_tls.clone()),
                ..GatewayServiceExtras::default()
            },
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
            &origin,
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
        s3_call(
            &api,
            Method::PUT,
            &format!("/{code_bucket}"),
            None,
            Bytes::new(),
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
            console_pool,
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
        let iam_only = format!(
            "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{}",
            iam_block()
        );
        assert!(h.apply_spec(&iam_only).await?.is_success());
        Ok(h)
    }

    async fn shutdown(mut self) {
        if let Some(w) = self.workers.take() {
            w.shutdown(Duration::from_secs(5)).await;
        }
        if let Some(f) = self.front.take() {
            f.shutdown().await;
        }
        if let Some(r) = self.registry.take() {
            let _ = r.shutdown().await;
        }
        if let Some(e) = self.edge_data.take() {
            e.stop().await;
        }
        if let Some(e) = self.edge_control.take() {
            e.stop().await;
        }
        if let Some(c) = self.console.take() {
            let _ = c.shutdown().await;
        }
        if let Some(c) = self.console_user.take() {
            let _ = c.shutdown().await;
        }
        if let Some(s) = self.s3.take() {
            let _ = s.shutdown().await;
        }
        if let Some(t) = self.table.take() {
            let _ = t.shutdown().await;
        }
        if let Some(q) = self.sqs.take() {
            let _ = q.shutdown().await;
        }
        if let Some(agent) = self.agent.take() {
            if let Some(d) = agent.s3_event_dispatcher() {
                d.set_function_invoker(None);
            }
            let _ = tokio::task::spawn_blocking(move || agent.shutdown()).await;
        }
        if let Some(f) = self.fn_server.take() {
            f.shutdown().await;
        }
        if let Some(c) = self.ctrl.take() {
            let _ = tokio::task::spawn_blocking(move || c.shutdown()).await;
        }
    }

    async fn upload_code(&self, key: &str, js: &str) -> TestResult<(String, String)> {
        s3_call(
            &self.api,
            Method::PUT,
            &format!("/{}/{key}", self.code_bucket),
            None,
            zip_bytes(&[("index.js", js)]),
        )
        .await?;
        Ok((self.code_bucket.clone(), key.to_owned()))
    }

    async fn add_s3_permission(
        &self,
        fn_name: &str,
        sid: &str,
        bucket_arn: &str,
        account: &str,
    ) -> TestResult<()> {
        let body = json!({ "StatementId": sid, "Action": "lambda:InvokeFunction", "Principal": "s3.amazonaws.com", "SourceArn": bucket_arn, "SourceAccount": account });
        let req = Request::post(format!("/2015-03-31/functions/{fn_name}/policy"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(serde_json::to_vec(&body)?))?;
        assert_eq!(
            self.api.call(ServiceId::Lambda, req).await?.status,
            StatusCode::CREATED
        );
        Ok(())
    }

    async fn get_policy(&self, fn_name: &str) -> TestResult<Value> {
        Ok(self
            .api
            .call(
                ServiceId::Lambda,
                Request::get(format!("/2015-03-31/functions/{fn_name}/policy"))
                    .body(Bytes::new())?,
            )
            .await?
            .json()?)
    }

    async fn list_esms(&self, fn_name: &str) -> TestResult<Vec<Value>> {
        let body: Value = self
            .api
            .call(
                ServiceId::Lambda,
                Request::get(format!(
                    "/2015-03-31/event-source-mappings?FunctionName={fn_name}"
                ))
                .body(Bytes::new())?,
            )
            .await?
            .json()?;
        Ok(body["EventSourceMappings"].as_array().unwrap().clone())
    }

    async fn get_esm(&self, uuid: &str) -> Result<Value, PublicApiError> {
        Ok(self
            .api
            .call(
                ServiceId::Lambda,
                Request::get(format!("/2015-03-31/event-source-mappings/{uuid}"))
                    .body(Bytes::new())
                    .unwrap(),
            )
            .await?
            .json()
            .unwrap())
    }

    async fn get_notifications(&self, bucket: &str) -> TestResult<(u64, String)> {
        let resp = s3_call(
            &self.api,
            Method::GET,
            &format!("/{bucket}?notification"),
            None,
            Bytes::new(),
        )
        .await?;
        Ok((
            resp.headers[headers::RESOURCE_REVISION]
                .to_str()?
                .parse::<u64>()?,
            String::from_utf8(resp.body.to_vec())?,
        ))
    }

    async fn receive_sqs_wait(&self, queue_name: &str, wait_secs: u32) -> TestResult<Vec<Value>> {
        let req = Request::post("/")
            .header(headers::amz::TARGET, "AmazonSQS.ReceiveMessage")
            .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
            .body(Bytes::from(serde_json::to_vec(&json!({ "QueueUrl": format!("/root/{queue_name}"), "MaxNumberOfMessages": 10, "WaitTimeSeconds": wait_secs }))?))?;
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
                "injected crash before journal commit".into(),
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

fn iam_block() -> String {
    format!(
        r#"
[iam.policies]
exec-pol = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"*","Resource":"*"}}]}}'
[iam.roles.exec]
name = "{EXEC_ROLE_NAME}"
deletionPolicy = "retain"
policies = ["exec-pol"]
trust = {{ document = '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Service":"lambda.amazonaws.com"}},"Action":"sts:AssumeRole"}}]}}' }}
"#
    )
}

fn base_iam_and_fn(code_bucket: &str, code_key: &str) -> String {
    format!(
        "{}\n[functions.worker]\nname = \"worker\"\nruntime = \"nodejs22.x\"\nhandler = \"index.handler\"\nrole = \"exec\"\ntimeoutS = 5\n[functions.worker.code]\nbucket = \"{code_bucket}\"\nkey = \"{code_key}\"\n",
        iam_block()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn triggers_s3_prerequisite_delivery_drift_prune_and_signed_fencing() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, s3_key) = h
        .upload_code(
            "worker.zip",
            r#"exports.handler = async (event) => {
                const key = event.Records?.[0]?.s3?.object?.key ?? "missing";
                const r = await gamja.fetchInternal("sqs", "/", {
                    method: "POST",
                    headers: { "content-type": "application/x-amz-json-1.0", "x-amz-target": "AmazonSQS.SendMessage" },
                    body: JSON.stringify({ QueueUrl: "/root/shop-delivered", MessageBody: JSON.stringify({ key }) }),
                });
                if (!r.ok) throw new Error("sqs send failed: " + r.status);
                return { delivered: key };
            };"#,
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &s3_key);
    let s3_infra = format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{fn_block}\n\
         [buckets.events]\nname = \"shop-events\"\ndeletionPolicy = \"delete\"\n\
         [queues.jobs]\nname = \"shop-jobs\"\n[queues.foreign]\nname = \"shop-foreign\"\n[queues.delivered]\nname = \"shop-delivered\"\n"
    );
    assert!(h.apply_spec(&s3_infra).await?.is_success());

    // 1. S3 permission prerequisite fails closed without touching foreign notification rule; exact permission unlocks delivery, drift repair & prune.
    let foreign_xml = Bytes::from_static(br#"<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>foreign-rule</Id><Queue>arn:aws:sqs:us-east-1:000000000000:shop-foreign</Queue><Event>s3:ObjectRemoved:Delete</Event></QueueConfiguration></NotificationConfiguration>"#);
    s3_call(
        &h.api,
        Method::PUT,
        "/shop-events?notification",
        None,
        foreign_xml.clone(),
    )
    .await?;
    let (rev_init, _) = h.get_notifications("shop-events").await?;
    let s3_only_spec = format!(
        "{s3_infra}\n[triggers.on-s3]\nfunction = \"worker\"\n[triggers.on-s3.source.s3]\nbucket = \"events\"\nevents = [\"s3:ObjectCreated:Put\"]\nprefix = \"in/\"\n"
    );
    assert!(
        h.apply_spec(&s3_only_spec)
            .await?
            .failed
            .as_ref()
            .unwrap()
            .error
            .contains("AddPermission")
    );
    for (sid, arn, acct) in [
        ("wrong-bucket", "arn:aws:s3:::other-bucket", "root"),
        ("wrong-acct", "arn:aws:s3:::shop-events", "other"),
    ] {
        h.add_s3_permission("worker", sid, arn, acct).await?;
        assert!(h.apply_spec(&s3_only_spec).await?.failed.is_some());
        assert_eq!(h.get_notifications("shop-events").await?.0, rev_init);
    }
    h.add_s3_permission("worker", "exact-bucket", "arn:aws:s3:::shop-events", "root")
        .await?;
    let policy_before = h.get_policy("worker").await?;
    assert!(h.apply_spec(&s3_only_spec).await?.is_success());

    // Live S3 event delivery via agent outbox -> gw-function -> AsyncWorkerPool -> V8 -> SQS.
    s3_call(
        &h.api,
        Method::PUT,
        "/shop-events/in/photo.png",
        None,
        Bytes::from_static(b"png-bytes"),
    )
    .await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut delivered = Vec::new();
    while delivered.is_empty() && tokio::time::Instant::now() < deadline {
        delivered = h.receive_sqs_wait("shop-delivered", 2).await?;
    }
    assert!(
        delivered.len() == 1
            && delivered[0]["Body"]
                .as_str()
                .unwrap()
                .contains("in%2Fphoto.png")
    );

    // Drift repair & prune preserve foreign notification rule and external function policy,
    // even immediately after another pooled client (e.g. console usage scan) drops Directory::enter.
    let peer_catalog = h.console_pool.pooled_catalog();
    let scan_events_bucket = || {
        let cat = peer_catalog.clone();
        async move {
            tokio::task::spawn_blocking(move || -> model::Result<()> {
                let ds = contracts::containers::Directory::bucket(&cat, "shop-events")?;
                let lease = contracts::containers::Directory::enter(&cat, ds)?;
                drop(lease);
                Ok(())
            })
            .await??;
            Ok::<(), Box<dyn std::error::Error>>(())
        }
    };
    s3_call(
        &h.api,
        Method::PUT,
        "/shop-events?notification",
        None,
        foreign_xml,
    )
    .await?;
    let (rev_drifted, _) = h.get_notifications("shop-events").await?;
    scan_events_bucket().await?;
    let repaired = h.apply_spec(&s3_only_spec).await?;
    assert!(repaired.is_success(), "{repaired:?}");
    let (rev_repaired, xml_repaired) = h.get_notifications("shop-events").await?;
    assert!(
        rev_repaired == rev_drifted + 1
            && xml_repaired.matches("stack:shop:on-s3").count() == 1
            && xml_repaired.contains("foreign-rule")
    );
    scan_events_bucket().await?;
    let pruned = h.apply_spec(&s3_infra).await?;
    assert!(pruned.is_success(), "{pruned:?}");
    let (rev_pruned, xml_pruned) = h.get_notifications("shop-events").await?;
    assert!(
        rev_pruned == rev_repaired + 1
            && !xml_pruned.contains("stack:shop:on-s3")
            && xml_pruned.contains("foreign-rule")
    );
    drop(peer_catalog);
    assert_eq!(h.get_policy("worker").await?, policy_before);

    // 2. Signed trigger fencing: stale lease, mismatched deps, conflicting retry, destroy-lease guard, S3 foreign-rule conflict.
    let fn_id = h.state.load(&target()).await?.inventory()
        [&ResourceAddr::new(ResourceKind::Function, "worker")]
        .id
        .0
        .clone();
    let source_arn = "arn:gamja:sqs:us-east-1:root:shop-jobs";
    let stale = h
        .state
        .acquire_lease(&target(), "stale", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    h.state.release_lease(&target(), &stale).await?;
    let lease = h
        .state
        .acquire_lease(&target(), "active", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    let esm_ctx = |l: &Lease, action: Action, op: &str, deps: &[(&str, &str)], body: &Bytes| {
        MutationContext {
            target: target(),
            lease: l.clone(),
            kind: Kind::EventSourceMapping,
            logical: "sec-esm".into(),
            name: "worker".into(),
            action,
            expected_revision: None,
            operation_id: op.repeat(32),
            dependencies: deps
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            payload: model::ChunkId::from_bytes(body).0,
        }
    };
    let send_esm = |m: Method, p: &str, ctx: &MutationContext, body: Bytes| {
        let (api, p, ctx) = (h.api.clone(), p.to_owned(), ctx.clone());
        async move {
            let mut r = Request::builder().method(m).uri(p);
            if !body.is_empty() {
                r = r.header(http::header::CONTENT_TYPE, "application/json");
            }
            api.stack_resource(&ctx, r.body(body).unwrap()).await
        }
    };
    let create_body = Bytes::from(serde_json::to_vec(
        &json!({"EventSourceArn": source_arn, "FunctionName": "worker", "Enabled": true, "BatchSize": 5}),
    )?);
    let base_deps = [("sourceArn", source_arn), ("functionId", fn_id.as_str())];
    let create_ctx = esm_ctx(&lease, Action::Create, "aa", &base_deps, &create_body);
    assert!(
        send_esm(
            Method::POST,
            "/2015-03-31/event-source-mappings",
            &esm_ctx(&stale, Action::Create, "aa", &base_deps, &create_body),
            create_body.clone()
        )
        .await
        .is_err()
    );
    assert!(
        send_esm(
            Method::POST,
            "/2015-03-31/event-source-mappings",
            &esm_ctx(
                &lease,
                Action::Create,
                "ab",
                &[("sourceArn", source_arn), ("functionId", "wrong")],
                &create_body
            ),
            create_body.clone()
        )
        .await
        .is_err()
    );
    let ServiceReply::Published(uuid) = stack_rpc::decode(
        &send_esm(
            Method::POST,
            "/2015-03-31/event-source-mappings",
            &create_ctx,
            create_body.clone(),
        )
        .await?
        .body,
    )?
    else {
        panic!()
    };
    assert!(
        matches!(stack_rpc::decode::<ServiceReply>(&send_esm(Method::POST, "/2015-03-31/event-source-mappings", &create_ctx, create_body).await?.body)?, ServiceReply::Published(ref id) if id == &uuid)
    );
    let alt_body = Bytes::from(serde_json::to_vec(
        &json!({"EventSourceArn": source_arn, "FunctionName": "worker", "Enabled": false, "BatchSize": 5}),
    )?);
    let mut conflicting = create_ctx;
    conflicting.payload = model::ChunkId::from_bytes(&alt_body).0;
    assert!(
        send_esm(
            Method::POST,
            "/2015-03-31/event-source-mappings",
            &conflicting,
            alt_body
        )
        .await
        .is_err()
    );

    let item_path = format!("/2015-03-31/event-source-mappings/{uuid}");
    let upd_body = Bytes::from(serde_json::to_vec(
        &json!({"Enabled": false, "BatchSize": 3}),
    )?);
    assert!(
        send_esm(
            Method::PUT,
            &item_path,
            &esm_ctx(
                &lease,
                Action::Update(uuid.clone()),
                "b1",
                &[
                    ("sourceArn", "arn:gamja:sqs:us-east-1:root:shop-foreign"),
                    ("functionId", fn_id.as_str())
                ],
                &upd_body
            ),
            upd_body.clone()
        )
        .await
        .is_err()
    );
    h.state.release_lease(&target(), &lease).await?;
    let destroy_state = h.state.clone().managed("cli".into(), false, true);
    let d_lease = destroy_state
        .acquire_lease(&target(), "destroy", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    assert!(
        send_esm(
            Method::PUT,
            &item_path,
            &esm_ctx(
                &d_lease,
                Action::Update(uuid.clone()),
                "b4",
                &base_deps,
                &upd_body
            ),
            upd_body
        )
        .await
        .is_err()
    );
    let del_ctx = esm_ctx(
        &d_lease,
        Action::Delete(uuid.clone()),
        "c1",
        &[("sourceArn", source_arn)],
        &Bytes::new(),
    );
    for _ in 0..2 {
        assert!(
            matches!(stack_rpc::decode::<ServiceReply>(&send_esm(Method::DELETE, &item_path, &del_ctx, Bytes::new()).await?.body)?, ServiceReply::Published(ref id) if id == &uuid)
        );
    }
    destroy_state.release_lease(&target(), &d_lease).await?;

    let head = s3_call(&h.api, Method::HEAD, "/shop-events", None, Bytes::new()).await?;
    let (bucket_id, bucket_gen) = (
        head.headers[headers::RESOURCE_INCARNATION]
            .to_str()?
            .to_owned(),
        head.headers[headers::BUCKET_OWNER_GENERATION]
            .to_str()?
            .to_owned(),
    );
    let (cur_rev, _) = h.get_notifications("shop-events").await?;
    let s3_lease = h
        .state
        .acquire_lease(&target(), "s3-sec", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    let merged_cfg = contracts::notification::BucketNotificationConfig {
        queue_configurations: vec![contracts::notification::BucketNotificationRule {
            id: Some("foreign-rule".into()),
            queue_arn: "arn:gamja:sqs:us-east-1:root:shop-foreign".into(),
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
        expected_revision: Some(cur_rev),
        operation_id: "d1".repeat(32),
        dependencies: BTreeMap::from([
            ("bucket".into(), bucket_id.clone()),
            ("bucketGeneration".into(), bucket_gen),
        ]),
        payload: model::ChunkId::from_bytes(&merged_body).0,
    };
    let mut wrong_gen = s3_ctx.clone();
    wrong_gen
        .dependencies
        .insert("bucketGeneration".into(), "999999".into());
    assert!(
        h.api
            .stack_resource(
                &wrong_gen,
                Request::put("/shop-events?notification")
                    .body(merged_body.clone())
                    .unwrap()
            )
            .await
            .is_err()
    );
    let mut dropped = merged_cfg.clone();
    dropped.queue_configurations.clear();
    let dropped_body = Bytes::from(serde_json::to_vec(&dropped)?);
    let mut edit_foreign = s3_ctx.clone();
    edit_foreign.operation_id = "d2".repeat(32);
    edit_foreign.payload = model::ChunkId::from_bytes(&dropped_body).0;
    assert!(matches!(
        h.api
            .stack_resource(
                &edit_foreign,
                Request::put("/shop-events?notification")
                    .body(dropped_body)
                    .unwrap()
            )
            .await,
        Err(PublicApiError::Response {
            status: StatusCode::CONFLICT,
            ..
        })
    ));
    for _ in 0..2 {
        assert!(
            matches!(stack_rpc::decode::<ServiceReply>(&h.api.stack_resource(&s3_ctx, Request::put("/shop-events?notification").body(merged_body.clone()).unwrap()).await?.body)?, ServiceReply::Published(ref id) if id == &bucket_id)
        );
    }
    h.state.release_lease(&target(), &s3_lease).await?;

    h.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn triggers_lifecycle_updates_and_crash_resume() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, s3_key) = h
        .upload_code(
            "lifecycle_worker.zip",
            "exports.handler = async () => ({ ok: true });",
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &s3_key);
    let infra_spec = format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{fn_block}\n\
         [buckets.events]\nname = \"shop-events\"\ndeletionPolicy = \"delete\"\n\
         [tables.orders]\nname = \"shop-orders\"\ndeletionPolicy = \"delete\"\npartitionKey = {{ name = \"pk\", type = \"S\" }}\nstream = \"newAndOldImages\"\n\
         [queues.jobs]\nname = \"shop-jobs\"\n[queues.dlq]\nname = \"shop-dlq\"\n[queues.crash]\nname = \"shop-crash\"\n"
    );
    assert!(h.apply_spec(&infra_spec).await?.is_success());
    h.add_s3_permission(
        "worker",
        "allow-shop-events",
        "arn:aws:s3:::shop-events",
        "root",
    )
    .await?;

    let mk_triggers = |sqs_en: bool, sched_expr: &str, sched_dlq: bool| {
        let on_fail = if sched_dlq {
            "onFailure = \"dlq\"\n"
        } else {
            ""
        };
        format!(
            "{infra_spec}\n\
             [triggers.on-sqs]\nfunction = \"worker\"\nonFailure = \"dlq\"\nbatchSize = 5\nenabled = {sqs_en}\n[triggers.on-sqs.source.sqs]\nqueue = \"jobs\"\n\
             [triggers.on-s3]\nfunction = \"worker\"\n[triggers.on-s3.source.s3]\nbucket = \"events\"\nevents = [\"s3:ObjectCreated:Put\"]\nprefix = \"in/\"\n\
             [triggers.on-stream]\nfunction = \"worker\"\nbatchSize = 20\n[triggers.on-stream.source.tableStream]\ntable = \"orders\"\nstartingPosition = \"trimHorizon\"\n\
             [triggers.on-schedule]\nfunction = \"worker\"\n{on_fail}[triggers.on-schedule.source.schedule]\nexpression = \"{sched_expr}\"\n"
        )
    };
    let full_spec = mk_triggers(true, "rate(5 minutes)", false);
    let r1 = h.apply_spec(&full_spec).await?;
    assert!(r1.is_success() && r1.applied.len() == 4);
    assert_eq!(h.list_esms("worker").await?.len(), 3);
    let (rev, xml) = h.get_notifications("shop-events").await?;
    assert!(rev == 1 && xml.contains("stack:shop:on-s3"));
    assert!(!h.plan_spec(&full_spec).await?.has_changes());
    assert!(h.apply_spec(&full_spec).await?.applied.is_empty());

    let inv = h.state.load(&target()).await?;
    let sqs_uuid = inv.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "on-sqs")]
        .id
        .0
        .clone();
    let sched_uuid = inv.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "on-schedule")]
        .id
        .0
        .clone();

    assert!(
        h.apply_spec(&mk_triggers(false, "rate(10 minutes)", true))
            .await?
            .is_success()
    );
    assert_eq!(h.get_esm(&sqs_uuid).await?["State"], "Disabled");
    assert_eq!(
        h.get_esm(&sched_uuid).await?["DestinationConfig"]["OnFailure"]["Destination"],
        "arn:gamja:sqs:us-east-1:root:shop-dlq"
    );
    assert!(h.apply_spec(&full_spec).await?.is_success());
    assert!(
        h.get_esm(&sched_uuid)
            .await?
            .get("DestinationConfig")
            .is_none()
    );

    // Crash after CreateEventSourceMapping before journal commit; resume adopts without duplicate.
    let crash_spec = format!(
        "{full_spec}\n[triggers.on-crash]\nfunction = \"worker\"\n[triggers.on-crash.source.sqs]\nqueue = \"crash\"\n"
    );
    let crash_addr = ResourceAddr::new(ResourceKind::Trigger, "on-crash");
    let crashing = CrashOnCommit {
        inner: h.state.clone(),
        crash_addr: crash_addr.clone(),
        armed: AtomicBool::new(true),
    };
    assert!(
        apply(
            &target(),
            &graph(&crash_spec),
            &crashing,
            &h.drivers,
            &ApplyOptions::default()
        )
        .await
        .is_err()
    );
    let pending_rec = h.state.load(&target()).await?;
    assert!(
        pending_rec.pending().contains_key(&crash_addr)
            && !pending_rec.inventory().contains_key(&crash_addr)
    );
    let esms_after = h.list_esms("worker").await?;
    assert_eq!(esms_after.len(), 4);
    let created_uuid = esms_after
        .iter()
        .find(|m| m["EventSourceArn"].as_str().unwrap().contains("shop-crash"))
        .unwrap()["UUID"]
        .as_str()
        .unwrap()
        .to_owned();
    let resumed = h.apply_spec(&crash_spec).await?;
    assert!(resumed.is_success() && resumed.resumed_pending == 1);
    let final_rec = h.state.load(&target()).await?;
    assert!(
        final_rec.pending().is_empty() && final_rec.inventory()[&crash_addr].id.0 == created_uuid
    );
    assert_eq!(h.list_esms("worker").await?.len(), 4);

    h.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn triggers_on_failure_dlq_routing() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, s3_key) = h
        .upload_code(
            "failing.zip",
            r#"exports.handler = async () => { throw new Error("boom-from-handler"); };"#,
        )
        .await?;
    let dlq_spec = format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{}\n\
         [queues.dlq]\nname = \"shop-dlq\"\n\
         [triggers.sched-dlq]\nfunction = \"worker\"\nonFailure = \"dlq\"\n[triggers.sched-dlq.source.schedule]\nexpression = \"rate(1 minute)\"\n\
         [triggers.sched-default]\nfunction = \"worker\"\n[triggers.sched-default.source.schedule]\nexpression = \"rate(2 minutes)\"\n",
        base_iam_and_fn(&bucket, &s3_key)
    );
    assert!(h.apply_spec(&dlq_spec).await?.is_success());
    let inv = h.state.load(&target()).await?;
    let dlq_uuid = inv.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "sched-dlq")]
        .id
        .0
        .clone();
    let default_uuid = inv.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "sched-default")]
        .id
        .0
        .clone();
    let clock = Arc::new(FixtureClock::new(now_ms()));
    clock.advance(180_000);
    let poller = ScheduleEventSourcePoller::with_clock(
        h.fn_service.clone(),
        "sched-poller".into(),
        clock.clone(),
    );
    let cancel = CancellationToken::new();
    for uuid in [&default_uuid, &dlq_uuid] {
        let m = h.acquire_esm(uuid, "sched-poller", clock.now_ms()).await?;
        assert!(matches!(
            poller.poll_once(&m, &cancel).await,
            PollOutcome::Processed { .. }
        ));
    }
    let dlq_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let (mut dlq_msgs, mut default_dlq) = (Vec::new(), Vec::new());
    while (dlq_msgs.is_empty() || default_dlq.is_empty())
        && tokio::time::Instant::now() < dlq_deadline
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
    let dlq_body: Value = serde_json::from_str(dlq_msgs[0]["Body"].as_str().unwrap())?;
    assert!(
        dlq_body["requestContext"]["condition"] == "RetriesExhausted"
            && dlq_body["responsePayload"]["errorMessage"]
                .as_str()
                .unwrap()
                .contains("boom-from-handler")
    );
    assert!(
        default_dlq.len() == 1
            && default_dlq[0]["request_id"]
                .as_str()
                .unwrap()
                .starts_with(&default_uuid)
    );
    h.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn triggers_stream_table_create_before_delete_replace() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, s3_key) = h
        .upload_code(
            "stream_worker.zip",
            r#"exports.handler = async (event) => {
                for (const rec of event.Records ?? []) {
                    const pk = rec.dynamodb?.Keys?.pk?.S ?? "unknown";
                    const r = await gamja.fetchInternal("sqs", "/", {
                        method: "POST",
                        headers: { "content-type": "application/x-amz-json-1.0", "x-amz-target": "AmazonSQS.SendMessage" },
                        body: JSON.stringify({ QueueUrl: "/root/shop-sink", MessageBody: JSON.stringify({ pk }) }),
                    });
                    if (!r.ok) throw new Error("sqs send failed: " + r.status);
                }
                return { count: (event.Records ?? []).length };
            };"#,
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &s3_key);
    let stream_spec = |source_table: &str| {
        format!(
            "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{fn_block}\n\
             [tables.orders_a]\nname = \"shop-orders-a\"\ndeletionPolicy = \"delete\"\npartitionKey = {{ name = \"pk\", type = \"S\" }}\nstream = \"newAndOldImages\"\n\
             [tables.orders_b]\nname = \"shop-orders-b\"\ndeletionPolicy = \"delete\"\npartitionKey = {{ name = \"pk\", type = \"S\" }}\nstream = \"newAndOldImages\"\n\
             [queues.sink]\nname = \"shop-sink\"\n\
             [triggers.on-stream]\nfunction = \"worker\"\n[triggers.on-stream.source.tableStream]\ntable = \"{source_table}\"\nstartingPosition = \"trimHorizon\"\n"
        )
    };
    assert!(h.apply_spec(&stream_spec("orders_a")).await?.is_success());
    let stream_addr = ResourceAddr::new(ResourceKind::Trigger, "on-stream");
    let old_stream_uuid = h.state.load(&target()).await?.inventory()[&stream_addr]
        .id
        .0
        .clone();
    ddb_call(
        &h.api,
        "PutItem",
        &json!({"TableName": "shop-orders-a", "Item": {"pk": {"S": "a-1"}}}),
    )
    .await?;
    let stream_poller = TableStreamPoller::new(
        h.fn_service.clone(),
        function::esm::EsmSupervisorConfig::from_gateway("stream-poller".into(), 4),
    );
    let cancel = CancellationToken::new();
    assert!(matches!(
        stream_poller
            .poll_once(
                &h.acquire_esm(&old_stream_uuid, "stream-poller", now_ms())
                    .await?,
                &cancel
            )
            .await,
        PollOutcome::Processed { .. }
    ));

    let spec_b = stream_spec("orders_b");
    ddb_call(
        &h.api,
        "PutItem",
        &json!({"TableName": "shop-orders-b", "Item": {"pk": {"S": "b-1"}}}),
    )
    .await?;
    h.log.take();
    assert!(h.apply_spec(&spec_b).await?.is_success());
    let reqs = h.log.take();
    let create_pos = reqs
        .iter()
        .position(|(m, p, a)| {
            m == "POST"
                && p == "/2015-03-31/event-source-mappings"
                && matches!(a, Some(Action::Create))
        })
        .unwrap();
    let delete_pos = reqs
        .iter()
        .position(|(m, p, a)| {
            m == "DELETE"
                && p == &format!("/2015-03-31/event-source-mappings/{old_stream_uuid}")
                && matches!(a, Some(Action::Delete(id)) if id == &old_stream_uuid)
        })
        .unwrap();
    assert!(create_pos < delete_pos, "CreateBeforeDelete violated");
    let new_stream_uuid = h.state.load(&target()).await?.inventory()[&stream_addr]
        .id
        .0
        .clone();
    assert!(new_stream_uuid != old_stream_uuid && h.get_esm(&old_stream_uuid).await.is_err());
    assert!(matches!(
        stream_poller
            .poll_once(
                &h.acquire_esm(&new_stream_uuid, "stream-poller", now_ms())
                    .await?,
                &cancel
            )
            .await,
        PollOutcome::Processed { .. }
    ));
    let pks: Vec<String> = h
        .receive_sqs_wait("shop-sink", 0)
        .await?
        .into_iter()
        .map(|m| {
            serde_json::from_str::<Value>(m["Body"].as_str().unwrap()).unwrap()["pk"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert!(
        pks.contains(&"a-1".to_owned()) && pks.contains(&"b-1".to_owned()),
        "{pks:?}"
    );

    h.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn branch_target_full_lifecycle_cow_isolation_and_destroy() -> TestResult {
    let h = Box::pin(StackHarness::start()).await?;
    let (code_bucket, code_key) = h
        .upload_code(
            "branch-ingest.zip",
            "export default async () => ({ ok: true });",
        )
        .await?;
    let deploy_client = StackDeployClient::public(h.api.clone())
        .with_registry(h.registry.as_ref().unwrap().public_client.clone());

    let base_spec = |skip_stream: bool, extra_table: bool| {
        format!(
            "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\naccount = \"root\"\n\
         [buckets.assets]\n[tables.orders]\npartitionKey = {{ name = \"pk\", type = \"S\" }}\nstream = \"newAndOldImages\"\n{}\
         [iam.policies]\nreader = '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:PutObject\",\"dynamodb:GetItem\",\"dynamodb:PutItem\"],\"Resource\":[\"ref:bucket.assets/*\",\"ref:table.orders\"{}]}}]}}'\n\
         [iam.roles.worker]\npolicies = [\"reader\"]\ntrust = {{ document = '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Allow\",\"Principal\":{{\"Service\":\"lambda.amazonaws.com\",\"Gamja\":\"root\"}},\"Action\":\"sts:AssumeRole\"}}]}}' }}\n\
         [functions.ingest]\nruntime = \"nodejs22.x\"\nhandler = \"index.handler\"\ncode = {{ bucket = \"{code_bucket}\", key = \"{code_key}\" }}\nrole = \"worker\"\n\
         [triggers.on-order]\nfunction = \"ingest\"\nsource = {{ tableStream = {{ table = \"orders\", startingPosition = \"latest\" }} }}\n{}\
         [triggers.tick]\nfunction = \"ingest\"\nsource = {{ schedule = {{ expression = \"rate(10 minutes)\" }} }}\n\
         [outputs]\nappRole = \"worker\"\n",
            if extra_table {
                "[tables.orders2]\npartitionKey = { name = \"pk\", type = \"S\" }\n"
            } else {
                ""
            },
            if extra_table {
                r#", "ref:table.orders2""#
            } else {
                ""
            },
            if skip_stream {
                "onBranch = \"skip\"\n"
            } else {
                ""
            },
        )
    };

    let main_toml = base_spec(false, false);
    assert!(h.apply_spec(&main_toml).await?.is_success());
    let main_before = h.state.load(&target()).await?;
    let main_reader_before = h
        ._authority
        .authz_store()
        .get_policy("root", "reader")?
        .unwrap()
        .policy_json;
    s3_call(
        &h.api,
        Method::PUT,
        "/assets/main.txt",
        None,
        Bytes::from_static(b"main-data"),
    )
    .await?;
    ddb_call(
        &h.api,
        "PutItem",
        &json!({"TableName": "orders", "Item": {"pk": {"S": "main-key"}, "v": {"S": "main-val"}}}),
    )
    .await?;

    let branch = BranchName::parse("pr-1").unwrap();
    let opts = ResolverOptions::default();

    // Plan-time refusals fail closed before creating any remote branch or IAM policy.
    let unskipped = validate(&parse_toml(&main_toml).unwrap()).unwrap();
    assert!(
        !plan_branch(&deploy_client, &unskipped, &branch, "cli", &opts)
            .await?
            .errors
            .is_empty()
    );
    assert!(matches!(
        deploy_branch(&deploy_client, &unskipped, &branch, "cli", &opts).await,
        Err(DeployError::Engine(EngineError::PlanErrors(_)))
    ));
    assert!(
        deploy_client
            .get_stack_branch(&stack_branch_name("shop", &branch))
            .await?
            .is_none()
    );

    let unsupported = validate(
        &parse_toml(&base_spec(true, false).replace(
            r#""s3:GetObject","s3:PutObject""#,
            r#""s3:DeleteBucket","s3:GetObject""#,
        ))
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        deploy_branch(
            &deploy_client,
            &unsupported,
            &BranchName::parse("pr-bad").unwrap(),
            "cli",
            &opts
        )
        .await,
        Err(DeployError::Engine(EngineError::PlanErrors(_)))
    ));
    assert!(
        h._authority
            .authz_store()
            .get_policy("root", "reader--pr-bad")?
            .is_none()
    );

    // Deploy pr-1 + sibling pr-2; verify outputs, idempotency, and live STS CoW isolation + cross-branch 403 denials.
    let branch_spec = validate(&parse_toml(&base_spec(true, true)).unwrap()).unwrap();
    let report = deploy_branch(&deploy_client, &branch_spec, &branch, "cli", &opts).await?;
    let mut actual_members: Vec<_> = report
        .stack_branch
        .as_ref()
        .unwrap()
        .members
        .iter()
        .map(|m| MemberSpec::new(m.service, &m.resource))
        .collect();
    actual_members.sort();
    assert_eq!(
        actual_members,
        vec![
            MemberSpec::new(MemberService::S3, "assets"),
            MemberSpec::new(MemberService::Table, "orders")
        ]
    );
    let (s3_bid, tbl_bid) = (
        &report.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"],
        &report.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"],
    );
    assert!(
        deploy_branch(&deploy_client, &branch_spec, &branch, "cli", &opts)
            .await?
            .apply
            .applied
            .is_empty()
    );

    let sibling_branch = BranchName::parse("pr-2").unwrap();
    let sibling =
        deploy_branch(&deploy_client, &branch_spec, &sibling_branch, "cli", &opts).await?;
    let (sib_s3_bid, sib_tbl_bid) = (
        &sibling.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"],
        &sibling.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"],
    );

    let admin = h
        ._authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            ADMIN_PASSWORD.to_owned().into(),
        )
        .await?;
    let assumer = h._authority.create_static_key(&admin.cookie, &admin.csrf_token, auth::static_key::CreateStaticKeyRequest {
        name: "branch-role-assumer".into(), description: "assume".into(), namespace: None, role_arn: None,
        policy_json: Some(json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":contracts::iam_actions::sts::ASSUME_ROLE,"Resource":"*"}]}).to_string()),
        expires_at: None,
    }).await?;
    let sess = h
        ._authority
        .signing_session(&assumer.access_key)
        .await?
        .unwrap();
    let assumed = h
        ._authority
        .assume_role_with_session(
            &assumer.access_key,
            &sess,
            auth::sts::assume::AssumeRoleRequest {
                role_arn: &report.outputs["AWS_ROLE_ARN"],
                role_session_name: "branch-pr-1",
                duration_seconds: Some(900),
                ..Default::default()
            },
        )
        .await?
        .credentials;
    let role_api = PublicClient::new(
        h.api.origin(),
        REGION,
        Arc::new(StaticCreds(Credentials {
            access_key_id: assumed.access_key_id,
            secret_access_key: assumed.secret_access_key,
            session_token: Some(assumed.session_token.into()),
            expires_at: Some(assumed.expiration),
        })),
        Arc::new(auth::sigv4::SigV4Signer),
        HttpClient::new(HttpClientConfig::default())?,
    )?;

    s3_call(
        &role_api,
        Method::PUT,
        "/assets/branch-only.txt",
        Some(s3_bid),
        Bytes::from_static(b"branch-data"),
    )
    .await?;
    assert_eq!(
        s3_call(
            &role_api,
            Method::GET,
            "/assets/main.txt",
            Some(s3_bid),
            Bytes::new()
        )
        .await?
        .body
        .as_ref(),
        b"main-data"
    );
    for bad_sel in [None, Some("main"), Some(sib_s3_bid.as_str())] {
        assert!(matches!(
            s3_call(
                &role_api,
                Method::GET,
                "/assets/main.txt",
                bad_sel,
                Bytes::new()
            )
            .await,
            Err(PublicApiError::Response {
                status: StatusCode::FORBIDDEN,
                code: AwsErrorCode::AccessDenied,
                ..
            })
        ));
        assert!(matches!(
            s3_call(
                &role_api,
                Method::PUT,
                "/assets/pwn.txt",
                bad_sel,
                Bytes::from_static(b"pwn")
            )
            .await,
            Err(PublicApiError::Response {
                status: StatusCode::FORBIDDEN,
                code: AwsErrorCode::AccessDenied,
                ..
            })
        ));
    }
    assert!(matches!(
        s3_call(
            &h.api,
            Method::GET,
            "/assets/branch-only.txt",
            None,
            Bytes::new()
        )
        .await,
        Err(PublicApiError::Response {
            status: StatusCode::NOT_FOUND,
            ..
        })
    ));

    ddb_call(&role_api, "PutItem", &json!({"TableName": "orders", "BranchName": tbl_bid, "Item": {"pk": {"S": "branch-key"}, "v": {"S": "branch-val"}}})).await?;
    assert_eq!(ddb_call(&role_api, "GetItem", &json!({"TableName": "orders", "BranchName": tbl_bid, "Key": {"pk": {"S": "branch-key"}}})).await?.json::<Value>()?["Item"]["v"]["S"], "branch-val");
    for bad_sel in [None, Some("main"), Some(sib_tbl_bid.as_str())] {
        let mut get_b = json!({"TableName": "orders", "Key": {"pk": {"S": "main-key"}}});
        if let Some(sel) = bad_sel {
            get_b["BranchName"] = json!(sel);
        }
        assert!(matches!(
            ddb_call(&role_api, "GetItem", &get_b).await,
            Err(PublicApiError::Response {
                status: StatusCode::BAD_REQUEST,
                code: AwsErrorCode::AccessDeniedException,
                ..
            })
        ));
    }
    ddb_call(&role_api, "PutItem", &json!({"TableName": report.outputs["GAMJA_TABLE_ORDERS2"], "Item": {"pk": {"S": "local-key"}, "v": {"S": "local-val"}}})).await?;
    assert!(
        ddb_call(
            &h.api,
            "GetItem",
            &json!({"TableName": "orders", "Key": {"pk": {"S": "branch-key"}}})
        )
        .await?
        .json::<Value>()?
        .get("Item")
        .is_none()
    );

    // Destroy both branches and verify cleanup + main intact.
    assert!(
        destroy_branch(&deploy_client, "root", "shop", &sibling_branch, "cli")
            .await?
            .deployment_deleted
    );
    let destroyed = destroy_branch(&deploy_client, "root", "shop", &branch, "cli").await?;
    assert!(
        destroyed.apply.is_some() && destroyed.stack_branch_deleted && destroyed.deployment_deleted
    );
    assert!(
        ddb_call(
            &h.api,
            "DescribeTable",
            &json!({"TableName": "orders2--pr-1"})
        )
        .await
        .is_err()
    );
    assert!(
        h._authority
            .authz_store()
            .get_policy("root", "reader--pr-1")?
            .is_none()
    );
    assert!(
        !destroy_branch(&deploy_client, "root", "shop", &branch, "cli")
            .await?
            .deployment_deleted
    );
    assert_eq!(
        h._authority
            .authz_store()
            .get_policy("root", "reader")?
            .unwrap()
            .policy_json,
        main_reader_before
    );
    assert_eq!(h.state.load(&target()).await?, main_before);
    assert_eq!(
        s3_call(&h.api, Method::GET, "/assets/main.txt", None, Bytes::new())
            .await?
            .body
            .as_ref(),
        b"main-data"
    );

    h.shutdown().await;
    Ok(())
}
