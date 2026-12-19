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
    ports::{AsyncInvocationQueue, EventSourceMappingStore},
    store::{PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use gamja_agent::{AgentNode, test_support::replicated_pair};
use gamja_console::{ConsoleAdminNode, ConsoleConfig, ConsoleUserNode};
use gamja_controller::ControllerNode;
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gateway::function::{
    FunctionGatewayConfig,
    gateway::{
        AsyncWorkerConfig, AsyncWorkerPool, FunctionGatewayApp, GatewayService, IdVaultRoleAssumer,
        build_service, serve_http,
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
                let (proxy, data_origin, ctrl_origin) = (
                    proxy_client.clone(),
                    data_origin.clone(),
                    ctrl_origin.clone(),
                );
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
        let zip = zip_bytes(&[("index.js", js)]);
        s3_call(
            &self.api,
            Method::PUT,
            &format!("/{}/{key}", self.code_bucket),
            None,
            zip,
        )
        .await?;
        Ok((self.code_bucket.clone(), key.to_owned()))
    }

    async fn add_s3_permission(
        &self,
        function_name: &str,
        sid: &str,
        bucket_arn: &str,
        account: &str,
    ) -> TestResult<()> {
        let body = json!({
            "StatementId": sid, "Action": "lambda:InvokeFunction",
            "Principal": "s3.amazonaws.com", "SourceArn": bucket_arn, "SourceAccount": account,
        });
        let req = Request::post(format!("/2015-03-31/functions/{function_name}/policy"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(serde_json::to_vec(&body)?))?;
        assert_eq!(
            self.api.call(ServiceId::Lambda, req).await?.status,
            StatusCode::CREATED
        );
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
        let resp = s3_call(
            &self.api,
            Method::GET,
            &format!("/{bucket}?notification"),
            None,
            Bytes::new(),
        )
        .await?;
        let rev = resp.headers[headers::RESOURCE_REVISION]
            .to_str()?
            .parse::<u64>()?;
        Ok((rev, String::from_utf8(resp.body.to_vec())?))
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

    let mk_triggers = |sqs_enabled: bool, sched_expr: &str, sched_dlq: bool| {
        let on_fail = if sched_dlq {
            "onFailure = \"dlq\"\n"
        } else {
            ""
        };
        format!(
            "{infra_spec}\n\
             [triggers.on-sqs]\nfunction = \"worker\"\nonFailure = \"dlq\"\nbatchSize = 5\nenabled = {sqs_enabled}\n[triggers.on-sqs.source.sqs]\nqueue = \"jobs\"\n\
             [triggers.on-s3]\nfunction = \"worker\"\n[triggers.on-s3.source.s3]\nbucket = \"events\"\nevents = [\"s3:ObjectCreated:Put\"]\nprefix = \"in/\"\n\
             [triggers.on-stream]\nfunction = \"worker\"\nbatchSize = 20\n[triggers.on-stream.source.tableStream]\ntable = \"orders\"\nstartingPosition = \"trimHorizon\"\n\
             [triggers.on-schedule]\nfunction = \"worker\"\n{on_fail}[triggers.on-schedule.source.schedule]\nexpression = \"{sched_expr}\"\n"
        )
    };
    let full_spec = mk_triggers(true, "rate(5 minutes)", false);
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
    assert!(r1.is_success() && r1.applied.len() == 4);
    assert_eq!(h.list_esms("worker").await?.len(), 3);
    let (rev, xml) = h.get_notifications("shop-events").await?;
    assert!(rev == 1 && xml.contains("stack:shop:on-s3"));

    assert!(!h.plan_spec(&full_spec).await?.has_changes());
    assert!(h.apply_spec(&full_spec).await?.applied.is_empty());

    let inv = h.state.load(&target()).await?;
    let sqs_uuid = inv.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "on-sqs")]
        .id
        .clone();
    let sched_uuid = inv.inventory()[&ResourceAddr::new(ResourceKind::Trigger, "on-schedule")]
        .id
        .clone();

    let updated_spec = mk_triggers(false, "rate(10 minutes)", true);
    let upd_plan = h.plan_spec(&updated_spec).await?;
    assert_eq!(
        upd_plan
            .changes
            .iter()
            .find(|c| c.addr.logical == "on-sqs")
            .unwrap()
            .action,
        ChangeAction::Update
    );
    let sched_ch = upd_plan
        .changes
        .iter()
        .find(|c| c.addr.logical == "on-schedule")
        .unwrap();
    assert_eq!(sched_ch.action, ChangeAction::Update);
    assert!(
        sched_ch
            .fields
            .iter()
            .any(|f| f.path == "/triggers/on-schedule/onFailure"
                && f.before == json!("default-dlq")
                && f.after == json!("arn:gamja:sqs:us-east-1:root:shop-dlq"))
    );

    assert!(h.apply_spec(&updated_spec).await?.is_success());
    assert_eq!(h.get_esm(&sqs_uuid.0).await?["State"], "Disabled");
    let sched_live = h.get_esm(&sched_uuid.0).await?;
    assert_eq!(sched_live["ScheduleExpression"], "rate(10 minutes)");
    assert_eq!(
        sched_live["DestinationConfig"]["OnFailure"]["Destination"],
        "arn:gamja:sqs:us-east-1:root:shop-dlq"
    );

    assert!(h.apply_spec(&full_spec).await?.is_success());
    assert!(
        h.get_esm(&sched_uuid.0)
            .await?
            .get("DestinationConfig")
            .is_none()
    );

    // AC 2: Crash after CreateEventSourceMapping and before journal commit; resume adopts without duplicate.
    let crash_spec = format!(
        "{full_spec}\n[triggers.on-crash]\nfunction = \"worker\"\n[triggers.on-crash.source.sqs]\nqueue = \"crash\"\n"
    );
    let crash_addr = ResourceAddr::new(ResourceKind::Trigger, "on-crash");
    let crashing_state = CrashOnCommit {
        inner: h.state.clone(),
        crash_addr: crash_addr.clone(),
        armed: AtomicBool::new(true),
    };
    assert!(
        apply(
            &target(),
            &graph(&crash_spec),
            &crashing_state,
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
async fn ac3_s3_permission_prerequisite_dry_run_delivery_drift_and_prune() -> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, key) = h
        .upload_code(
            "s3_worker.zip",
            r#"exports.handler = async (event) => {
                const key = event.Records?.[0]?.s3?.object?.key ?? "missing";
                const resp = await gamja.fetchInternal("sqs", "/", {
                    method: "POST",
                    headers: { "content-type": "application/x-amz-json-1.0", "x-amz-target": "AmazonSQS.SendMessage" },
                    body: JSON.stringify({ QueueUrl: "/root/shop-delivered", MessageBody: JSON.stringify({ key }) }),
                });
                if (!resp.ok) throw new Error("sqs send failed: " + resp.status);
                return { delivered: key };
            };"#,
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &key);
    let infra_spec = format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{fn_block}\n\
         [buckets.events]\nname = \"shop-events\"\ndeletionPolicy = \"delete\"\n\
         [queues.foreign]\nname = \"shop-foreign\"\n[queues.delivered]\nname = \"shop-delivered\"\n"
    );
    assert!(h.apply_spec(&infra_spec).await?.is_success());

    let foreign_xml = Bytes::from_static(br#"<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>foreign-rule</Id><Queue>arn:aws:sqs:us-east-1:000000000000:shop-foreign</Queue><Event>s3:ObjectRemoved:Delete</Event></QueueConfiguration></NotificationConfiguration>"#);
    s3_call(
        &h.api,
        Method::PUT,
        "/shop-events?notification",
        None,
        foreign_xml.clone(),
    )
    .await?;
    let (rev_init, xml_init) = h.get_notifications("shop-events").await?;
    assert!(rev_init == 1 && xml_init.contains("foreign-rule"));

    let s3_spec = format!(
        "{infra_spec}\n[triggers.on-upload]\nfunction = \"worker\"\n[triggers.on-upload.source.s3]\nbucket = \"events\"\nevents = [\"s3:ObjectCreated:Put\"]\nprefix = \"in/\"\n"
    );
    let trigger_addr = ResourceAddr::new(ResourceKind::Trigger, "on-upload");

    let missing = h.apply_spec(&s3_spec).await?;
    let failed = missing
        .failed
        .as_ref()
        .expect("missing permission must fail");
    assert!(failed.addr == trigger_addr && failed.error.contains("AddPermission"));
    assert_eq!(h.get_notifications("shop-events").await?.0, rev_init);

    for (sid, arn, acct) in [
        ("wrong-bucket", "arn:aws:s3:::other-bucket", "root"),
        ("wrong-account", "arn:aws:s3:::shop-events", "other-account"),
    ] {
        h.add_s3_permission("worker", sid, arn, acct).await?;
        assert!(h.apply_spec(&s3_spec).await?.failed.is_some());
        assert_eq!(h.get_notifications("shop-events").await?.0, rev_init);
    }

    h.add_s3_permission("worker", "exact-bucket", "arn:aws:s3:::shop-events", "root")
        .await?;
    let policy_before = h.get_policy("worker").await?;
    assert!(h.apply_spec(&s3_spec).await?.is_success());
    let (rev_after, xml_after) = h.get_notifications("shop-events").await?;
    assert!(
        rev_after == rev_init + 1
            && xml_after.contains("foreign-rule")
            && xml_after.matches("stack:shop:on-upload").count() == 1
    );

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
    assert_eq!(delivered.len(), 1);
    assert!(
        delivered[0]["Body"]
            .as_str()
            .unwrap()
            .contains("in%2Fphoto.png")
    );

    // Drift repair & prune preserve foreign rule and external policy.
    s3_call(
        &h.api,
        Method::PUT,
        "/shop-events?notification",
        None,
        foreign_xml,
    )
    .await?;
    let (rev_drifted, _) = h.get_notifications("shop-events").await?;
    assert!(h.apply_spec(&s3_spec).await?.is_success());
    let (rev_repaired, xml_repaired) = h.get_notifications("shop-events").await?;
    assert!(
        rev_repaired == rev_drifted + 1
            && xml_repaired.matches("stack:shop:on-upload").count() == 1
            && xml_repaired.contains("foreign-rule")
    );
    assert_eq!(h.get_policy("worker").await?, policy_before);

    assert!(h.apply_spec(&infra_spec).await?.is_success());
    let (rev_pruned, xml_pruned) = h.get_notifications("shop-events").await?;
    assert!(
        rev_pruned == rev_repaired + 1
            && !xml_pruned.contains("stack:shop:on-upload")
            && xml_pruned.contains("foreign-rule")
    );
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
    let spec = format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{}\n\
         [queues.dlq]\nname = \"shop-dlq\"\n\
         [triggers.sched-dlq]\nfunction = \"worker\"\nonFailure = \"dlq\"\n[triggers.sched-dlq.source.schedule]\nexpression = \"rate(1 minute)\"\n\
         [triggers.sched-default]\nfunction = \"worker\"\n[triggers.sched-default.source.schedule]\nexpression = \"rate(2 minutes)\"\n",
        base_iam_and_fn(&bucket, &key)
    );
    assert!(h.apply_spec(&spec).await?.is_success());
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
    let owner = "test-schedule-poller".to_owned();
    let poller =
        ScheduleEventSourcePoller::with_clock(h.fn_service.clone(), owner.clone(), clock.clone());
    let cancel = CancellationToken::new();
    for uuid in [&default_uuid, &dlq_uuid] {
        let mapping = h.acquire_esm(uuid, &owner, clock.now_ms()).await?;
        assert!(matches!(
            poller.poll_once(&mapping, &cancel).await,
            PollOutcome::Processed { .. }
        ));
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let (mut dlq_msgs, mut default_dlq) = (Vec::new(), Vec::new());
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
    assert_eq!(dlq_msgs.len(), 1);
    let dlq_body: Value = serde_json::from_str(dlq_msgs[0]["Body"].as_str().unwrap())?;
    assert_eq!(dlq_body["requestContext"]["condition"], "RetriesExhausted");
    assert!(
        dlq_body["responsePayload"]["errorMessage"]
            .as_str()
            .unwrap()
            .contains("boom-from-handler")
    );
    assert_eq!(default_dlq.len(), 1);
    assert!(
        default_dlq[0]["function_name"] == "worker"
            && default_dlq[0]["request_id"]
                .as_str()
                .unwrap()
                .starts_with(&default_uuid)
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
            r#"exports.handler = async (event) => {
                for (const r of event.Records ?? []) {
                    const pk = r.dynamodb?.Keys?.pk?.S ?? "unknown";
                    const resp = await gamja.fetchInternal("sqs", "/", {
                        method: "POST",
                        headers: { "content-type": "application/x-amz-json-1.0", "x-amz-target": "AmazonSQS.SendMessage" },
                        body: JSON.stringify({ QueueUrl: "/root/shop-sink", MessageBody: JSON.stringify({ pk }) }),
                    });
                    if (!resp.ok) throw new Error("sqs send failed: " + resp.status);
                }
                return { count: (event.Records ?? []).length };
            };"#,
        )
        .await?;
    let fn_block = base_iam_and_fn(&bucket, &key);
    let spec_for = |source_table: &str| {
        format!(
            "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{fn_block}\n\
             [tables.orders_a]\nname = \"shop-orders-a\"\ndeletionPolicy = \"delete\"\npartitionKey = {{ name = \"pk\", type = \"S\" }}\nstream = \"newAndOldImages\"\n\
             [tables.orders_b]\nname = \"shop-orders-b\"\ndeletionPolicy = \"delete\"\npartitionKey = {{ name = \"pk\", type = \"S\" }}\nstream = \"newAndOldImages\"\n\
             [queues.sink]\nname = \"shop-sink\"\n\
             [triggers.on-stream]\nfunction = \"worker\"\n[triggers.on-stream.source.tableStream]\ntable = \"{source_table}\"\nstartingPosition = \"trimHorizon\"\n"
        )
    };

    assert!(h.apply_spec(&spec_for("orders_a")).await?.is_success());
    let trigger_addr = ResourceAddr::new(ResourceKind::Trigger, "on-stream");
    let old_uuid = h.state.load(&target()).await?.inventory()[&trigger_addr]
        .id
        .0
        .clone();

    ddb_call(
        &h.api,
        "PutItem",
        &json!({"TableName": "shop-orders-a", "Item": {"pk": {"S": "a-1"}}}),
    )
    .await?;
    let owner = "stream-poller-1".to_owned();
    let poller = TableStreamPoller::new(
        h.fn_service.clone(),
        function::esm::EsmSupervisorConfig::from_gateway(owner.clone(), 4),
    );
    let cancel = CancellationToken::new();
    let old_mapping = h.acquire_esm(&old_uuid, &owner, now_ms()).await?;
    assert!(matches!(
        poller.poll_once(&old_mapping, &cancel).await,
        PollOutcome::Processed { .. }
    ));

    let spec_b = spec_for("orders_b");
    assert_eq!(
        h.plan_spec(&spec_b)
            .await?
            .changes
            .iter()
            .find(|c| c.addr == trigger_addr)
            .unwrap()
            .action,
        ChangeAction::Replace
    );
    ddb_call(
        &h.api,
        "PutItem",
        &json!({"TableName": "shop-orders-b", "Item": {"pk": {"S": "b-1"}}}),
    )
    .await?;

    h.log.take();
    assert!(h.apply_spec(&spec_b).await?.is_success());
    let requests = h.log.take();
    let create_pos = requests
        .iter()
        .position(|(m, p, a)| {
            m == "POST"
                && p == "/2015-03-31/event-source-mappings"
                && matches!(a, Some(Action::Create))
        })
        .expect("ESM create");
    let delete_pos = requests
        .iter()
        .position(|(m, p, a)| {
            m == "DELETE"
                && p == &format!("/2015-03-31/event-source-mappings/{old_uuid}")
                && matches!(a, Some(Action::Delete(id)) if id == &old_uuid)
        })
        .expect("ESM delete");
    assert!(create_pos < delete_pos, "CreateBeforeDelete violated");

    let new_uuid = h.state.load(&target()).await?.inventory()[&trigger_addr]
        .id
        .0
        .clone();
    assert!(
        new_uuid != old_uuid
            && h.get_esm(&old_uuid).await.is_err()
            && h.get_esm(&new_uuid).await?["State"] == "Enabled"
    );
    let new_mapping = h.acquire_esm(&new_uuid, &owner, now_ms()).await?;
    assert!(matches!(
        poller.poll_once(&new_mapping, &cancel).await,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_trigger_verification_rejects_stale_lease_mismatches_conflicts_and_verifies_exact_retry()
-> TestResult {
    let h = StackHarness::start_with_seeded_role().await?;
    let (bucket, key) = h
        .upload_code("verify.zip", "exports.handler = async () => true;")
        .await?;
    let infra_spec = format!(
        "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n{}\n\
         [buckets.events]\nname = \"shop-events\"\ndeletionPolicy = \"delete\"\n\
         [queues.jobs]\nname = \"shop-jobs\"\n[queues.other]\nname = \"shop-other\"\n",
        base_iam_and_fn(&bucket, &key)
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

    let send_esm = |method: Method, path: String, ctx: MutationContext, body: Bytes| {
        let api = h.api.clone();
        async move {
            let mut req = Request::builder().method(method).uri(path);
            if !body.is_empty() {
                req = req.header(http::header::CONTENT_TYPE, "application/json");
            }
            api.stack_resource(&ctx, req.body(body).unwrap()).await
        }
    };
    let esm_ctx = |lease: &Lease, action: Action, op: &str, deps: &[(&str, &str)], body: &Bytes| {
        MutationContext {
            target: target(),
            lease: lease.clone(),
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
    let assert_pub = |body: &[u8], expected: &str| {
        assert!(
            matches!(stack_rpc::decode::<ServiceReply>(body).unwrap(), ServiceReply::Published(ref id) if id == expected)
        );
    };

    let esm_path = "/2015-03-31/event-source-mappings".to_owned();
    let create_body = Bytes::from(serde_json::to_vec(
        &json!({"EventSourceArn": source_arn, "FunctionName": "worker", "Enabled": true, "BatchSize": 5}),
    )?);
    let base_deps = [("sourceArn", source_arn), ("functionId", fn_id.as_str())];
    let create_ctx = esm_ctx(&lease, Action::Create, "aa", &base_deps, &create_body);

    // Stale lease & mismatched functionId rejected on Create.
    let mut bad_lease = create_ctx.clone();
    bad_lease.lease = stale_lease.clone();
    assert!(
        send_esm(
            Method::POST,
            esm_path.clone(),
            bad_lease,
            create_body.clone()
        )
        .await
        .is_err()
    );
    let bad_fn = esm_ctx(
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
        send_esm(Method::POST, esm_path.clone(), bad_fn, create_body.clone())
            .await
            .is_err()
    );

    // Valid Create + exact retry return same UUID; conflicting retry rejected.
    let created = send_esm(
        Method::POST,
        esm_path.clone(),
        create_ctx.clone(),
        create_body.clone(),
    )
    .await?;
    let ServiceReply::Published(uuid) = stack_rpc::decode(&created.body)? else {
        panic!("expected Published")
    };
    assert_pub(
        &send_esm(
            Method::POST,
            esm_path.clone(),
            create_ctx.clone(),
            create_body,
        )
        .await?
        .body,
        &uuid,
    );
    assert_eq!(h.list_esms("worker").await?.len(), 1);

    let alt_body = Bytes::from(serde_json::to_vec(
        &json!({"EventSourceArn": source_arn, "FunctionName": "worker", "Enabled": false, "BatchSize": 5}),
    )?);
    let mut conflicting = create_ctx;
    conflicting.payload = model::ChunkId::from_bytes(&alt_body).0;
    assert!(
        send_esm(Method::POST, esm_path, conflicting, alt_body)
            .await
            .is_err()
    );

    // Update rejects FunctionName change and wrong sourceArn; valid Update + exact retry succeed.
    let item_path = format!("/2015-03-31/event-source-mappings/{uuid}");
    let bad_upd = Bytes::from(serde_json::to_vec(
        &json!({"FunctionName": "worker", "Enabled": false}),
    )?);
    assert!(
        send_esm(
            Method::PUT,
            item_path.clone(),
            esm_ctx(
                &lease,
                Action::Update(uuid.clone()),
                "b1",
                &base_deps,
                &bad_upd
            ),
            bad_upd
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
        send_esm(Method::PUT, item_path.clone(), wrong_src, upd_body.clone())
            .await
            .is_err()
    );
    for _ in 0..2 {
        assert_pub(
            &send_esm(
                Method::PUT,
                item_path.clone(),
                upd_ctx.clone(),
                upd_body.clone(),
            )
            .await?
            .body,
            &uuid,
        );
    }

    // Destroy lease rejects Update, allows Delete + exact retry.
    h.state.release_lease(&target(), &lease).await?;
    let destroy_state = h.state.clone().managed("cli".into(), false, true);
    let destroy_lease = destroy_state
        .acquire_lease(&target(), "destroy", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    assert!(
        send_esm(
            Method::PUT,
            item_path.clone(),
            esm_ctx(
                &destroy_lease,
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
        &destroy_lease,
        Action::Delete(uuid.clone()),
        "c1",
        &[("sourceArn", source_arn)],
        &Bytes::new(),
    );
    for _ in 0..2 {
        assert_pub(
            &send_esm(
                Method::DELETE,
                item_path.clone(),
                del_ctx.clone(),
                Bytes::new(),
            )
            .await?
            .body,
            &uuid,
        );
    }
    destroy_state
        .release_lease(&target(), &destroy_lease)
        .await?;

    // S3 notification signed security checks.
    let foreign_xml = Bytes::from_static(br#"<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>foreign-q</Id><Queue>arn:aws:sqs:us-east-1:000000000000:shop-other</Queue><Event>s3:ObjectRemoved:Delete</Event></QueueConfiguration></NotificationConfiguration>"#);
    s3_call(
        &h.api,
        Method::PUT,
        "/shop-events?notification",
        None,
        foreign_xml,
    )
    .await?;
    let head = s3_call(&h.api, Method::HEAD, "/shop-events", None, Bytes::new()).await?;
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

    let mut dropped = merged_cfg.clone();
    dropped.queue_configurations.clear();
    let dropped_body = Bytes::from(serde_json::to_vec(&dropped)?);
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
        assert_pub(
            &put_s3(s3_ctx.clone(), merged_body.clone()).await?.body,
            &bucket_id,
        );
    }

    let mut s3_alt = merged_cfg;
    s3_alt.function_configurations[0].events = vec!["s3:ObjectCreated:*".into()];
    let s3_alt_body = Bytes::from(serde_json::to_vec(&s3_alt)?);
    let mut s3_conflict = s3_ctx;
    s3_conflict.payload = model::ChunkId::from_bytes(&s3_alt_body).0;
    assert!(put_s3(s3_conflict, s3_alt_body).await.is_err());

    let (rev_final, xml_final) = h.get_notifications("shop-events").await?;
    assert!(
        rev_final == 2
            && xml_final.contains("foreign-q")
            && xml_final.contains("stack:shop:sec-s3")
    );
    h.state.release_lease(&target(), &s3_lease).await?;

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
            "[tables.orders2]\npartitionKey = { name = \"pk\", type = \"S\" }\n"
        } else {
            ""
        };
        format!(
            "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\naccount = \"root\"\n\
             [buckets.assets]\n[tables.orders]\npartitionKey = {{ name = \"pk\", type = \"S\" }}\nstream = \"newAndOldImages\"\n{extra_tbl}\
             [iam.policies]\nreader = '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:PutObject\",\"dynamodb:GetItem\",\"dynamodb:PutItem\"],\"Resource\":[\"ref:bucket.assets/*\",\"ref:table.orders\"{extra_ref}]}}]}}'\n\
             [iam.roles.worker]\npolicies = [\"reader\"]\ntrust = {{ document = '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Allow\",\"Principal\":{{\"Service\":\"lambda.amazonaws.com\",\"Gamja\":\"root\"}},\"Action\":\"sts:AssumeRole\"}}]}}' }}\n\
             [functions.ingest]\nruntime = \"nodejs22.x\"\nhandler = \"index.handler\"\ncode = {{ bucket = \"{code_bucket}\", key = \"{code_key}\" }}\nrole = \"worker\"\n\
             [triggers.on-order]\nfunction = \"ingest\"\nsource = {{ tableStream = {{ table = \"orders\", startingPosition = \"latest\" }} }}\n{skip_line}\
             [triggers.tick]\nfunction = \"ingest\"\nsource = {{ schedule = {{ expression = \"rate(10 minutes)\" }} }}\n\
             [outputs]\nappRole = \"worker\"\n"
        )
    };

    // 1. Deploy main and seed baseline S3 & Table data.
    let main_toml = base_spec(false, false);
    assert!(h.apply_spec(&main_toml).await?.is_success());
    let main_before = h.state.load(&target()).await?;
    let main_reader_before = h
        ._authority
        .authz_store()
        .get_policy("root", "reader")?
        .unwrap()
        .policy_json;
    assert!(!main_reader_before.contains("gamja:BranchId"));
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

    // 2. Plan-time refusals (unskipped stream trigger & unsupported policy action) fail before creating any remote branch/IAM.
    let unskipped = validate(&parse_toml(&main_toml).unwrap()).unwrap();
    assert!(
        plan_branch(&deploy_client, &unskipped, &branch, "cli", &opts)
            .await?
            .errors
            .contains(&PlanError::BranchEventSourceUnsupported {
                addr: ResourceAddr::new(ResourceKind::Trigger, "on-order"),
                source: ResourceAddr::new(ResourceKind::Table, "orders"),
            })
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

    let bad_branch = BranchName::parse("pr-bad").unwrap();
    let unsupported = validate(
        &parse_toml(&base_spec(true, false).replace(
            r#""s3:GetObject","s3:PutObject""#,
            r#""s3:DeleteBucket","s3:GetObject""#,
        ))
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        deploy_branch(&deploy_client, &unsupported, &bad_branch, "cli", &opts).await,
        Err(DeployError::Engine(EngineError::PlanErrors(_)))
    ));
    assert!(
        h._authority
            .authz_store()
            .get_policy("root", "reader--pr-bad")?
            .is_none()
    );
    assert!(
        h._authority
            .authz_store()
            .get_role("root", "worker--pr-bad")?
            .is_none()
    );

    // 3. Deploy branch pr-1 + sibling pr-2; verify outputs, IAM binding, and idempotent second deploy.
    let branch_spec = validate(&parse_toml(&base_spec(true, true)).unwrap()).unwrap();
    let report = deploy_branch(&deploy_client, &branch_spec, &branch, "cli", &opts).await?;
    let sb = report.stack_branch.as_ref().expect("stack branch");
    let mut actual_members: Vec<_> = sb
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

    let s3_bid = &report.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"];
    let tbl_bid = &report.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"];
    assert_eq!(report.outputs["GAMJA_TABLE_ORDERS2"], "orders2--pr-1");
    assert!(!report.outputs.contains_key("GAMJA_TABLE_ORDERS2_BRANCH_ID"));
    assert_eq!(
        report.outputs["AWS_ROLE_ARN"],
        "arn:gamja:iam::root:role/worker--pr-1"
    );
    assert_eq!(
        ddb_call(
            &h.api,
            "DescribeTable",
            &json!({"TableName": "orders2--pr-1"})
        )
        .await?
        .status,
        StatusCode::OK
    );

    let pol_json: Value = serde_json::from_str(
        &h._authority
            .authz_store()
            .get_policy("root", "reader--pr-1")?
            .unwrap()
            .policy_json,
    )?;
    assert_eq!(
        pol_json["Statement"][0]["Condition"]["StringEquals"]["gamja:BranchId"],
        json!(s3_bid)
    );
    assert_eq!(
        pol_json["Statement"][1]["Condition"]["StringEquals"]["gamja:BranchId"],
        json!(tbl_bid)
    );
    assert!(pol_json["Statement"][2].get("Condition").is_none());

    h.log.take();
    let second = deploy_branch(&deploy_client, &branch_spec, &branch, "cli", &opts).await?;
    assert!(second.apply.applied.is_empty() && second.apply.generation == report.apply.generation);
    assert!(
        h.log
            .take()
            .into_iter()
            .all(|(_, p, a)| a.is_none() || p.ends_with("/code"))
    );

    // 4. Assume branch role worker--pr-1 via STS and verify live CoW isolation + cross-branch 403 denials.
    let sibling_branch = BranchName::parse("pr-2").unwrap();
    let sibling =
        deploy_branch(&deploy_client, &branch_spec, &sibling_branch, "cli", &opts).await?;
    let (sib_s3_bid, sib_tbl_bid) = (
        &sibling.outputs["GAMJA_BUCKET_ASSETS_BRANCH_ID"],
        &sibling.outputs["GAMJA_TABLE_ORDERS_BRANCH_ID"],
    );
    assert!(s3_bid != sib_s3_bid && tbl_bid != sib_tbl_bid);

    let admin = h
        ._authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            ADMIN_PASSWORD.to_owned().into(),
        )
        .await?;
    let assumer = h._authority.create_static_key(&admin.cookie, &admin.csrf_token, auth::static_key::CreateStaticKeyRequest {
        name: "branch-role-assumer".into(),
        description: "assume branch role".into(),
        namespace: None,
        role_arn: None,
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
                role_session_name: "branch-pr-1-session",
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
            "/assets/branch-only.txt",
            Some(s3_bid),
            Bytes::new()
        )
        .await?
        .body
        .as_ref(),
        b"branch-data"
    );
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
        for (m, p, b) in [
            (Method::GET, "/assets/main.txt", Bytes::new()),
            (Method::PUT, "/assets/pwn.txt", Bytes::from_static(b"pwn")),
        ] {
            assert!(matches!(
                s3_call(&role_api, m, p, bad_sel, b).await,
                Err(PublicApiError::Response {
                    status: StatusCode::FORBIDDEN,
                    code: AwsErrorCode::AccessDenied,
                    ..
                })
            ));
        }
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
    let branch_item: Value = ddb_call(
        &role_api,
        "GetItem",
        &json!({"TableName": "orders", "BranchName": tbl_bid, "Key": {"pk": {"S": "branch-key"}}}),
    )
    .await?
    .json()?;
    assert_eq!(branch_item["Item"]["v"]["S"], "branch-val");
    for bad_sel in [None, Some("main"), Some(sib_tbl_bid.as_str())] {
        let mut get_b = json!({"TableName": "orders", "Key": {"pk": {"S": "main-key"}}});
        let mut put_b =
            json!({"TableName": "orders", "Item": {"pk": {"S": "pwn-key"}, "v": {"S": "pwn"}}});
        if let Some(sel) = bad_sel {
            get_b["BranchName"] = json!(sel);
            put_b["BranchName"] = json!(sel);
        }
        for (op, body) in [("GetItem", get_b), ("PutItem", put_b)] {
            assert!(matches!(
                ddb_call(&role_api, op, &body).await,
                Err(PublicApiError::Response {
                    status: StatusCode::BAD_REQUEST,
                    code: AwsErrorCode::AccessDeniedException,
                    ..
                })
            ));
        }
    }

    // Branch-local table succeeds without selector; main does not see branch write.
    ddb_call(&role_api, "PutItem", &json!({"TableName": report.outputs["GAMJA_TABLE_ORDERS2"], "Item": {"pk": {"S": "local-key"}, "v": {"S": "local-val"}}})).await?;
    let local_item: Value = ddb_call(&role_api, "GetItem", &json!({"TableName": report.outputs["GAMJA_TABLE_ORDERS2"], "Key": {"pk": {"S": "local-key"}}})).await?.json()?;
    assert_eq!(local_item["Item"]["v"]["S"], "local-val");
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

    // 5. Destroy both branches; verify cleanup, no-op repeat, and main completely intact.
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
        deploy_client
            .get_stack_branch(&stack_branch_name("shop", &branch))
            .await?
            .is_none()
    );
    let noop = destroy_branch(&deploy_client, "root", "shop", &branch, "cli").await?;
    assert!(noop.apply.is_none() && !noop.stack_branch_deleted && !noop.deployment_deleted);

    assert_eq!(
        h._authority
            .authz_store()
            .get_policy("root", "reader")?
            .unwrap()
            .policy_json,
        main_reader_before
    );
    assert!(
        !drift(
            &target(),
            &graph(&main_toml),
            &h.state,
            &h.drivers,
            &PlanOptions::default()
        )
        .await?
        .has_drift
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
