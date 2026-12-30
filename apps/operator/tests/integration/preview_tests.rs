//! In-process integration tests for `GamjaPreview` (#1512):
//! - Full lifecycle (stack branch, branch resources, ConfigMap == Outputs::for_target, Ready=True)
//! - Preview KSA trust override security (allowed SA succeeds, same-ns other SA & other-ns same SA denied, main untouched)
//! - Branch IAM isolation (`branch_policy.rs`) refusal -> Degraded with typed PlanError and zero partial deploy
//! - Exported Secrets opt-in (`stack.outputs.exportSecrets` -> Secret `{name}-gamja`, ConfigMap has zero secrets)
//! - Delete cleanup idempotency + byte-identical main deployment & data (digest + diff)
//! - TTL expiry (`Ready=False/Expired`, CR preserved) and raising TTL to redeploy
//! - Leader-only orphan sweep after force-removed finalizer + refusals (main, foreign cluster, CLI)
//! - Shared-shard deploy and cleanup (finalizer + TTL expiry) while an independent branched user table lives on the same shard

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use crate::support::{
    ObjectCtl, TestAgent, ensure_auth_platform_tables, execute_sqs_gateway_op, foreign_obj,
    json_response, k8s_status, mint_token_response, open_readonly_authority, open_readonly_gateway,
    replace_cluster_oidc_issuer, sign_sa_jwt, static_credentials_provider,
    upsert_namespace_and_policy, upsert_web_identity_role,
};
use auth::{
    Authority, Config as AuthConfig,
    sigv4::{SigV4Request, SigV4Signer},
    test_support::{MockOidcIdp, OidcSigningKey},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    authz::Arn,
    branch::BranchOwner,
    branch_stack::{BranchRequest, StackAuthContext, StackBranchError, StackBranchPort},
    headers,
    ops::auth::OperatorBinding,
    sqs::{GetQueueUrlReq, SqsPort},
    table::{
        AttributeType, AttributeValue, BranchTableRpcReqRef, BranchTableRpcResp, GetItemReq,
        KeyAttribute, KeyScalar, KeySchema, PartitionDirectoryPort, PlatformTableClient,
        ProvisionedThroughput, PutItemReq, ReturnValues, TableBranchContext, TableDdlPort,
        TableKey, TableName, TableOwnership, TablePort, TableSpec,
        json_codec::encode_table_description,
    },
};
use gamja_operator::{
    ControllerContext, NamespaceCredentials, OPERATOR_SERVICE_ACCOUNT, OperatorConfig,
    OperatorMetrics,
    preview_controller::{PreviewController, SweepLimits, SweepScope},
    stack_controller::StackController,
};
use gateway_kit::{
    http::{HttpServerConfig, serve_api_http},
    sigv4::GatewaySigV4Authorizer,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use id_vault::{
    IdVaultConfig, IdVaultService,
    crypto::StaticAutoUnseal,
    idp::InMemoryMailSender,
    tables::{VaultStore, ensure_vault_tables},
};
use k8s_openapi::api::authentication::v1::TokenRequest;
use kube::{Client, client::Body as KubeBody};
use model::{
    Result,
    time::{Clock, ManualClock, now_secs},
};
use parking_lot::Mutex;
use pki::PeerRole;
use serde_json::{Value, json};
use stack::{
    deploy::{deploy_branch, destroy_branch},
    engine::{ApplyOptions, StackTarget},
    lower::lower,
    outputs::{Outputs, PREVIEW_WEB_IDENTITY_TOKEN_FILE},
    spec::{self, Trust},
    target::{BranchName, BranchTarget, ResolverOptions, stack_branch_name},
};
use stack_client::{StackDeployClient, StackRegistryClient};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::watch;
use tower_test::mock;
use transport::{
    AgentPool,
    http_client::{HttpClient, HttpClientConfig, HttpRequest},
    public_client::PublicClient,
};

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "acme";
const CLUSTER_UID: &str = "cluster-a";
const DEPLOY_ROLE: &str = "arn:gamja:iam::acme:role/DeployRole";
const ORPHAN_ROLE: &str = "arn:gamja:iam::acme:role/OrphanRole";
const SENTINEL_SECRET: &str = "sentinel-preview-secret-999";

fn pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn stack_auth_ctx() -> StackAuthContext {
    let owner = BranchOwner::parse(format!("v1 id.gamja.test {ACCOUNT} user operator"))
        .expect("branch owner");
    StackAuthContext::new("operator", owner, REGION)
}

/// Multi-namespace mocked Kubernetes API server storing GamjaStacks, GamjaPreviews,
/// ConfigMaps, Secrets, Events, and minting real Ed25519 JWTs for TokenRequests.
struct MockCluster {
    issuer: String,
    signing_key: OidcSigningKey,
    clock: Arc<dyn Clock>,
    stacks: BTreeMap<(String, String), Value>,
    previews: BTreeMap<(String, String), Value>,
    configmaps: BTreeMap<(String, String), Value>,
    secrets: BTreeMap<(String, String), Value>,
    cm_ctl: ObjectCtl,
    secret_ctl: ObjectCtl,
    events: Vec<Value>,
    k8s_fault: &'static str,
    on_get: Option<(bool, Box<dyn FnOnce() + Send>)>,
}

impl MockCluster {
    fn new(issuer: String, signing_key: OidcSigningKey, clock: Arc<dyn Clock>) -> Self {
        Self {
            issuer,
            signing_key,
            clock,
            stacks: BTreeMap::new(),
            previews: BTreeMap::new(),
            configmaps: BTreeMap::new(),
            secrets: BTreeMap::new(),
            cm_ctl: ObjectCtl::default(),
            secret_ctl: ObjectCtl::default(),
            events: Vec::new(),
            k8s_fault: "",
            on_get: None,
        }
    }

    fn sign_sa_jwt(&self, namespace: &str, sa_name: &str, audience: &str) -> String {
        sign_sa_jwt(
            &self.issuer,
            &self.signing_key,
            self.clock.now_secs(),
            namespace,
            sa_name,
            audience,
        )
    }

    fn respond(&mut self, method: &Method, path: &str, body: Value) -> Response<KubeBody> {
        let ok = |v: &Value| json_response(StatusCode::OK, v);

        // 1. ServiceAccount TokenRequest
        if method == Method::POST && path.ends_with("/token") {
            let parts: Vec<&str> = path.split('/').collect();
            if self.k8s_fault == "tok" && parts[4] == "preview-orphan" {
                return k8s_status(StatusCode::FORBIDDEN, "Forbidden", "denied");
            }
            let token_req: TokenRequest = serde_json::from_value(body).expect("TokenRequest body");
            return mint_token_response(
                &self.issuer,
                &self.signing_key,
                self.clock.now_secs(),
                parts[4],
                parts[6],
                token_req,
            );
        }

        // 2. Events
        if path.ends_with("/events") {
            if method == Method::POST {
                self.events.push(body.clone());
                return json_response(StatusCode::CREATED, &body);
            }
            return ok(&json!({"apiVersion":"v1","kind":"EventList","items":self.events}));
        }

        // 3. ConfigMaps & Secrets
        if let Some(rest) = path.strip_prefix("/api/v1/namespaces/") {
            if let Some((ns, tail)) = rest.split_once("/configmaps") {
                return self
                    .cm_ctl
                    .handle(&mut self.configmaps, method, ns, tail, body);
            }
            if let Some((ns, tail)) = rest.split_once("/secrets") {
                return self
                    .secret_ctl
                    .handle(&mut self.secrets, method, ns, tail, body);
            }
        }

        // 4. Cluster-wide list of GamjaStack / GamjaPreview
        if method == Method::GET && path.starts_with("/apis/stack.gamja.io/v1alpha1/gamja") {
            let stack = path.ends_with("/gamjastacks");
            if stack && self.k8s_fault == "410" {
                return k8s_status(StatusCode::GONE, "Expired", "stale");
            }
            let (kind, items) = if stack {
                ("GamjaStackList", &self.stacks)
            } else {
                ("GamjaPreviewList", &self.previews)
            };
            let cont = (stack && self.k8s_fault == "dup").then_some("dup");
            let items: Vec<_> = items.values().cloned().collect();
            return ok(
                &json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"metadata":{"resourceVersion":"1","continue":cont},"items":items}),
            );
        }

        // 6. Namespaced GamjaStack / GamjaPreview CRUD & status patches
        if let Some(rest) = path.strip_prefix("/apis/stack.gamja.io/v1alpha1/namespaces/") {
            let (ns, tail) = rest.split_once('/').expect("ns/plural");
            let (is_preview, after_plural) = if let Some(t) = tail.strip_prefix("gamjapreviews/") {
                (true, t)
            } else if let Some(t) = tail.strip_prefix("gamjastacks/") {
                (false, t)
            } else {
                return k8s_status(StatusCode::NOT_FOUND, "NotFound", path);
            };
            let (name, is_status) = match after_plural.strip_suffix("/status") {
                Some(n) => (n, true),
                None => (after_plural, false),
            };
            let store = if is_preview {
                &mut self.previews
            } else {
                &mut self.stacks
            };
            let key = (ns.to_owned(), name.to_owned());
            if method == Method::GET && is_preview && name == "pr-orphan" {
                if self.k8s_fault == "final" {
                    self.k8s_fault = "500";
                } else if self.k8s_fault == "500" {
                    self.k8s_fault = "";
                    return k8s_status(StatusCode::INTERNAL_SERVER_ERROR, "InternalError", "boom");
                }
                if let Some((skip, cb)) = self.on_get.take() {
                    if skip {
                        self.on_get = Some((false, cb));
                    } else {
                        cb();
                    }
                }
            }
            let Some(cr) = store.get_mut(&key) else {
                return k8s_status(StatusCode::NOT_FOUND, "NotFound", "absent");
            };
            if method == Method::PATCH {
                assert_eq!(
                    body["metadata"]["resourceVersion"], cr["metadata"]["resourceVersion"],
                    "optimistic concurrency resourceVersion mismatch on {path}"
                );
                if is_status {
                    let mut pending = vec![(Vec::<String>::new(), &body["status"])];
                    while let Some((keys, src)) = pending.pop() {
                        let mut dst = &mut cr["status"];
                        for key in &keys {
                            if !dst.is_object() {
                                *dst = json!({});
                            }
                            dst = dst
                                .as_object_mut()
                                .expect("obj")
                                .entry(key.clone())
                                .or_insert_with(|| json!({}));
                        }
                        let Some(src_obj) = src.as_object() else {
                            *dst = src.clone();
                            continue;
                        };
                        if !dst.is_object() {
                            *dst = json!({});
                        }
                        let dst_obj = dst.as_object_mut().expect("obj");
                        for (k, v) in src_obj {
                            if v.is_null() {
                                dst_obj.remove(k);
                            } else if v.is_object() {
                                pending
                                    .push(([keys.as_slice(), std::slice::from_ref(k)].concat(), v));
                            } else {
                                dst_obj.insert(k.clone(), v.clone());
                            }
                        }
                    }
                } else {
                    cr["metadata"]["finalizers"] = body["metadata"]["finalizers"].clone();
                }
                let rv: u64 = cr["metadata"]["resourceVersion"]
                    .as_str()
                    .expect("rv")
                    .parse()
                    .expect("rv int");
                cr["metadata"]["resourceVersion"] = json!((rv + 1).to_string());
            }
            return ok(cr);
        }

        k8s_status(StatusCode::NOT_FOUND, "NotFound", path)
    }
}

type SqsFault = (usize, usize, usize, u16, Option<Box<dyn FnOnce() + Send>>);

struct PreviewHarness {
    agent: TestAgent,
    svc: Arc<IdVaultService>,
    idp: MockOidcIdp,
    branch_pool: AgentPool,
    table_pool: AgentPool,
    sqs_pool: AgentPool,
    cluster: Arc<Mutex<MockCluster>>,
    sqs_fault: Arc<Mutex<SqsFault>>,
    list_fault: Arc<Mutex<(&'static str, usize, bool)>>,
    ctx: ControllerContext,
    endpoint: String,
    cli_client: Arc<PublicClient>,
    deploy_client: Arc<PublicClient>,
    stop_edge: watch::Sender<bool>,
    edge_task: tokio::task::JoinHandle<Result<()>>,
    k8s_task: tokio::task::JoinHandle<()>,
}

impl PreviewHarness {
    async fn start(namespaces: &[&str]) -> Result<Self> {
        let agent = TestAgent::start("preview-agent", 1024 << 20, now_secs() * 1000)?;
        let clock = agent.clock.clone();
        let vault_pool = agent.peer(PeerRole::IdVault)?;
        let sqs_pool = agent.peer(PeerRole::GatewaySqs)?;
        let table_pool = agent.peer(PeerRole::GatewayTable)?;
        let branch_pool = agent.peer(PeerRole::Console)?;

        let idp = MockOidcIdp::builder()
            .ed25519([0x47u8; 32], "k8s-preview-key")
            .audience("gamja-sts")
            .jwks_path("/openid/v1/jwks")
            .start()
            .await;
        let issuer = idp.issuer.clone();
        let signing_key = idp.signing_key();

        let remote = Arc::new(vault_pool.pooled_platform_table());
        let ids = ensure_vault_tables(remote.as_ref(), remote.as_ref())?;
        let table_port: Arc<dyn TablePort> = remote.clone();
        let platform_tables = PlatformTableClient::from_unified(remote);

        let setup_tables =
            PlatformTableClient::from_unified(agent.node.table_router().expect("table router"));
        ensure_auth_platform_tables(setup_tables).await?;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);

        let mut auth_cfg = AuthConfig::new(&endpoint)?;
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.authz.security_max_staleness_secs = 3600;
        let authority = Authority::new_with_clock(platform_tables, auth_cfg, clock.clone()).await?;
        let bindings: Vec<OperatorBinding> = namespaces
            .iter()
            .map(|ns| OperatorBinding {
                cluster_uid: CLUSTER_UID.into(),
                namespace: (*ns).into(),
                service_account: OPERATOR_SERVICE_ACCOUNT.into(),
                audience: "gamja-sts".into(),
                account: ACCOUNT.into(),
                role_arn: if *ns == "preview-orphan" {
                    ORPHAN_ROLE
                } else {
                    DEPLOY_ROLE
                }
                .into(),
            })
            .collect();
        replace_cluster_oidc_issuer(&authority, issuer.clone(), bindings).await?;

        let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x33u8; 32]));
        let svc = IdVaultService::new(
            VaultStore::new(table_port, ids),
            authority,
            unseal,
            IdVaultConfig {
                issuer: "https://id.gamja.test".to_owned(),
                region: REGION.to_owned(),
                admin_token: Some("adm-tok".to_owned().into()),
                allow_loopback_webhooks: true,
                ..IdVaultConfig::default()
            },
            Some(Arc::new(InMemoryMailSender::default())),
        )
        .with_stack_pool(vault_pool);
        svc.bootstrap_auto_unseal()?;

        upsert_namespace_and_policy(&svc, ACCOUNT, "deploy-all", &["*"])?;
        let trust_subs: Vec<String> = namespaces
            .iter()
            .map(|ns| format!("system:serviceaccount:{ns}:{OPERATOR_SERVICE_ACCOUNT}"))
            .collect();
        upsert_web_identity_role(&svc, ACCOUNT, "DeployRole", json!(trust_subs), "deploy-all")?;
        if namespaces.contains(&"preview-orphan") {
            let s = json!(["system:serviceaccount:preview-orphan:gamja-stack"]);
            upsert_web_identity_role(&svc, ACCOUNT, "OrphanRole", s, "deploy-all")?;
        }
        svc.authority.sync_authz_epoch()?;

        let sqs_gw = open_readonly_gateway(
            &agent.node,
            &endpoint,
            REGION,
            &["sqs"],
            sqs_pool.clone(),
            clock.clone(),
        )
        .await?;
        let ddb_gw = open_readonly_gateway(
            &agent.node,
            &endpoint,
            REGION,
            &["dynamodb"],
            table_pool.clone(),
            clock.clone(),
        )
        .await?;
        let iam_auth = open_readonly_authority(&agent.node, &endpoint, clock.clone()).await?;

        let (stop_edge, stop_edge_rx) = watch::channel(false);
        let sqs_fault = Arc::new(Mutex::new(SqsFault::default()));
        let list_fault = Arc::new(Mutex::new(("", 0, false)));
        let edge_svc = svc.clone();
        let edge_sqs_gw = sqs_gw.clone();
        let edge_ddb_gw = ddb_gw.clone();
        let edge_iam_auth = iam_auth.clone();
        let edge_branch_pool = branch_pool.clone();
        let edge_table_pool = table_pool.clone();
        let edge_iam_pool = agent.peer(PeerRole::Console)?;
        let edge_clock = clock.clone();
        let edge_sqs_fault = sqs_fault.clone();
        let edge_list_fault = list_fault.clone();
        let edge_task = tokio::spawn(serve_api_http(
            listener,
            None,
            HttpServerConfig::api(8, Duration::from_secs(10), Duration::from_millis(200)),
            stop_edge_rx,
            move |req, peer| {
                let svc = edge_svc.clone();
                let sqs_gw = edge_sqs_gw.clone();
                let ddb_gw = edge_ddb_gw.clone();
                let iam_auth = edge_iam_auth.clone();
                let branch_pool = edge_branch_pool.clone();
                let table_pool = edge_table_pool.clone();
                let iam_pool = edge_iam_pool.clone();
                let clock = edge_clock.clone();
                let sqs_fault = edge_sqs_fault.clone();
                let list_fault = edge_list_fault.clone();
                async move {
                    let path = req.uri().path().to_owned();
                    let target = req
                        .headers()
                        .get(headers::amz::TARGET)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

                    if path.starts_with("/branch/v1/") {
                        let (_, body) = req.into_parts();
                        let bytes = body.collect().await.expect("body").to_bytes();
                        return handle_branch_http(&branch_pool, &bytes);
                    }
                    if path.starts_with("/auth/v1/authz/")
                        && req.headers().contains_key(headers::STACK_MUTATION)
                    {
                        let (parts, body) = req.into_parts();
                        let bytes = body.collect().await.expect("iam body").to_bytes();
                        return handle_iam_stack_http(
                            &iam_auth,
                            iam_pool,
                            parts,
                            bytes,
                            peer.map(|a| a.ip()),
                        )
                        .await;
                    }
                    if let Some(op) = target.as_deref()
                        && (op.starts_with("AmazonSQS.") || op.starts_with("DynamoDB_20120810."))
                    {
                        let (parts, body) = req.into_parts();
                        let bytes = body.collect().await.expect("body").to_bytes();
                        let sigv4 = SigV4Request {
                            method: parts.method.as_str(),
                            path: parts.uri.path(),
                            query: "",
                            headers: &parts.headers,
                            body: &bytes,
                        };
                        return if op.starts_with("AmazonSQS.") {
                            handle_sqs_http(&sqs_gw, clock.as_ref(), sigv4, &sqs_fault, op).await
                        } else {
                            handle_ddb_http(&ddb_gw, &table_pool, clock.as_ref(), sigv4).await
                        };
                    }
                    if contracts::public_api::is_stack_path(&path) {
                        let (p, b) = req.into_parts();
                        let b = b.collect().await.expect("body").to_bytes();
                        if let Some(r) = list_hook(&list_fault, &b) {
                            return r;
                        }
                        let r = Request::from_parts(p, Full::new(b));
                        let ip = peer.map(|a| a.ip());
                        return id_vault::http::handle_http_body(svc, r, ip, None).await;
                    }
                    id_vault::http::handle_hyper_request(svc, req, peer.map(|a| a.ip()), None).await
                }
            },
        ));

        let cluster = Arc::new(Mutex::new(MockCluster::new(
            issuer,
            signing_key,
            clock.clone(),
        )));
        let (service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
        let shared_cluster = cluster.clone();
        let k8s_task = tokio::spawn(async move {
            while let Some((req, send)) = handle.next_request().await {
                let (parts, body) = req.into_parts();
                let bytes = body.collect().await.expect("k8s body").to_bytes();
                let parsed = if bytes.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&bytes).expect("k8s json")
                };
                send.send_response(shared_cluster.lock().respond(
                    &parts.method,
                    parts.uri.path(),
                    parsed,
                ));
            }
        });
        let kube_client = Client::new(service, "shop");
        let creds = Arc::new(NamespaceCredentials::with_clock(
            kube_client.clone(),
            HttpClient::new(HttpClientConfig::default())?,
            endpoint.clone(),
            "gamja-sts",
            clock.clone(),
        ));
        let ctx = ControllerContext {
            client: kube_client,
            config: Arc::new(OperatorConfig::from_toml_str(&format!(
                "gamja_endpoint = {endpoint:?}"
            ))?),
            credentials: creds.clone(),
            metrics: Arc::new(OperatorMetrics::new()),
        };

        let cli_provider =
            static_credentials_provider(&svc, "cli-admin", ACCOUNT, DEPLOY_ROLE).await?;
        let cli_client = Arc::new(
            PublicClient::new(
                &endpoint,
                REGION,
                cli_provider,
                Arc::new(SigV4Signer),
                HttpClient::new(HttpClientConfig::default())?,
            )
            .expect("cli public client")
            .with_clock(clock.clone()),
        );
        let deploy_provider = creds
            .for_namespace(namespaces[0], DEPLOY_ROLE)
            .expect("deploy provider");
        let deploy_client = Arc::new(
            PublicClient::new(
                &endpoint,
                REGION,
                deploy_provider,
                Arc::new(SigV4Signer),
                HttpClient::new(HttpClientConfig::default())?,
            )
            .expect("deploy public client")
            .with_clock(clock),
        );

        Ok(Self {
            agent,
            svc,
            idp,
            branch_pool,
            table_pool,
            sqs_pool,
            cluster,
            sqs_fault,
            list_fault,
            ctx,
            endpoint,
            cli_client,
            deploy_client,
            stop_edge,
            edge_task,
            k8s_task,
        })
    }

    async fn start_with_main(namespaces: &[&str]) -> Result<(Self, Arc<ManualClock>, String)> {
        let h = Self::start(namespaces).await?;
        deploy_main_stack(&h).await?;
        let t0_ms = now_secs() * 1000;
        let created_ts = k8s_openapi::jiff::Timestamp::from_millisecond(t0_ms as i64)
            .expect("ts")
            .to_string();
        Ok((h, ManualClock::arc(t0_ms), created_ts))
    }

    fn set_deletion(&self, ns: &str, name: &str, ts: &str) {
        self.cluster
            .lock()
            .previews
            .get_mut(&(ns.into(), name.into()))
            .expect("cr")["metadata"]["deletionTimestamp"] = json!(ts);
    }

    fn put_branch_item(
        &self,
        table_id: contracts::table::TableId,
        branch_ctx: &TableBranchContext,
        pk: &str,
        v: &str,
    ) -> Result<()> {
        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S(pk.into()));
        item.insert("v".into(), AttributeValue::S(v.into()));
        let req = PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        };
        assert!(matches!(
            self.table_pool
                .branch_table_client()?
                .call(BranchTableRpcReqRef::PutItem {
                    req: &req,
                    ctx: branch_ctx,
                })?,
            BranchTableRpcResp::PutItem(_)
        ));
        Ok(())
    }

    fn assert_cleaned_preview(&self, ns: &str, name: &str) -> Result<()> {
        let c = self.cluster.lock();
        let cr = &c.previews[&(ns.into(), name.into())];
        assert_eq!(cr["metadata"]["finalizers"], json!([]));
        assert!(
            !c.configmaps
                .contains_key(&(ns.into(), format!("{name}-gamja")))
        );
        assert!(
            !c.secrets
                .contains_key(&(ns.into(), format!("{name}-gamja")))
        );
        drop(c);
        self.assert_branch_absent(name)
    }

    fn assert_condition(&self, ns: &str, name: &str, idx: usize, ty: &str, status: &str) {
        let c = self.cluster.lock();
        let cond = &c.previews[&(ns.into(), name.into())]["status"]["conditions"][idx];
        assert_eq!(
            (cond["type"].as_str(), cond["status"].as_str()),
            (Some(ty), Some(status))
        );
    }

    fn insert_preview(
        &self,
        ns: &str,
        name: &str,
        uid: &str,
        spec: Value,
        created_ts: Option<&str>,
    ) {
        let mut metadata = json!({
            "uid": uid,
            "resourceVersion": "1",
            "name": name,
            "namespace": ns,
            "generation": 1,
        });
        if let Some(ts) = created_ts {
            metadata["creationTimestamp"] = json!(ts);
        }
        self.cluster.lock().previews.insert(
            (ns.into(), name.into()),
            json!({
                "apiVersion": "stack.gamja.io/v1alpha1",
                "kind": "GamjaPreview",
                "metadata": metadata,
                "spec": spec,
            }),
        );
    }

    async fn queue_exists(&self, queue_name: &str) -> Result<bool> {
        Ok(self
            .sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: queue_name.into(),
                ..Default::default()
            })
            .await
            .is_ok())
    }

    fn assert_branch_absent(&self, branch_name: &str) -> Result<()> {
        let branch = BranchName::parse(branch_name).expect("branch");
        assert!(matches!(
            self.branch_pool
                .branch_client()?
                .get(&stack_auth_ctx(), &stack_branch_name("shop", &branch)),
            Err(StackBranchError::StackNotFound(_))
        ));
        Ok(())
    }

    async fn assert_preview_expired(&self, ns: &str, name: &str) -> Result<()> {
        {
            let c = self.cluster.lock();
            assert!(
                c.previews.contains_key(&(ns.into(), name.into())),
                "CR must remain after TTL expiry"
            );
            assert_eq!(
                c.previews[&(ns.into(), name.into())]["status"]["conditions"][0]["reason"],
                "Expired"
            );
            assert_eq!(
                c.previews[&(ns.into(), name.into())]["status"]["expired"],
                true
            );
            assert!(
                !c.configmaps
                    .contains_key(&(ns.into(), format!("{name}-gamja")))
            );
        }
        self.assert_condition(ns, name, 0, "Ready", "False");
        self.assert_condition(ns, name, 2, "Degraded", "False");
        assert!(!self.queue_exists(&format!("work--{name}")).await?);
        self.assert_branch_absent(name)
    }

    fn assert_branch_items(
        &self,
        table_id: contracts::table::TableId,
        branch_ctx: &TableBranchContext,
        expected: &[(&str, &str)],
    ) -> Result<()> {
        let btc = self.table_pool.branch_table_client()?;
        for (pk, expected_v) in expected {
            let get_req = GetItemReq {
                table_id,
                key: table_key_s(pk),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            };
            let got = match btc.call(BranchTableRpcReqRef::GetItem {
                req: &get_req,
                ctx: branch_ctx,
            })? {
                BranchTableRpcResp::GetItem(resp) => resp.item.expect("item visible on branch"),
                other => panic!("unexpected branch get response: {other:?}"),
            };
            assert_eq!(got["v"], AttributeValue::S((*expected_v).into()));
        }
        Ok(())
    }

    async fn assume_role_with_web_identity(
        &self,
        role_arn: &str,
        jwt: &str,
    ) -> Result<(StatusCode, String)> {
        let http = HttpClient::new(HttpClientConfig::default())?;
        let form = format!(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName=preview-pod-test&WebIdentityToken={}",
            pct_encode(role_arn),
            pct_encode(jwt)
        );
        let resp = http
            .send(
                HttpRequest::post(format!("{}/sts", self.endpoint))
                    .header("content-type", "application/x-www-form-urlencoded")?
                    .body(Bytes::from(form)),
            )
            .await?;
        Ok((
            resp.status,
            String::from_utf8_lossy(&resp.body).into_owned(),
        ))
    }

    async fn shutdown(self) -> Result<()> {
        let _ = self.stop_edge.send(true);
        let _ = self.edge_task.await;
        self.idp.shutdown().await;
        self.k8s_task.abort();
        self.agent.node.shutdown()
    }
}

fn list_hook(hk: &Mutex<(&'static str, usize, bool)>, b: &[u8]) -> Option<Response<Full<Bytes>>> {
    use contracts::stack_rpc::{Operation::ListDeployments, Response::Page, *};
    let req = decode::<Call<stack::registry::Registry>>(b).ok()?;
    let ListDeployments { page, .. } = req.op else {
        return None;
    };
    let mut h = hk.lock();
    h.1 += 1;
    let beta = req.target.account == "beta";
    if h.0.is_empty() {
        return None;
    }
    h.2 |= beta;
    let err = !beta && page.is_some() && h.0 == "err";
    let mut items = Vec::new();
    if !err && !beta && page.is_none() {
        let (ns, n) = match h.0 {
            "previous" => ("preview-peer", Some(0)),
            mode => (
                "preview-orphan",
                mode.strip_prefix("inelig").and_then(|s| s.parse().ok()),
            ),
        };
        let mgr = format!("operator:{CLUSTER_UID}/{ns}/pr-orphan");
        let row = |i| match n {
            Some(_) => (format!("a{i:04}/branch/p{i:04}"), format!("{mgr}{i}")),
            None => (format!("s{i}/main"), "cli".into()),
        };
        for (k, m) in (0..n.unwrap_or(31))
            .map(row)
            .chain([("shop/branch/pr-orphan".into(), mgr.clone())])
        {
            items.push((
                k,
                Summary {
                    manager: Some(m),
                    ..Default::default()
                },
            ));
        }
    }
    let r: Reply<stack::registry::Registry> = if err {
        Err(StackError::Storage("err".into()))
    } else {
        let next = (!beta && matches!(h.0, "err" | "dup")).then(|| "p2".into());
        Ok(Page { items, next })
    };
    let b = Full::new(Bytes::from(encode(&r).expect("enc")));
    let st = if err { 500 } else { 200 };
    Some(http::Response::builder().status(st).body(b).expect("resp"))
}

async fn handle_iam_stack_http(
    authority: &Authority,
    iam_pool: AgentPool,
    mut parts: http::request::Parts,
    bytes: Bytes,
    remote_ip: Option<std::net::IpAddr>,
) -> Response<Full<Bytes>> {
    let sub = parts
        .uri
        .path()
        .strip_prefix("/auth/v1/authz/")
        .expect("authz prefix");
    let segs: Vec<&str> = sub.split('/').collect();
    let (action, resource) = match (parts.method.clone(), segs.as_slice()) {
        (Method::POST, ["policies"]) => ("iam:CreatePolicy", "*".to_owned()),
        (Method::GET, ["policies", acct, name]) => {
            ("iam:GetPolicy", Arn::iam_policy(acct, name).to_gamja_arn())
        }
        (Method::PUT, ["policies", acct, name]) => (
            "iam:UpdatePolicy",
            Arn::iam_policy(acct, name).to_gamja_arn(),
        ),
        (Method::DELETE, ["policies", acct, name]) => (
            "iam:DeletePolicy",
            Arn::iam_policy(acct, name).to_gamja_arn(),
        ),
        (Method::POST, ["roles"]) => ("iam:CreateRole", "*".to_owned()),
        (Method::GET, ["roles", acct, name]) => {
            ("iam:GetRole", Arn::iam_role(acct, name).to_gamja_arn())
        }
        (Method::PUT, ["roles", acct, name]) => {
            ("iam:UpdateRole", Arn::iam_role(acct, name).to_gamja_arn())
        }
        (Method::DELETE, ["roles", acct, name]) => {
            ("iam:DeleteRole", Arn::iam_role(acct, name).to_gamja_arn())
        }
        other => panic!("unexpected IAM stack request: {other:?}"),
    };
    let transport = auth::http::front_door::FrontDoorTransport::direct_plaintext(
        remote_ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    );
    parts.extensions.insert(auth::authz::http::StackIamGate {
        action,
        resource,
        region: REGION.into(),
        transport,
        sync_deadline_ms: authority.authorizer().clock().now_ms() + 3_600_000,
    });
    parts.extensions.insert(iam_pool);
    let rebuilt = Request::from_parts(parts, Full::new(bytes));
    authority
        .handle_buffered_http_request(rebuilt, transport)
        .await
}

fn handle_branch_http(branch_pool: &AgentPool, body: &[u8]) -> Response<Full<Bytes>> {
    let req: BranchRequest = serde_json::from_slice(body).expect("BranchRequest");
    let client = branch_pool.branch_client().expect("branch client");
    let ctx = stack_auth_ctx();
    let reply = match req {
        BranchRequest::CreateBranch(create) => client
            .create(&ctx, create)
            .map(|r| serde_json::to_vec(&r).expect("json")),
        BranchRequest::GetBranch(name) => client
            .get(&ctx, &name)
            .map(|r| serde_json::to_vec(&r).expect("json")),
        BranchRequest::DeleteBranch(del) => client
            .delete(&ctx, del)
            .map(|()| serde_json::to_vec(&()).expect("json")),
        other => panic!("unexpected branch request in preview test: {other:?}"),
    };
    match reply {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(bytes)))
            .expect("ok"),
        Err(StackBranchError::StackNotFound(name)) => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&StackBranchError::StackNotFound(name)).expect("json"),
            )))
            .expect("404"),
        Err(err @ StackBranchError::StackExists(_))
        | Err(err @ StackBranchError::StackIdMismatch { .. }) => Response::builder()
            .status(StatusCode::CONFLICT)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&err).expect("json"),
            )))
            .expect("409"),
        Err(err) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from(err.to_string())))
            .expect("500"),
    }
}

async fn handle_sqs_http(
    gateway: &GatewaySigV4Authorizer,
    clock: &dyn Clock,
    req: SigV4Request<'_>,
    fault: &Arc<Mutex<SqsFault>>,
    op: &str,
) -> Response<Full<Bytes>> {
    let (s, h) = {
        let mut f = fault.lock();
        f.0 += usize::from(op.ends_with("CreateQueue"));
        f.1 += usize::from(!op.contains("Get"));
        f.2 += usize::from(op.ends_with("GetQueueAttributes"));
        let h = (op.ends_with("GetQueueAttributes") && f.1 > 0)
            .then(|| f.4.take())
            .flatten();
        let s = if op.contains("GetQueue") && (f.3 == 500 || f.3 == 400 && f.0 > 0) {
            f.3
        } else {
            0
        };
        (s, h)
    };
    if let Some(h) = h {
        h();
    }
    if s > 0 {
        let b = if s == 400 {
            &br#"{"__type":"QueueDoesNotExist"}"#[..]
        } else {
            b""
        };
        return Response::builder()
            .status(s)
            .body(Full::new(Bytes::from_static(b)))
            .expect("err");
    }
    match execute_sqs_gateway_op(
        gateway,
        ACCOUNT,
        REGION,
        clock.now_secs(),
        req,
        |_| {},
        false,
    )
    .await
    {
        Ok(bytes) => Response::new(Full::new(Bytes::from(bytes))),
        Err(model::Error::NotFound) => Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(
                br#"{"__type":"QueueDoesNotExist"}"#,
            )))
            .expect("400"),
        Err(model::Error::Unauthorized) => Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Full::new(Bytes::new()))
            .expect("403"),
        Err(e) => panic!("sqs gateway error: {e}"),
    }
}

async fn handle_ddb_http(
    gateway: &GatewaySigV4Authorizer,
    table_pool: &AgentPool,
    clock: &dyn Clock,
    req: SigV4Request<'_>,
) -> Response<Full<Bytes>> {
    let body: Value = serde_json::from_slice(req.body).expect("ddb json");
    let name = body["TableName"].as_str().expect("TableName");
    let op = req.headers[headers::amz::TARGET].to_str().expect("target");
    let arn = Arn::table(REGION, ACCOUNT, name).to_gamja_arn();

    if req.headers.contains_key(headers::STACK_MUTATION) {
        let tc = table_pool.table_client().expect("table client");
        let tname = TableName::parse(name).expect("table name");
        let reply = match op {
            "DynamoDB_20120810.CreateTable" => {
                let mut attr_types = BTreeMap::new();
                for ad in body["AttributeDefinitions"]
                    .as_array()
                    .expect("AttributeDefinitions")
                {
                    let attr = ad["AttributeName"].as_str().expect("attr").to_owned();
                    let ty = match ad["AttributeType"].as_str().expect("AttributeType") {
                        "S" => AttributeType::String,
                        "N" => AttributeType::Number,
                        "B" => AttributeType::Binary,
                        other => panic!("unexpected attr type {other}"),
                    };
                    attr_types.insert(attr, ty);
                }
                let mut pk = None;
                let mut sk = None;
                for ks in body["KeySchema"].as_array().expect("KeySchema") {
                    let attr = ks["AttributeName"].as_str().expect("attr").to_owned();
                    let kind = *attr_types.get(&attr).expect("attr type");
                    let ka = KeyAttribute { name: attr, kind };
                    match ks["KeyType"].as_str().expect("KeyType") {
                        "HASH" => pk = Some(ka),
                        "RANGE" => sk = Some(ka),
                        other => panic!("unexpected key type {other}"),
                    }
                }
                let spec = TableSpec {
                    name: name.to_owned(),
                    ownership: TableOwnership::user(ACCOUNT),
                    key_schema: KeySchema {
                        partition_key: pk.expect("HASH key"),
                        sort_key: sk,
                    },
                    lsis: vec![],
                    gsis: vec![],
                    vector_indexes: vec![],
                    sparse_indexes: vec![],
                    payload_indexes: vec![],
                    multi_vector_indexes: vec![],
                    ttl: None,
                    stream_specification: None,
                    throughput: ProvisionedThroughput::default(),
                    created_at_ms: clock.now_ms(),
                    incarnation: 0,
                };
                spec.validate().expect("valid table spec");
                let schema = tc.create_table(&spec).expect("create table");
                contracts::stack_rpc::mutation::ServiceReply::Published(schema.physical_identity())
            }
            "DynamoDB_20120810.DeleteTable" => {
                if let Ok(schema) = tc.get_table_schema_by_name(&tname) {
                    let _ = tc.delete_table(schema.id);
                }
                contracts::stack_rpc::mutation::ServiceReply::Published(String::new())
            }
            "DynamoDB_20120810.DescribeTable" => {
                let id = tc
                    .get_table_schema_by_name(&tname)
                    .map(|s| s.physical_identity())
                    .unwrap_or_default();
                contracts::stack_rpc::mutation::ServiceReply::Published(id)
            }
            other => panic!("unexpected ddb stack op {other}"),
        };
        let _ = (gateway, arn);
        let bytes = contracts::stack_rpc::encode(&reply).expect("encode reply");
        return Response::new(Full::new(Bytes::from(bytes)));
    }

    if op == "DynamoDB_20120810.DescribeTable" {
        let tc = table_pool.table_client().expect("table client");
        let tname = TableName::parse(name).expect("table name");
        return match tc.get_table_schema_by_name(&tname) {
            Ok(schema) => {
                let val = json!({
                    "GamjaIncarnation": schema.physical_identity(),
                    "GamjaRevision": schema.schema_version,
                    "Table": encode_table_description(&schema, 1, "ACTIVE", REGION)
                });
                Response::new(Full::new(Bytes::from(val.to_string())))
            }
            Err(_) => Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from_static(
                    br#"{"__type":"ResourceNotFoundException"}"#,
                )))
                .expect("400"),
        };
    }

    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(Full::new(Bytes::new()))
        .expect("400")
}

fn base_stack_spec_json(export_secret: bool) -> Value {
    let mut outputs = json!({"appRole": "app"});
    if export_secret {
        outputs["exportSecrets"] = json!({
            "API_TOKEN": {"secretKeyRef": {"name": "source", "key": "token"}}
        });
    }
    json!({
        "apiVersion": "stack.gamja.io/v1alpha1",
        "name": "shop",
        "account": ACCOUNT,
        "roleArn": DEPLOY_ROLE,
        "tables": {
            "orders": {
                "partitionKey": {"name": "pk", "type": "S"}
            }
        },
        "queues": {
            "work": {"attributes": {"DelaySeconds": "1"}}
        },
        "iam": {
            "policies": {
                "app-read": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                        "Resource": "ref:table.orders"
                    }]
                }
            },
            "roles": {
                "app": {
                    "trust": {
                        "kubernetesServiceAccount": {
                            "namespace": "prod",
                            "name": "prod-app"
                        }
                    },
                    "policies": ["app-read"]
                },
                "worker": {
                    "trust": {
                        "kubernetesServiceAccount": {
                            "namespace": "prod",
                            "name": "worker-sa"
                        }
                    },
                    "policies": ["app-read"]
                }
            }
        },
        "outputs": outputs
    })
}

fn table_key_s(pk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: None,
    }
}

async fn deploy_main_stack(h: &PreviewHarness) -> Result<()> {
    h.cluster.lock().stacks.insert(
        ("shop".into(), "shop".into()),
        json!({
            "apiVersion": "stack.gamja.io/v1alpha1",
            "kind": "GamjaStack",
            "metadata": {
                "uid": "main-shop-uid",
                "resourceVersion": "1",
                "name": "shop",
                "namespace": "shop",
                "generation": 1
            },
            "spec": base_stack_spec_json(false)
        }),
    );
    let ctrl = StackController {
        cluster_uid: CLUSTER_UID.into(),
    };
    ctrl.reconcile(&h.ctx, "shop", "shop")
        .await
        .expect("deploy main GamjaStack");
    let tc = h.table_pool.table_client()?;
    let schema = tc.get_table_schema_by_name(&TableName::parse("orders")?)?;
    let mut item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S("main-item".into()));
    item.insert("v".into(), AttributeValue::S("baseline".into()));
    tc.put_item(&PutItemReq {
        table_id: schema.id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

/// Snapshot main's deployment record, IAM app role trust, and orders table baseline item as canonical JSON + SHA-256.
async fn snapshot_main(h: &PreviewHarness) -> Result<(String, Value)> {
    let registry = StackRegistryClient::public(h.cli_client.clone(), vec![]);
    let main_target = StackTarget::new(ACCOUNT, "shop", "main");
    let (summary, record, _) = registry.get(&main_target).await.expect("main record");
    let app_role = h
        .svc
        .authority
        .authz_store()
        .get_role(ACCOUNT, "app")?
        .expect("main app role");
    let tc = h.table_pool.table_client()?;
    let schema = tc.get_table_schema_by_name(&TableName::parse("orders")?)?;
    let main_item = tc.get_item(&GetItemReq {
        table_id: schema.id,
        key: table_key_s("main-item"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    })?;
    let leaked_item = tc.get_item(&GetItemReq {
        table_id: schema.id,
        key: table_key_s("preview-only"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    })?;
    let mut snapshot = json!({
        "summary": summary,
        "inventory": record.inventory().iter().map(|(k, v)| (k.to_key(), v)).collect::<BTreeMap<_, _>>(),
        "appRoleTrust": app_role.trust_policy_json,
        "mainItem": main_item.item,
        "leakedItem": leaked_item.item,
    });
    snapshot.sort_all_objects();
    let digest = model::hex::encode(&model::crypto::sha256(snapshot.to_string().as_bytes()));
    Ok((digest, snapshot))
}

#[tokio::test]
async fn preview_lifecycle_outputs_trust_isolation_and_main_invariance() -> Result<()> {
    let (h, clock, created_ts) = PreviewHarness::start_with_main(&["shop", "preview-42"]).await?;
    let (main_digest_before, main_snapshot_before) = snapshot_main(&h).await?;
    let controller = PreviewController::new(CLUSTER_UID).with_clock(clock.clone());
    h.insert_preview(
        "preview-42",
        "pr-42",
        "preview-42-uid",
        json!({
            "stack": base_stack_spec_json(false),
            "appServiceAccount": "preview-app",
            "ttl": "24h"
        }),
        Some(&created_ts),
    );

    controller
        .reconcile(&h.ctx, "preview-42", "pr-42")
        .await
        .expect("reconcile preview");

    // 1. Status reaches Ready=True with branch, expiresAt, and ConfigMap-only outputs.
    let (cm_data, status) = {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-42".into(), "pr-42".into())];
        assert_eq!(cr["status"]["branch"], "pr-42");
        assert!(cr["status"]["expiresAt"].as_str().is_some());
        assert_eq!(cr["status"]["outputs"], json!({"configMap": "pr-42-gamja"}));
        let conds = cr["status"]["conditions"].as_array().expect("conditions");
        assert_eq!(conds[0]["type"], "Ready");
        assert_eq!(conds[0]["status"], "True");
        assert_eq!(conds[1]["type"], "Synced");
        assert_eq!(conds[1]["status"], "True");
        assert_eq!(conds[2]["type"], "Degraded");
        assert_eq!(conds[2]["status"], "False");

        assert!(
            !c.secrets
                .contains_key(&("preview-42".into(), "pr-42-gamja".into())),
            "Secret must NOT exist when stack.outputs.exportSecrets is empty"
        );
        let cm = &c.configmaps[&("preview-42".into(), "pr-42-gamja".into())];
        assert_eq!(
            cm["metadata"]["ownerReferences"][0]["uid"],
            "preview-42-uid"
        );
        assert_eq!(cm["metadata"]["ownerReferences"][0]["controller"], true);
        let data: BTreeMap<String, String> =
            serde_json::from_value(cm["data"].clone()).expect("cm data");
        (data, cr["status"].clone())
    };

    // 2. Stack branch exists and ConfigMap keys literally equal Outputs::for_target!
    let branch = BranchName::parse("pr-42").expect("branch");
    let sb = h
        .branch_pool
        .branch_client()?
        .get(&stack_auth_ctx(), &stack_branch_name("shop", &branch))
        .expect("stack branch exists");
    let registry = StackRegistryClient::public(h.cli_client.clone(), vec![]);
    let (_, main_record, _) = registry
        .get(&StackTarget::new(ACCOUNT, "shop", "main"))
        .await
        .expect("main record");
    let parsed_stack: spec::StackSpec =
        serde_json::from_value(base_stack_spec_json(false)).expect("spec");
    let validated_stack = spec::validate(&parsed_stack).expect("valid");
    let resolver_opts = ResolverOptions {
        trust_override: Some(Trust::KubernetesServiceAccount {
            namespace: "preview-42".into(),
            name: "preview-app".into(),
        }),
        base_stack: Some("shop".into()),
    };
    let resolver = BranchTarget::resolve_with_options(
        &validated_stack,
        &main_record,
        &branch,
        REGION,
        ACCOUNT,
        Some(&sb),
        &resolver_opts,
    );
    let expected_graph = lower(&validated_stack, &resolver).expect("lower");
    let expected_outputs = Outputs::for_target(
        &validated_stack,
        &expected_graph,
        &resolver,
        &h.endpoint,
        REGION,
    );
    assert_eq!(cm_data, expected_outputs);
    assert_eq!(cm_data["GAMJA_BRANCH"], "pr-42");
    assert_eq!(
        cm_data["AWS_ROLE_ARN"],
        "arn:gamja:iam::acme:role/app--pr-42"
    );
    assert_eq!(
        cm_data["AWS_WEB_IDENTITY_TOKEN_FILE"],
        PREVIEW_WEB_IDENTITY_TOKEN_FILE
    );
    assert!(cm_data.contains_key("GAMJA_TABLE_ORDERS_BRANCH_ID"));
    assert!(!status.to_string().contains("AWS_SECRET_ACCESS_KEY"));

    // 3. Security test: Pod identity STS AssumeRoleWithWebIdentity enforcement!
    let branch_app_role_arn = &cm_data["AWS_ROLE_ARN"];
    let (allowed_jwt, same_ns_other_sa_jwt, other_ns_same_sa_jwt) = {
        let c = h.cluster.lock();
        (
            c.sign_sa_jwt("preview-42", "preview-app", "gamja-sts"),
            c.sign_sa_jwt("preview-42", "other-app", "gamja-sts"),
            c.sign_sa_jwt("other-ns", "preview-app", "gamja-sts"),
        )
    };
    let (ok_status, ok_xml) = h
        .assume_role_with_web_identity(branch_app_role_arn, &allowed_jwt)
        .await?;
    assert_eq!(
        ok_status,
        StatusCode::OK,
        "allowed SA must assume branch appRole: {ok_xml}"
    );
    assert!(ok_xml.contains("<AccessKeyId>ASIA"));

    // Another ServiceAccount in the same namespace -> DENIED!
    let (deny1_status, _) = h
        .assume_role_with_web_identity(branch_app_role_arn, &same_ns_other_sa_jwt)
        .await?;
    assert_eq!(
        deny1_status,
        StatusCode::FORBIDDEN,
        "another SA in same namespace must be denied"
    );

    // Same ServiceAccount name in another namespace -> DENIED!
    let (deny2_status, _) = h
        .assume_role_with_web_identity(branch_app_role_arn, &other_ns_same_sa_jwt)
        .await?;
    assert_eq!(
        deny2_status,
        StatusCode::FORBIDDEN,
        "same SA name in another namespace must be denied"
    );

    // Preview SA CANNOT assume main's app role, and non-app branch role `worker--pr-42` keeps spec trust!
    let (deny_main_status, _) = h
        .assume_role_with_web_identity("arn:gamja:iam::acme:role/app", &allowed_jwt)
        .await?;
    assert_eq!(
        deny_main_status,
        StatusCode::FORBIDDEN,
        "preview SA must never assume main's appRole"
    );
    let worker_branch_role = h
        .svc
        .authority
        .authz_store()
        .get_role(ACCOUNT, "worker--pr-42")?
        .expect("worker--pr-42 exists");
    assert!(
        worker_branch_role
            .trust_policy_json
            .contains("system:serviceaccount:prod:worker-sa"),
        "non-appRole branch role must keep spec trust untouched"
    );

    // 4. Write data through the CoW branch and verify isolation from main!
    let branch_ctx = TableBranchContext {
        branch_name: Some(cm_data["GAMJA_TABLE_ORDERS_BRANCH_ID"].clone()),
        as_of_ms: None,
    };
    let schema = h
        .table_pool
        .table_client()?
        .get_table_schema_by_name(&TableName::parse("orders")?)?;
    h.put_branch_item(schema.id, &branch_ctx, "preview-only", "from-pr-42")?;
    h.assert_branch_items(
        schema.id,
        &branch_ctx,
        &[("main-item", "baseline"), ("preview-only", "from-pr-42")],
    )?;

    // 5. Explicit opt-in `exportSecrets` -> Secret `{name}-gamja` created, ConfigMap stays secret-free!
    {
        let mut c = h.cluster.lock();
        c.secrets.insert(
            ("preview-42".into(), "source".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "source", "namespace": "preview-42"},
                "data": {"token": STANDARD.encode(SENTINEL_SECRET)}
            }),
        );
        let cr = c
            .previews
            .get_mut(&("preview-42".into(), "pr-42".into()))
            .expect("cr");
        cr["metadata"]["generation"] = json!(2);
        cr["spec"]["stack"] = base_stack_spec_json(true);
    }
    controller
        .reconcile(&h.ctx, "preview-42", "pr-42")
        .await
        .expect("reconcile with exportSecrets");
    {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-42".into(), "pr-42".into())];
        assert_eq!(
            cr["status"]["outputs"],
            json!({"configMap": "pr-42-gamja", "secret": "pr-42-gamja"})
        );
        let secret = &c.secrets[&("preview-42".into(), "pr-42-gamja".into())];
        assert_eq!(
            secret["metadata"]["ownerReferences"][0]["uid"],
            "preview-42-uid"
        );
        let decoded = STANDARD
            .decode(secret["data"]["API_TOKEN"].as_str().expect("b64"))
            .expect("decode");
        assert_eq!(decoded, SENTINEL_SECRET.as_bytes());
        let cm = &c.configmaps[&("preview-42".into(), "pr-42-gamja".into())];
        assert!(!cm.to_string().contains(SENTINEL_SECRET));
        assert!(!cr.to_string().contains(SENTINEL_SECRET));
        assert!(!json!(c.events).to_string().contains(SENTINEL_SECRET));
    }

    // 6. Delete preview -> removes branch resources, stack branch, deployment record, ConfigMap & Secret!
    h.set_deletion("preview-42", "pr-42", "2026-12-17T06:00:00Z");
    for _ in 0..2 {
        controller
            .reconcile(&h.ctx, "preview-42", "pr-42")
            .await
            .expect("delete preview");
    }
    h.assert_cleaned_preview("preview-42", "pr-42")?;
    assert!(!h.queue_exists("work--pr-42").await?);
    assert!(
        h.svc
            .authority
            .authz_store()
            .get_role(ACCOUNT, "app--pr-42")?
            .is_none()
    );
    let (branch_summary, branch_record, _) = registry
        .get(&StackTarget::new(ACCOUNT, "shop", "branch/pr-42"))
        .await
        .expect("empty record");
    assert!(branch_summary.manager.is_none() && branch_record.inventory().is_empty());

    // 7. Digest & diff test: main's deployment and data are byte-identical!
    let (main_digest_after, main_snapshot_after) = snapshot_main(&h).await?;
    assert_eq!(main_snapshot_after, main_snapshot_before);
    assert_eq!(main_digest_after, main_digest_before);

    h.shutdown().await
}

#[tokio::test]
async fn preview_branch_policy_refusal_fails_degraded_with_zero_partial_deploy() -> Result<()> {
    let (h, _, _) = PreviewHarness::start_with_main(&["shop", "preview-bad"]).await?;

    let controller = PreviewController::new(CLUSTER_UID);
    let mut bad_spec = base_stack_spec_json(false);
    bad_spec["iam"]["policies"]["app-read"] = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "dynamodb:*",
            "Resource": "*"
        }]
    });
    h.insert_preview(
        "preview-bad",
        "pr-bad",
        "preview-bad-uid",
        json!({
            "stack": bad_spec,
            "appServiceAccount": "preview-app"
        }),
        None,
    );

    let err = controller
        .reconcile(&h.ctx, "preview-bad", "pr-bad")
        .await
        .expect_err("branch_policy must refuse wildcard data policy");
    assert_eq!(err.reason, "BranchPolicyTargetAmbiguous");

    {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-bad".into(), "pr-bad".into())];
        let conds = cr["status"]["conditions"].as_array().expect("conditions");
        assert_eq!(conds[0]["type"], "Ready");
        assert_eq!(conds[0]["status"], "False");
        assert_eq!(conds[2]["type"], "Degraded");
        assert_eq!(conds[2]["status"], "True");
        assert_eq!(conds[2]["reason"], "BranchPolicyTargetAmbiguous");
        assert!(
            !c.configmaps
                .contains_key(&("preview-bad".into(), "pr-bad-gamja".into()))
        );
        assert!(
            !c.secrets
                .contains_key(&("preview-bad".into(), "pr-bad-gamja".into()))
        );
    }

    h.assert_branch_absent("pr-bad")?;
    assert!(!h.queue_exists("work--pr-bad").await?);

    let main = ("shop".into(), "shop".into());
    h.cluster.lock().stacks.get_mut(&main).expect("main")["spec"]["tables"]["orders"]["partitionKey"]
        ["name"] = json!("id");
    assert_eq!(
        StackController {
            cluster_uid: CLUSTER_UID.into(),
        }
        .reconcile(&h.ctx, "shop", "shop")
        .await,
        Err("ImmutableChange")
    );
    {
        let c = h.cluster.lock();
        let conds = c.stacks[&main]["status"]["conditions"]
            .as_array()
            .expect("conditions");
        assert_eq!(
            (
                conds[0]["status"].as_str(),
                conds[1]["status"].as_str(),
                conds[2]["status"].as_str()
            ),
            (Some("False"), Some("False"), Some("True"))
        );
        assert!(
            conds
                .iter()
                .all(|v| v["reason"] == "ImmutableChange" && v["message"] == "ImmutableChange")
        );
        assert_eq!(c.events.last().expect("event")["type"], "Warning");
        assert_eq!(c.events.last().expect("event")["reason"], "ImmutableChange");
    }

    h.shutdown().await
}

#[tokio::test]
async fn preview_ttl_expiry_destroys_resources_keeps_cr_and_ttl_raise_redeploys() -> Result<()> {
    let (h, clock, created_ts) = PreviewHarness::start_with_main(&["shop", "preview-ttl"]).await?;
    let (main_digest_before, _) = snapshot_main(&h).await?;
    let controller = PreviewController::new(CLUSTER_UID).with_clock(clock.clone());

    h.insert_preview(
        "preview-ttl",
        "pr-ttl",
        "preview-ttl-uid",
        json!({
            "stack": base_stack_spec_json(false),
            "appServiceAccount": "preview-app",
            "ttl": "1h"
        }),
        Some(&created_ts),
    );

    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("initial preview deploy");
    assert!(h.queue_exists("work--pr-ttl").await?);

    // Advance past 1h TTL: delayed delete blocks Expired without duplicate DELETE; post-expiry resync retires reappearing output.
    clock.advance_secs(3660);
    let cm_key = ("preview-ttl".into(), "pr-ttl-gamja".into());
    let saved_cm = h.cluster.lock().configmaps[&cm_key].clone();
    let before = {
        let mut c = h.cluster.lock();
        c.cm_ctl.delay = true;
        c.cm_ctl.deletes
    };
    assert_eq!(
        controller
            .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
            .await
            .unwrap_err()
            .reason,
        "Applying"
    );
    assert_ne!(
        h.cluster.lock().previews[&("preview-ttl".into(), "pr-ttl".into())]["status"]["expired"],
        true
    );
    assert_eq!(
        controller
            .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
            .await
            .unwrap_err()
            .reason,
        "Applying"
    );
    assert_eq!(h.cluster.lock().cm_ctl.deletes, before + 1);
    h.cluster.lock().configmaps.remove(&cm_key);
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("expire preview");
    h.cluster.lock().configmaps.insert(cm_key.clone(), saved_cm);
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("idempotent expired reconcile");
    assert!(!h.cluster.lock().configmaps.contains_key(&cm_key));

    h.assert_preview_expired("preview-ttl", "pr-ttl").await?;
    let (main_digest_expired, _) = snapshot_main(&h).await?;
    assert_eq!(main_digest_expired, main_digest_before);

    // Raise spec.ttl (new generation) -> preview redeploys to Ready=True!
    {
        let mut c = h.cluster.lock();
        let cr = c
            .previews
            .get_mut(&("preview-ttl".into(), "pr-ttl".into()))
            .expect("cr");
        cr["metadata"]["generation"] = json!(2);
        cr["spec"]["ttl"] = json!("24h");
    }
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("redeploy after raising ttl");

    {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-ttl".into(), "pr-ttl".into())];
        let conds = cr["status"]["conditions"].as_array().expect("conditions");
        assert_eq!(conds[0]["type"], "Ready");
        assert_eq!(conds[0]["status"], "True");
        assert_eq!(cr["status"]["expired"], false);
        assert!(
            c.configmaps
                .contains_key(&("preview-ttl".into(), "pr-ttl-gamja".into()))
        );
    }
    assert!(h.queue_exists("work--pr-ttl").await?);

    h.shutdown().await
}

#[tokio::test]
async fn preview_orphan_sweep_enforces_grace_and_refuses_main_foreign_cluster_and_cli() -> Result<()>
{
    let (h, clock, _) =
        PreviewHarness::start_with_main(&["shop", "preview-orphan", "preview-peer"]).await?;
    let (main_digest_before, _) = snapshot_main(&h).await?;
    let mut controller = PreviewController::new(CLUSTER_UID)
        .with_clock(clock.clone())
        .with_sweep_config(Duration::from_secs(600), Duration::from_secs(3600))
        .with_sweep_limits(SweepLimits {
            discovery_page_limit: 1,
            max_registry_pages: 2,
            max_candidates: 2,
            ..Default::default()
        });

    let capture = || model::log::LogCapture::new(model::log::LogLevel::Warn);
    let failure = "orphan preview sweep failed";
    for fault in ["410", ""] {
        h.cluster.lock().k8s_fault = fault;
        let logs = capture();
        assert_eq!(controller.sweep_once(&h.ctx).await, 0);
        let log = logs.snapshot();
        assert_eq!(log.contains(failure), !fault.is_empty());
        if !fault.is_empty() {
            assert!(log.contains("discovery") && log.contains("deferred"));
        }
    }

    let peer_spec =
        json!({"stack": base_stack_spec_json(false), "appServiceAccount": "preview-app"});
    let mut spec = peer_spec.clone();
    spec["stack"]["roleArn"] = json!(ORPHAN_ROLE);
    h.insert_preview(
        "preview-orphan",
        "pr-orphan",
        "preview-orphan-uid",
        spec.clone(),
        None,
    );
    controller
        .reconcile(&h.ctx, "preview-orphan", "pr-orphan")
        .await
        .expect("deploy pr-orphan");

    let validated_stack = spec::validate(
        &serde_json::from_value::<spec::StackSpec>(base_stack_spec_json(false)).expect("spec"),
    )
    .expect("valid");
    let deploy_client_a =
        StackDeployClient::public(h.deploy_client.clone()).with_apply_options(ApplyOptions {
            holder: "other-cluster-holder".into(),
            ..Default::default()
        });
    let foreign_branch = BranchName::parse("pr-foreign").expect("branch");
    deploy_branch(
        &deploy_client_a,
        &validated_stack,
        &foreign_branch,
        "operator:cluster-b/preview-foreign/pr-foreign",
        &ResolverOptions::default(),
    )
    .await
    .expect("deploy foreign cluster branch");

    let cli_deploy_client =
        StackDeployClient::public(h.cli_client.clone()).with_apply_options(ApplyOptions {
            holder: "cli-holder".into(),
            ..Default::default()
        });
    let cli_branch = BranchName::parse("pr-cli").expect("branch");
    deploy_branch(
        &cli_deploy_client,
        &validated_stack,
        &cli_branch,
        "cli",
        &ResolverOptions::default(),
    )
    .await
    .expect("deploy cli branch");

    // Simulate force-removed finalizer: delete CR directly without running delete reconcile.
    h.cluster
        .lock()
        .previews
        .remove(&("preview-orphan".into(), "pr-orphan".into()));
    for (k, a) in [("shop", ACCOUNT), ("beta", "beta")] {
        controller.register_sweep_scope(
            k,
            SweepScope {
                account: a.into(),
                namespace: "shop".into(),
                role_arn: DEPLOY_ROLE.into(),
            },
        );
    }

    // T0/59m grace, discovery barrier (410/dup), GET 500, paged faults/bounds/fairness, recreate, reset & recovery.
    for (kf, lf, rec, rst, secs, want) in [
        ("", "", false, false, 0, 0),
        ("", "", false, false, 59 * 60, 0),
        ("410", "", false, false, 2 * 60, 0),
        ("dup", "", false, false, 0, 0),
        ("500", "", false, false, 0, 0),
        ("final", "", false, false, 0, 0),
        ("", "err", false, true, 0, 0),
        ("", "dup", false, true, 0, 0),
        ("", "", false, true, 0, 0),
        ("", "", true, false, 3600, 0),
        ("", "", false, false, 59 * 60, 0),
        ("", "", false, true, 2 * 60, 0),
        ("", "", false, false, 61 * 60, 1),
        ("", "", false, false, 0, 0),
    ] {
        h.cluster.lock().k8s_fault = kf;
        *h.list_fault.lock() = (lf, 0, false);
        controller.orphan_grace = Duration::from_secs(if lf.is_empty() { 3600 } else { 0 });
        if rec {
            h.insert_preview("preview-orphan", "pr-orphan", "uid-2", spec.clone(), None);
            assert_eq!(controller.sweep_once(&h.ctx).await, 0);
            let k = ("preview-orphan".into(), "pr-orphan".into());
            h.cluster.lock().previews.remove(&k);
        }
        clock.advance_secs(secs);
        if rst {
            controller.reset_sweep_state();
        }
        let logs = capture();
        for _ in 0..usize::from(!lf.is_empty()) + 1 {
            h.list_fault.lock().1 = 0;
            let got = controller.sweep_once(&h.ctx).await;
            assert_eq!(got, want, "{kf}/{lf}/{rec}/{rst}");
            let (c, pk) = (h.list_fault.lock().1, controller.peak_buffered_rows());
            assert!(match (kf, lf) {
                ("410" | "dup", _) => c == 0,
                (_, "err" | "dup") => c <= 2 && pk <= 32,
                _ => true,
            });
        }
        let phase = match (kf, lf) {
            ("500", _) => "candidate_lookup",
            ("final", _) => "final_lookup",
            (_, "err") => "registry_list",
            _ => "",
        };
        if !phase.is_empty() {
            let log = logs.snapshot();
            assert!(
                log.lines()
                    .any(|l| l.contains(failure) && l.contains(phase) && l.contains("deferred")),
                "{log}"
            );
        }
        let seen = h.list_fault.lock().2;
        assert!(lf.is_empty() || seen);
        assert!((lf.is_empty() && secs != 59 * 60) || h.queue_exists("work--pr-orphan").await?);
    }

    assert!(!h.queue_exists("work--pr-orphan").await?);
    h.assert_branch_absent("pr-orphan")?;

    // ALL THREE REFUSALS VERIFIED (free foreign/cli before extra scope-fencing redeploys):
    let reg = StackRegistryClient::public(h.cli_client.clone(), vec![]);
    let fm = "operator:cluster-b/preview-foreign/pr-foreign";
    for (c, b, m) in [
        (&deploy_client_a, &foreign_branch, fm),
        (&cli_deploy_client, &cli_branch, "cli"),
    ] {
        let t = b.registry_target();
        let (s, r, _) = reg
            .get(&StackTarget::new(ACCOUNT, "shop", &t))
            .await
            .unwrap();
        assert!(s.manager.as_deref() == Some(m) && !r.inventory().is_empty());
        destroy_branch(c, ACCOUNT, "shop", b, m).await.unwrap();
    }

    // Scope fencing (403 refusal, ABA rev fence, restart recovery) and cleanup_cursor bounds.
    let (po, lim, mut seq) = ("preview-orphan", SweepLimits::default(), 0);
    let g = Duration::from_secs;
    let rm = |ns: &str, n: &str| h.cluster.lock().previews.remove(&(ns.into(), n.into()));
    let mut rd = |c: &PreviewController, ns: &'static str, n: &'static str, sp: &Value| {
        seq += 1;
        let ck = (ns.into(), format!("{n}-gamja"));
        h.cluster.lock().configmaps.remove(&ck);
        h.insert_preview(ns, n, &format!("u-{seq}"), sp.clone(), None);
        let (h, c) = (&h, c.clone());
        async move {
            c.reconcile(&h.ctx, ns, n).await.expect("rd");
            h.cluster.lock().previews.remove(&(ns.into(), n.into()));
        }
    };
    let sc = |s| {
        PreviewController::new(CLUSTER_UID)
            .with_clock(clock.clone())
            .with_sweep_config(g(600), g(s))
            .with_sweep_limits(lim)
    };
    let cw = sc(0);
    rd(&cw, po, "pr-orphan", &spec).await;
    rd(&cw, "preview-peer", "pr-peer", &peer_spec).await;
    let mut ctx_f = h.ctx.clone();
    ctx_f.credentials = Arc::new(NamespaceCredentials::with_clock(
        h.ctx.client.clone(),
        HttpClient::new(HttpClientConfig::default())?,
        &h.endpoint,
        "gamja-sts",
        h.agent.clock.clone(),
    ));
    h.cluster.lock().k8s_fault = "tok";
    let logs = capture();
    assert_eq!(cw.sweep_once(&ctx_f).await, 1);
    assert!(
        logs.snapshot()
            .lines()
            .any(|l| l.contains("registry_client") && l.contains("next_scope"))
    );
    drop(logs);
    assert!(h.queue_exists("work--pr-orphan").await? && !h.queue_exists("work--pr-peer").await?);
    h.cluster.lock().k8s_fault = "";
    let (cb, mr) = (cw.clone(), format!("operator:{CLUSTER_UID}/{po}/pr-orphan"));
    let sw = |r: &str| SweepScope {
        account: ACCOUNT.into(),
        namespace: po.into(),
        role_arn: r.into(),
    };
    h.cluster.lock().on_get = Some((
        true,
        Box::new(move || {
            cb.register_sweep_scope(mr.clone(), sw(DEPLOY_ROLE));
            cb.register_sweep_scope(mr, sw(ORPHAN_ROLE));
        }),
    ));
    assert!(cw.sweep_once(&h.ctx).await == 0 && h.queue_exists("work--pr-orphan").await?);
    let rst = sc(0);
    assert_eq!(rst.sweep_once(&h.ctx).await, 0);
    for (k, v) in [("pr-ka", &spec), ("pr-kb", &peer_spec)] {
        h.insert_preview(po, k, k, v.clone(), None);
    }
    assert_eq!(rst.sweep_once(&h.ctx).await, 0);
    rm(po, "pr-kb");
    assert!(rst.sweep_once(&h.ctx).await == 1 && !h.queue_exists("work--pr-orphan").await?);
    rm(po, "pr-ka");
    for (lb, n, failed_at) in [("inelig20", 20usize, 0), ("inelig2000", 2000usize, 1800)] {
        let s = sc(3600);
        rd(&s, po, "pr-orphan", &spec).await;
        // The previous manager was absent for a full hour before this manager's first 404.
        h.list_fault.lock().0 = "previous";
        assert_eq!(s.sweep_once(&h.ctx).await, 0);
        h.list_fault.lock().0 = "";
        if failed_at != 0 {
            clock.advance_secs(failed_at);
            h.cluster.lock().k8s_fault = "500";
            assert_eq!(s.sweep_once(&h.ctx).await, 0);
        }
        clock.advance_secs(3600 - failed_at);
        assert_eq!(s.sweep_once(&h.ctx).await, 0, "first absence");
        clock.advance_secs(3599);
        assert_eq!(s.sweep_once(&h.ctx).await, 0, "before deadline");
        h.cluster.lock().k8s_fault = "500";
        assert_eq!(s.sweep_once(&h.ctx).await, 0);
        *h.list_fault.lock() = (lb, 0, false);
        for _ in 0..(n / lim.max_lookups + 2) {
            assert_eq!(s.sweep_once(&h.ctx).await, 0);
        }
        clock.advance_secs(1);
        let (t0, mut t, mut d) = (std::time::Instant::now(), 0, 0);
        while d == 0 && t < 200 {
            t += 1;
            d = s.sweep_once(&h.ctx).await;
        }
        let v = s.peak_cleanup_visits();
        assert!(d == 1 && v <= lim.max_candidates && !h.queue_exists("work--pr-orphan").await?);
        eprintln!("{lb}: turns={t} visits={v} ms={}", t0.elapsed().as_millis());
        h.list_fault.lock().0 = "";
    }
    assert_eq!(snapshot_main(&h).await?.0, main_digest_before);

    h.shutdown().await
}

#[tokio::test]
async fn preview_shared_shard_deploy_and_cleanup_with_active_branched_user_table() -> Result<()> {
    let (h, clock, created_ts) =
        PreviewHarness::start_with_main(&["shop", "preview-peer", "preview-fin", "preview-ttl"])
            .await?;
    assert_eq!(
        h.agent
            .node
            .table_router()
            .expect("table router")
            .all_shard_engines()?
            .len(),
        1,
        "shared-shard test requires branched user tables and platform tables on the same shard"
    );
    let (main_digest_before, main_snapshot_before) = snapshot_main(&h).await?;
    let controller = PreviewController::new(CLUSTER_UID).with_clock(clock.clone());

    let insert_preview = |ns: &str, name: &str, uid: &str, ttl: &str| {
        h.insert_preview(
            ns,
            name,
            uid,
            json!({
                "stack": base_stack_spec_json(false),
                "appServiceAccount": "preview-app",
                "ttl": ttl
            }),
            Some(&created_ts),
        );
    };

    // 1. Keep a long-lived branched user table (`orders` on `pr-peer`) active on the single shard
    //    for the entire lifecycle of both subsequent previews.
    insert_preview("preview-peer", "pr-peer", "preview-peer-uid", "24h");
    controller
        .reconcile(&h.ctx, "preview-peer", "pr-peer")
        .await
        .expect("deploy peer preview");
    let peer_branch_id = h.cluster.lock().configmaps
        [&("preview-peer".into(), "pr-peer-gamja".into())]["data"]["GAMJA_TABLE_ORDERS_BRANCH_ID"]
        .as_str()
        .expect("peer orders branch id")
        .to_owned();
    let peer_branch_ctx = TableBranchContext {
        branch_name: Some(peer_branch_id),
        as_of_ms: None,
    };
    let orders_schema = h
        .table_pool
        .table_client()?
        .get_table_schema_by_name(&TableName::parse("orders")?)?;
    h.put_branch_item(
        orders_schema.id,
        &peer_branch_ctx,
        "peer-only",
        "alive-on-shared-shard",
    )?;

    // 2. Preview deploy + finalizer cleanup while `pr-peer`'s branched user table shares shard 0.
    insert_preview("preview-fin", "pr-fin", "preview-fin-uid", "24h");
    controller
        .reconcile(&h.ctx, "preview-fin", "pr-fin")
        .await
        .expect("deploy pr-fin on shared shard");
    h.assert_condition("preview-fin", "pr-fin", 0, "Ready", "True");
    assert!(
        h.cluster
            .lock()
            .configmaps
            .contains_key(&("preview-fin".into(), "pr-fin-gamja".into()))
    );
    h.set_deletion("preview-fin", "pr-fin", "2026-12-17T06:00:00Z");
    for _ in 0..2 {
        controller
            .reconcile(&h.ctx, "preview-fin", "pr-fin")
            .await
            .expect("finalizer cleanup on shared shard");
    }
    h.assert_cleaned_preview("preview-fin", "pr-fin")?;
    assert!(!h.queue_exists("work--pr-fin").await?);

    // 3. Preview deploy + TTL expiry cleanup while `pr-peer`'s branched user table still shares shard 0.
    insert_preview("preview-ttl", "pr-ttl", "preview-ttl-shared-uid", "1h");
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("deploy pr-ttl on shared shard");
    assert!(h.queue_exists("work--pr-ttl").await?);
    clock.advance_secs(3660);
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("TTL expiry cleanup on shared shard");
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("idempotent TTL expiry cleanup on shared shard");
    h.assert_preview_expired("preview-ttl", "pr-ttl").await?;

    // 4. Both the independent branched user table (`pr-peer`) and `main` remain intact.
    h.assert_branch_items(
        orders_schema.id,
        &peer_branch_ctx,
        &[
            ("main-item", "baseline"),
            ("peer-only", "alive-on-shared-shard"),
        ],
    )?;
    let (main_digest_after, main_snapshot_after) = snapshot_main(&h).await?;
    assert_eq!(main_snapshot_after, main_snapshot_before);
    assert_eq!(main_digest_after, main_digest_before);

    // 5. Clean up `pr-peer` cleanly as well.
    h.set_deletion("preview-peer", "pr-peer", "2026-12-17T08:00:00Z");
    controller
        .reconcile(&h.ctx, "preview-peer", "pr-peer")
        .await
        .expect("cleanup peer preview");

    h.shutdown().await
}

#[tokio::test]
async fn controllers_verify_live_convergence_before_publishing_readiness() -> Result<()> {
    let h = PreviewHarness::start(&["shop", "preview-conv"]).await?;
    let spec = base_stack_spec_json(false);
    h.cluster.lock().stacks.insert(("shop".into(), "shop".into()), json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":"GamjaStack","spec":spec,"metadata":{"uid":"s-uid","resourceVersion":"1","name":"shop","namespace":"shop","generation":1}}));
    h.insert_preview(
        "preview-conv",
        "pr-conv",
        "p-uid",
        json!({"stack":spec,"appServiceAccount":"preview-app","ttl":"24h"}),
        None,
    );
    let rows = [
        ("stale", 400, true, Err("Applying"), (false, false)),
        ("fail", 500, false, Err("PlanError"), (false, true)),
        ("ok", 0, false, Ok(()), (true, false)),
        ("noop", 0, true, Ok(()), (true, false)),
        ("report", 0, true, Ok(()), (false, false)),
        ("heal", 0, true, Ok(()), (true, false)),
        ("gen", 0, true, Err("Applying"), (false, false)),
    ];
    fn cr_of(c: &mut MockCluster, p: bool) -> &mut BTreeMap<(String, String), Value> {
        if p { &mut c.previews } else { &mut c.stacks }
    }
    for (p, ns, name) in [(false, "shop", "shop"), (true, "preview-conv", "pr-conv")] {
        let key = (ns.to_owned(), name.to_owned());
        let cm = (ns.to_owned(), format!("{name}-gamja"));
        let mut prev = Value::Null;
        for (step, fault, rst, want, flags) in rows {
            if p && matches!(step, "report" | "heal") {
                continue;
            }
            {
                let mut f = h.sqs_fault.lock();
                (f.0, f.1, f.2, f.3) = if rst {
                    (0, 0, 0, fault)
                } else {
                    (f.0, f.1, f.2, fault)
                };
            }
            match step {
                "report" | "heal" => {
                    let ann = if step == "report" {
                        let r = contracts::sqs::SetQueueAttributesReq {
                            queue_url: "/acme/work".into(),
                            attributes: [("DelaySeconds".into(), "3".into())].into(),
                        };
                        h.sqs_pool
                            .sqs_client()?
                            .set_queue_attributes(&r)
                            .await
                            .unwrap();
                        json!({"stack.gamja.io/drift-policy":"report"})
                    } else {
                        json!({})
                    };
                    h.cluster.lock().stacks.get_mut(&key).unwrap()["metadata"]["annotations"] = ann;
                }
                "gen" => {
                    let (cl, k) = (h.cluster.clone(), key.clone());
                    {
                        let mut c = h.cluster.lock();
                        let cr = cr_of(&mut c, p).get_mut(&key).unwrap();
                        prev = cr["status"]["lastAppliedDigest"].clone();
                        cr["metadata"]["generation"] = json!(2);
                        let ptr = if p {
                            "/stack/queues/work/attributes"
                        } else {
                            "/queues/work/attributes"
                        };
                        cr["spec"].pointer_mut(ptr).unwrap()["DelaySeconds"] = json!("2");
                    }
                    h.sqs_fault.lock().4 = Some(Box::new(move || {
                        cr_of(&mut cl.lock(), p).get_mut(&k).unwrap()["metadata"]["generation"] =
                            json!(3)
                    }));
                }
                _ => {}
            }
            let got = if p {
                PreviewController::new(CLUSTER_UID)
                    .reconcile(&h.ctx, ns, name)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.reason)
            } else {
                StackController {
                    cluster_uid: CLUSTER_UID.into(),
                }
                .reconcile(&h.ctx, ns, name)
                .await
            };
            let (mut c, f) = (h.cluster.lock(), h.sqs_fault.lock());
            let (has_cm, st) = (
                c.configmaps.contains_key(&cm),
                &cr_of(&mut c, p)[&key]["status"],
            );
            let cs = &st["conditions"];
            assert_eq!(
                (got, cs[0]["status"] == "True", cs[2]["status"] == "True"),
                (want, flags.0, flags.1),
                "{name}:{step}"
            );
            assert!(
                match step {
                    "stale" | "fail" => f.0 == 1 && st["lastAppliedDigest"].is_null() && !has_cm,
                    "ok" => f.0 == 1 && !st["lastAppliedDigest"].is_null() && has_cm,
                    "noop" => (f.2, f.1) == (1, 0),
                    "report" => f.1 == 0 && cs[1]["reason"] == "Drifted",
                    "gen" => st["observedGeneration"] == 2 && st["lastAppliedDigest"] == prev,
                    _ => true,
                },
                "{name}:{step}"
            );
        }
    }
    h.shutdown().await
}

#[tokio::test]
async fn outputs_safe_across_replacement_conflict_delay_expiry_and_recreation() -> Result<()> {
    let (h, clock, ts) = PreviewHarness::start_with_main(&["shop", "pv-o"]).await?;
    let pv = PreviewController::new(CLUSTER_UID).with_clock(clock.clone());
    let st = StackController {
        cluster_uid: CLUSTER_UID.into(),
    };
    h.insert_preview(
        "pv-o",
        "pr-o",
        "p1",
        json!({"stack":base_stack_spec_json(true),"appServiceAccount":"preview-app","ttl":"1h"}),
        Some(&ts),
    );
    let (sk, so) = (
        ("shop".into(), "s-o".into()),
        ("shop".into(), "s-o-gamja".into()),
    );
    let (pk, po) = (
        ("pv-o".into(), "pr-o".into()),
        ("pv-o".into(), "pr-o-gamja".into()),
    );
    {
        let mut c = h.cluster.lock();
        c.stacks.insert(sk.clone(), json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":"GamjaStack","metadata":{"uid":"s1","resourceVersion":"1","name":"s-o","namespace":"shop","generation":1},"spec":{"apiVersion":"stack.gamja.io/v1alpha1","name":"s-o","account":ACCOUNT,"roleArn":DEPLOY_ROLE,"queues":{"q":{"attributes":{"DelaySeconds":"1"}}}}}));
        c.secrets.insert(("pv-o".into(), "source".into()), json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"source","namespace":"pv-o"},"data":{"token":STANDARD.encode(SENTINEL_SECRET)}}));
    }
    let rec = |p| {
        let (pv, st, ctx) = (&pv, &st, &h.ctx);
        async move {
            if p {
                pv.reconcile(ctx, "pv-o", "pr-o")
                    .await
                    .map(|_| ())
                    .map_err(|e| e.reason)
            } else {
                st.reconcile(ctx, "shop", "s-o").await
            }
        }
    };
    let mut g = 1u64;
    for (p, o, f, bad) in [
        (false, &so, "GAMJA_STACK", json!("x")),
        (true, &po, "API_TOKEN", json!(STANDARD.encode("x"))),
    ] {
        let mut reset = |c: &mut MockCluster, on: bool| {
            let x = if p {
                c.previews.get_mut(&pk)
            } else {
                c.stacks.get_mut(&sk)
            }
            .unwrap();
            if p {
                g += 1;
                x["metadata"]["generation"] = json!(g);
                x["spec"]["stack"] = base_stack_spec_json(on);
                if on {
                    c.secrets.remove(o);
                }
            } else if on {
                c.configmaps.remove(o);
                x["metadata"]
                    .as_object_mut()
                    .unwrap()
                    .remove("deletionTimestamp");
                x["metadata"]["uid"] = json!("s1");
                x["status"] = json!({});
            } else {
                x["metadata"]["deletionTimestamp"] = json!(ts);
            }
        };
        let rdy = |c: &MockCluster| {
            (if p { &c.previews[&pk] } else { &c.stacks[&sk] })["status"]["conditions"][0]["status"]
                == "True"
        };
        rec(p).await.unwrap();
        if p {
            h.cluster.lock().previews.get_mut(&pk).unwrap()["status"]["unrelated"] = json!("keep");
        } else {
            h.cluster.lock().configmaps.remove(o);
            rec(p).await.unwrap();
            assert_eq!(
                h.cluster.lock().configmaps[o]["metadata"]["ownerReferences"][0]["uid"],
                "s1"
            );
        }
        {
            let mut g = h.cluster.lock();
            let c = &mut *g;
            let (s, ct) = if p {
                (&mut c.secrets, &mut c.secret_ctl)
            } else {
                (&mut c.configmaps, &mut c.cm_ctl)
            };
            (s.get_mut(o).unwrap()["data"][f], ct.fault) = (bad, "rv");
        }
        assert_eq!(rec(p).await, Err("Applying"));
        assert!(!rdy(&h.cluster.lock()));
        assert_eq!(rec(p).await, Ok(()));
        assert!(rdy(&h.cluster.lock()));
        for mode in ["rv", "replace", "404", "delay"] {
            reset(&mut h.cluster.lock(), true);
            rec(p).await.unwrap();
            if p {
                let c = h.cluster.lock();
                assert_eq!(
                    c.previews[&pk]["status"]["outputs"],
                    json!({"configMap":"pr-o-gamja","secret":"pr-o-gamja"})
                );
                assert_eq!(c.previews[&pk]["status"]["unrelated"], "keep");
            }
            let before = {
                let mut c = h.cluster.lock();
                reset(&mut c, false);
                let ct = if p { &mut c.secret_ctl } else { &mut c.cm_ctl };
                (ct.delay, ct.fault) = (mode == "delay", mode);
                ct.deletes
            };
            let want = if mode == "404" {
                Ok(())
            } else {
                Err("Applying")
            };
            assert_eq!(rec(p).await, want, "{p}:{mode}");
            if mode != "404" {
                let mid = {
                    let c = h.cluster.lock();
                    if p {
                        !rdy(&c) && c.previews[&pk]["status"]["outputs"]["secret"] == "pr-o-gamja"
                    } else {
                        c.stacks[&sk]["metadata"]["finalizers"] == json!(["stack.gamja.io/cleanup"])
                    }
                };
                assert!(mid, "{p}:{mode}");
                if mode == "delay" {
                    assert_eq!(rec(p).await, Err("Applying"));
                    let mut g = h.cluster.lock();
                    let c = &mut *g;
                    let (s, ct) = if p {
                        (&mut c.secrets, &mut c.secret_ctl)
                    } else {
                        (&mut c.configmaps, &mut c.cm_ctl)
                    };
                    assert_eq!(ct.deletes, before + 1);
                    s.remove(o);
                }
                rec(p).await.unwrap();
            }
            if p {
                rec(p).await.unwrap();
            }
            let c = h.cluster.lock();
            let uid = (if p { &c.secrets } else { &c.configmaps })
                .get(o)
                .and_then(|v| v["metadata"]["uid"].as_str());
            assert_eq!(uid, (mode == "replace").then_some("rep-uid"));
            let ok = if p {
                let st = &c.previews[&pk]["status"];
                st["outputs"] == json!({"configMap":"pr-o-gamja"})
                    && st["unrelated"] == "keep"
                    && st["deployment"].is_object()
                    && !c.previews[&pk].to_string().contains(SENTINEL_SECRET)
            } else {
                c.stacks[&sk]["metadata"]["finalizers"] == json!([])
            };
            assert!(ok, "{p}:{mode}");
        }
        if p {
            reset(&mut h.cluster.lock(), true);
            rec(p).await.unwrap();
            assert_eq!(
                h.cluster.lock().previews[&pk]["status"]["outputs"],
                json!({"configMap":"pr-o-gamja","secret":"pr-o-gamja"})
            );
            clock.advance_secs(3660);
            rec(p).await.unwrap();
            rec(p).await.unwrap();
            let c = h.cluster.lock();
            let st = &c.previews[&pk]["status"];
            assert_eq!(st["expired"], true);
            assert!(st.get("outputs").is_none());
            assert_eq!(st["unrelated"], "keep");
            assert!(st["deployment"].is_object());
        }
        {
            let mut c = h.cluster.lock();
            reset(&mut c, true);
            c.configmaps.insert(o.clone(), foreign_obj(&o.1, "old"));
            let x = if p {
                c.previews.get_mut(&pk)
            } else {
                c.stacks.get_mut(&sk)
            }
            .unwrap();
            x["metadata"]["uid"] = json!("u2");
            if p {
                x["spec"]["ttl"] = json!("24h");
                x["spec"]["stack"] = base_stack_spec_json(false);
                x["status"] = json!({});
                x["metadata"]
                    .as_object_mut()
                    .unwrap()
                    .remove("deletionTimestamp");
            }
        }
        assert_eq!(rec(p).await, Err("ManagedElsewhere"));
        assert_eq!(h.cluster.lock().configmaps[o]["metadata"]["uid"], "old");
        {
            let mut c = h.cluster.lock();
            let x = if p {
                c.previews.get_mut(&pk)
            } else {
                c.stacks.get_mut(&sk)
            }
            .unwrap();
            x["metadata"]["deletionTimestamp"] = json!(ts);
        }
        assert_eq!(rec(p).await, Ok(()));
        assert_eq!(h.cluster.lock().configmaps[o]["metadata"]["uid"], "old");
    }
    h.shutdown().await
}
