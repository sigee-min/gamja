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

use auth::{
    Authority, Config as AuthConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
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
    iam_actions::sqs as sqs_actions,
    ops::{WorkloadOidcIssuerConfig, auth::OperatorBinding},
    sqs::{GetQueueAttributesReq, GetQueueUrlReq, SqsPort},
    stack_rpc::mutation::Effect,
    table::{
        AttributeType, AttributeValue, BranchTableRpcReqRef, BranchTableRpcResp, GetItemReq,
        KeyAttribute, KeyScalar, KeySchema, PartitionDirectoryPort, PlatformTableClient,
        ProvisionedThroughput, PutItemReq, ReturnValues, TableBranchContext, TableDdlPort,
        TableKey, TableName, TableOwnership, TablePort, TableSpec,
        json_codec::encode_table_description,
        platform_specs::{auth_resource_policies_spec, idp_directory_spec, shield_quarantine_spec},
    },
};
use gamja_agent::{AgentConfig, AgentNode};
use gamja_operator::{
    ControllerContext, NamespaceCredentials, OPERATOR_SERVICE_ACCOUNT, OperatorConfig,
    OperatorMetrics,
    preview_controller::{PreviewController, SweepScope},
    stack_controller::StackController,
};
use gateway_kit::{
    http::{HttpServerConfig, serve_api_http, test_support::ClusterTestPki},
    sigv4::{GatewaySigV4Authorizer, QuarantineMode, SigV4AuthzInput},
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use id_vault::{
    IdVaultConfig, IdVaultService,
    crypto::StaticAutoUnseal,
    idp::InMemoryMailSender,
    tables::{VaultStore, ensure_vault_tables},
};
use k8s_openapi::api::authentication::v1::{TokenRequest, TokenRequestStatus};
use kube::{Client, client::Body as KubeBody};
use model::{
    Result,
    time::{Clock, now_secs},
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
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;
use tower_test::mock;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    bootstrap::write_pki_files_atomic,
    http_client::{HttpClient, HttpClientConfig, HttpRequest},
    public_client::{
        PublicClient,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
};

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "acme";
const CLUSTER_UID: &str = "cluster-a";
const DEPLOY_ROLE: &str = "arn:gamja:iam::acme:role/DeployRole";
const SENTINEL_SECRET: &str = "sentinel-preview-secret-999";

#[derive(Debug)]
struct FakeClock(AtomicU64);

impl FakeClock {
    fn new_ms(ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ms)))
    }

    fn advance_secs(&self, secs: u64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct StaticCreds(Credentials);

#[async_trait::async_trait]
impl CredentialProvider for StaticCreds {
    async fn credentials(&self) -> std::result::Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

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

fn json_response(status: StatusCode, body: &impl serde::Serialize) -> Response<KubeBody> {
    let bytes = serde_json::to_vec(body).expect("serialize k8s json");
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(KubeBody::from(bytes))
        .expect("k8s response")
}

fn k8s_status(status: StatusCode, reason: &str, message: &str) -> Response<KubeBody> {
    json_response(
        status,
        &json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": reason,
            "message": message,
            "code": status.as_u16()
        }),
    )
}

/// Multi-namespace mocked Kubernetes API server storing GamjaStacks, GamjaPreviews,
/// ConfigMaps, Secrets, Events, and minting real Ed25519 JWTs for TokenRequests.
struct MockCluster {
    issuer: String,
    signing_key: OidcSigningKey,
    stacks: BTreeMap<(String, String), Value>,
    previews: BTreeMap<(String, String), Value>,
    configmaps: BTreeMap<(String, String), Value>,
    secrets: BTreeMap<(String, String), Value>,
    events: Vec<Value>,
}

impl MockCluster {
    fn new(issuer: String, signing_key: OidcSigningKey) -> Self {
        Self {
            issuer,
            signing_key,
            stacks: BTreeMap::new(),
            previews: BTreeMap::new(),
            configmaps: BTreeMap::new(),
            secrets: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    fn sign_sa_jwt(&self, namespace: &str, sa_name: &str, audience: &str) -> String {
        let now = now_secs();
        let claims = json!({
            "iss": self.issuer,
            "sub": format!("system:serviceaccount:{namespace}:{sa_name}"),
            "aud": audience,
            "kubernetes.io": {
                "namespace": namespace,
                "serviceaccount": {"name": sa_name}
            },
            "iat": now,
            "exp": now + 900,
        });
        self.signing_key.sign(&claims)
    }

    fn respond(&mut self, method: &Method, path: &str, body: Value) -> Response<KubeBody> {
        let ok = |v: &Value| json_response(StatusCode::OK, v);

        // 1. ServiceAccount TokenRequest
        if method == Method::POST && path.ends_with("/token") {
            let parts: Vec<&str> = path.split('/').collect();
            let ns = parts[4];
            let sa = parts[6];
            let mut token_req: TokenRequest =
                serde_json::from_value(body).expect("TokenRequest body");
            let aud = token_req
                .spec
                .audiences
                .first()
                .cloned()
                .unwrap_or_else(|| "gamja-sts".into());
            let jwt = self.sign_sa_jwt(ns, sa, &aud);
            let exp = now_secs() + 900;
            token_req.status = Some(TokenRequestStatus {
                token: jwt,
                expiration_timestamp: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::from_second(exp as i64).expect("ts"),
                ),
            });
            return json_response(StatusCode::CREATED, &token_req);
        }

        // 2. Events
        if path.ends_with("/events") {
            if method == Method::POST {
                self.events.push(body.clone());
                return json_response(StatusCode::CREATED, &body);
            }
            return ok(&json!({"apiVersion":"v1","kind":"EventList","items":self.events}));
        }

        // 3. ConfigMaps
        if let Some(rest) = path.strip_prefix("/api/v1/namespaces/")
            && let Some((ns, tail)) = rest.split_once("/configmaps")
        {
            let name = tail.strip_prefix('/');
            return match (method, name) {
                (&Method::GET, Some(name)) => self
                    .configmaps
                    .get(&(ns.to_owned(), name.to_owned()))
                    .map(ok)
                    .unwrap_or_else(|| k8s_status(StatusCode::NOT_FOUND, "NotFound", "absent")),
                (&Method::POST, None) => {
                    let name = body["metadata"]["name"]
                        .as_str()
                        .expect("cm name")
                        .to_owned();
                    self.configmaps.insert((ns.to_owned(), name), body.clone());
                    json_response(StatusCode::CREATED, &body)
                }
                (&Method::PUT, Some(name)) => {
                    self.configmaps
                        .insert((ns.to_owned(), name.to_owned()), body.clone());
                    ok(&body)
                }
                (&Method::DELETE, Some(name)) => {
                    if self
                        .configmaps
                        .remove(&(ns.to_owned(), name.to_owned()))
                        .is_some()
                    {
                        ok(&json!({"kind":"Status","apiVersion":"v1","status":"Success"}))
                    } else {
                        k8s_status(StatusCode::NOT_FOUND, "NotFound", "absent")
                    }
                }
                _ => k8s_status(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", path),
            };
        }

        // 4. Secrets
        if let Some(rest) = path.strip_prefix("/api/v1/namespaces/")
            && let Some((ns, tail)) = rest.split_once("/secrets")
        {
            let name = tail.strip_prefix('/');
            return match (method, name) {
                (&Method::GET, Some(name)) => self
                    .secrets
                    .get(&(ns.to_owned(), name.to_owned()))
                    .map(ok)
                    .unwrap_or_else(|| k8s_status(StatusCode::NOT_FOUND, "NotFound", "absent")),
                (&Method::POST, None) => {
                    let name = body["metadata"]["name"]
                        .as_str()
                        .expect("secret name")
                        .to_owned();
                    self.secrets.insert((ns.to_owned(), name), body.clone());
                    json_response(StatusCode::CREATED, &body)
                }
                (&Method::PUT, Some(name)) => {
                    self.secrets
                        .insert((ns.to_owned(), name.to_owned()), body.clone());
                    ok(&body)
                }
                (&Method::DELETE, Some(name)) => {
                    if self
                        .secrets
                        .remove(&(ns.to_owned(), name.to_owned()))
                        .is_some()
                    {
                        ok(&json!({"kind":"Status","apiVersion":"v1","status":"Success"}))
                    } else {
                        k8s_status(StatusCode::NOT_FOUND, "NotFound", "absent")
                    }
                }
                _ => k8s_status(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", path),
            };
        }

        // 5. Cluster-wide list of GamjaStack / GamjaPreview
        if method == Method::GET && path == "/apis/stack.gamja.io/v1alpha1/gamjastacks" {
            let items: Vec<Value> = self.stacks.values().cloned().collect();
            return ok(&json!({
                "apiVersion": "stack.gamja.io/v1alpha1",
                "kind": "GamjaStackList",
                "metadata": {"resourceVersion": "1"},
                "items": items
            }));
        }
        if method == Method::GET && path == "/apis/stack.gamja.io/v1alpha1/gamjapreviews" {
            let items: Vec<Value> = self.previews.values().cloned().collect();
            return ok(&json!({
                "apiVersion": "stack.gamja.io/v1alpha1",
                "kind": "GamjaPreviewList",
                "metadata": {"resourceVersion": "1"},
                "items": items
            }));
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
            let Some(cr) = store.get_mut(&key) else {
                return k8s_status(StatusCode::NOT_FOUND, "NotFound", "absent");
            };
            if method == Method::PATCH {
                assert_eq!(
                    body["metadata"]["resourceVersion"], cr["metadata"]["resourceVersion"],
                    "optimistic concurrency resourceVersion mismatch on {path}"
                );
                if is_status {
                    if !cr["status"].is_object() {
                        cr["status"] = json!({});
                    }
                    for (k, v) in body["status"].as_object().expect("status patch") {
                        if v.is_null() {
                            cr["status"].as_object_mut().expect("obj").remove(k);
                        } else {
                            cr["status"][k] = v.clone();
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

struct PreviewHarness {
    _dir: tempfile::TempDir,
    node: AgentNode,
    svc: Arc<IdVaultService>,
    idp: MockOidcIdp,
    branch_pool: AgentPool,
    table_pool: AgentPool,
    sqs_pool: AgentPool,
    cluster: Arc<Mutex<MockCluster>>,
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
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("preview.img");
        drop(pool::Pool::create_image(
            &img,
            512 << 20,
            volume::Limits::default(),
        )?);
        let pki = ClusterTestPki::new();
        let ca = pki.ca_pem().as_bytes();
        let tls = dir.path().join("tls");
        let (cert, key) = pki.leaf_bytes(PeerRole::Agent, "preview-agent");
        write_pki_files_atomic(&tls, ca, &cert, &key)?;
        let config = AgentConfig::from_env_with(|k| match k {
            "GAMJA_NODE_ID" => Some("preview-agent".into()),
            "GAMJA_DEVICES" => Some(img.to_str().expect("path").into()),
            "GAMJA_AGENT_BIND" => Some("127.0.0.1:0".into()),
            "GAMJA_METRICS_BIND" => Some("off".into()),
            "GAMJA_TLS_DIR" => Some(tls.to_str().expect("path").into()),
            _ => None,
        })?;
        // Keep the in-process agent and readonly authz gateways on one frozen clock
        // (+120s within the 300s SigV4 skew window) so 1s stack-mutation deadlines
        // never flake under CI CPU contention and 30s stack leases stay valid against
        // id-vault's wall clock for the duration of multi-step tests.
        let agent_clock = FakeClock::new_ms((now_secs() + 120) * 1000);
        let node = AgentNode::start_with_clock(config, agent_clock.clone())?;
        let peer = |role| -> Result<AgentPool> {
            let (c, k) = pki.leaf_bytes(role, "client");
            AgentPool::direct(
                AgentEndpoint::direct(node.rpc_addr()),
                AgentPoolConfig::mtls(ca, &c, &k)?,
            )
        };
        let vault_pool = peer(PeerRole::IdVault)?;
        let sqs_pool = peer(PeerRole::GatewaySqs)?;
        let table_pool = peer(PeerRole::GatewayTable)?;
        let branch_pool = peer(PeerRole::Console)?;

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
            PlatformTableClient::from_unified(node.table_router().expect("table router"));
        setup_tables.ensure_tables(&[auth_resource_policies_spec(), shield_quarantine_spec()])?;
        let directory = setup_tables.ensure_table(&idp_directory_spec())?;
        auth::scim::ensure_scim_lookup_index_ready(setup_tables.tables().as_ref(), directory)?;
        drop(setup_tables);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);

        let mut auth_cfg = AuthConfig::new(&endpoint)?;
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.authz.security_max_staleness_secs = 3600;
        let authority = Authority::new(platform_tables, auth_cfg).await?;
        let bindings: Vec<OperatorBinding> = namespaces
            .iter()
            .map(|ns| OperatorBinding {
                cluster_uid: CLUSTER_UID.into(),
                namespace: (*ns).into(),
                service_account: OPERATOR_SERVICE_ACCOUNT.into(),
                audience: "gamja-sts".into(),
                account: ACCOUNT.into(),
                role_arn: DEPLOY_ROLE.into(),
            })
            .collect();
        authority
            .replace_admin_issuers(
                vec![WorkloadOidcIssuerConfig {
                    name: "cluster".into(),
                    issuer_url: issuer.clone(),
                    enabled: true,
                    audiences: vec!["gamja-sts".into()],
                    allowed_algorithms: vec!["EdDSA".into()],
                    operator_bindings: bindings,
                    ..Default::default()
                }],
                || async {
                    let mut runtime = contracts::ops::ExternalAuthRuntimeConfig::default();
                    runtime.config.revision = u64::MAX;
                    Ok(runtime)
                },
            )
            .await?;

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

        let root = ActorAuthority::root();
        svc.authority.authz_store().upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: ACCOUNT.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        svc.authority.authz_store().upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: ACCOUNT.into(),
                name: "deploy-all".into(),
                description: None,
                policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["*"],
                        "Resource": "*"
                    }]
                })
                .to_string(),
            },
        )?;
        let trust_subs: Vec<String> = namespaces
            .iter()
            .map(|ns| format!("system:serviceaccount:{ns}:{OPERATOR_SERVICE_ACCOUNT}"))
            .collect();
        svc.authority.authz_store().upsert_role(
            &root,
            UpsertRoleInput {
                namespace: ACCOUNT.into(),
                name: "DeployRole".into(),
                description: None,
                trust_policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {
                            "StringEquals": {
                                "gamja:sub": trust_subs
                            }
                        }
                    }]
                })
                .to_string(),
                attached_policies: vec!["deploy-all".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
        svc.authority.sync_authz_epoch()?;

        let auth_clock_ms = agent_clock.now_ms();
        let new_readonly_auth = || {
            let tables =
                PlatformTableClient::from_unified(node.table_router().expect("table router"));
            let origin = endpoint.clone();
            async move {
                let mut cfg = AuthConfig::new(&origin)?;
                cfg.network.allow_insecure_loopback = true;
                cfg.authz.security_max_staleness_secs = 3600;
                let auth::ReadonlyAuthorityOpen::Ready(auth) = Authority::open_readonly_classified(
                    tables,
                    Box::new(cfg),
                    FakeClock::new_ms(auth_clock_ms),
                )
                .await?
                else {
                    panic!("vault must be initialized")
                };
                auth.sync_authz_epoch()?;
                Ok::<_, model::Error>(auth)
            }
        };
        let new_gateway = |services: &'static [&'static str], stack_pool: AgentPool| {
            let fut = new_readonly_auth();
            async move {
                let auth = fut.await?;
                let mut g = GatewaySigV4Authorizer::new(REGION, services, 300, Some(auth));
                g.stack_pool = Some(stack_pool);
                Ok::<_, model::Error>(g)
            }
        };
        let sqs_gw = new_gateway(&["sqs"], sqs_pool.clone()).await?;
        let ddb_gw = new_gateway(&["dynamodb"], table_pool.clone()).await?;
        let iam_auth = Arc::new(new_readonly_auth().await?);

        let (stop_edge, stop_edge_rx) = watch::channel(false);
        let edge_svc = svc.clone();
        let edge_sqs_gw = sqs_gw.clone();
        let edge_ddb_gw = ddb_gw.clone();
        let edge_iam_auth = iam_auth.clone();
        let edge_branch_pool = branch_pool.clone();
        let edge_table_pool = table_pool.clone();
        let edge_iam_pool = peer(PeerRole::Console)?;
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
                    if let Some(op) = target.as_deref() {
                        if op.starts_with("AmazonSQS.") {
                            let (parts, body) = req.into_parts();
                            let bytes = body.collect().await.expect("body").to_bytes();
                            let sigv4 = SigV4Request {
                                method: parts.method.as_str(),
                                path: parts.uri.path(),
                                query: "",
                                headers: &parts.headers,
                                body: &bytes,
                            };
                            return handle_sqs_http(&sqs_gw, sigv4).await;
                        }
                        if op.starts_with("DynamoDB_20120810.") {
                            let (parts, body) = req.into_parts();
                            let bytes = body.collect().await.expect("body").to_bytes();
                            let sigv4 = SigV4Request {
                                method: parts.method.as_str(),
                                path: parts.uri.path(),
                                query: "",
                                headers: &parts.headers,
                                body: &bytes,
                            };
                            return handle_ddb_http(&ddb_gw, &table_pool, sigv4).await;
                        }
                    }
                    id_vault::http::handle_hyper_request(svc, req, peer.map(|a| a.ip()), None).await
                }
            },
        ));

        let cluster = Arc::new(Mutex::new(MockCluster::new(issuer, signing_key)));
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
        let creds = Arc::new(NamespaceCredentials::new(
            kube_client.clone(),
            HttpClient::new(HttpClientConfig::default())?,
            endpoint.clone(),
            "gamja-sts",
        ));
        let ctx = ControllerContext {
            client: kube_client,
            config: Arc::new(OperatorConfig::from_toml_str(&format!(
                "gamja_endpoint = {endpoint:?}"
            ))?),
            credentials: creds.clone(),
            metrics: Arc::new(OperatorMetrics::new()),
        };

        let static_key = svc
            .authority
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: "cli-admin".into(),
                namespace: Some(ACCOUNT.into()),
                role_arn: Some(DEPLOY_ROLE.into()),
                ..Default::default()
            })
            .await?;
        let cli_provider: Arc<dyn CredentialProvider> = Arc::new(StaticCreds(Credentials {
            access_key_id: static_key.access_key,
            secret_access_key: static_key.secret_access_key,
            session_token: None,
            expires_at: None,
        }));
        let cli_client = Arc::new(
            PublicClient::new(
                &endpoint,
                REGION,
                cli_provider,
                Arc::new(SigV4Signer),
                HttpClient::new(HttpClientConfig::default())?,
            )
            .expect("cli public client"),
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
            .expect("deploy public client"),
        );

        Ok(Self {
            _dir: dir,
            node,
            svc,
            idp,
            branch_pool,
            table_pool,
            sqs_pool,
            cluster,
            ctx,
            endpoint,
            cli_client,
            deploy_client,
            stop_edge,
            edge_task,
            k8s_task,
        })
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
        self.node.shutdown()
    }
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
        sync_deadline_ms: model::time::now_ms() + 3_600_000,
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
    req: SigV4Request<'_>,
) -> Response<Full<Bytes>> {
    let body: Value = serde_json::from_slice(req.body).expect("sqs json");
    let url = body["QueueUrl"].as_str().unwrap_or_default();
    let parsed = contracts::sqs::parse_queue_url_parts(url, "root").ok();
    let Some(name) = body["QueueName"].as_str().or_else(|| {
        parsed
            .as_ref()
            .filter(|(ns, _)| ns == ACCOUNT)
            .map(|(_, n)| n.as_str())
    }) else {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Full::new(Bytes::new()))
            .expect("403");
    };
    let op = req.headers[headers::amz::TARGET].to_str().expect("target");
    let arn = Arn::sqs_queue(REGION, ACCOUNT, name).to_gamja_arn();
    let (action, effect) = match op {
        "AmazonSQS.CreateQueue" => (
            sqs_actions::CREATE_QUEUE,
            Some(Effect::CreateQueue {
                attributes: serde_json::from_value(body["Attributes"].clone()).unwrap_or_default(),
                tags: Default::default(),
            }),
        ),
        "AmazonSQS.GetQueueUrl" => (sqs_actions::GET_QUEUE_URL, None),
        "AmazonSQS.GetQueueAttributes" => (
            sqs_actions::GET_QUEUE_ATTRIBUTES,
            req.headers
                .contains_key(headers::STACK_MUTATION)
                .then_some(Effect::Recover),
        ),
        "AmazonSQS.SetQueueAttributes" => (
            sqs_actions::SET_QUEUE_ATTRIBUTES,
            Some(Effect::SetQueueAttributes(
                serde_json::from_value(body["Attributes"].clone()).unwrap_or_default(),
            )),
        ),
        "AmazonSQS.DeleteQueue" => (sqs_actions::DELETE_QUEUE, Some(Effect::Delete)),
        _ => {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::new()))
                .expect("400");
        }
    };
    if let Some(effect) = effect {
        let remaining = 1000 - model::time::now_ms() % 1000;
        if remaining < 350 {
            tokio::time::sleep(Duration::from_millis(remaining)).await;
        }
        return match gateway
            .publish_stack(req, auth::authz::AuthzRequest::new(action, &arn), effect)
            .await
        {
            Ok(bytes) => Response::new(Full::new(Bytes::from(bytes))),
            Err(model::Error::Unauthorized) => Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Full::new(Bytes::new()))
                .expect("403"),
            Err(e) => panic!("sqs publish error: {e}"),
        };
    }
    if gateway
        .verify_and_authorize_with_freshness(
            req,
            QuarantineMode::AlwaysBlock,
            now_secs(),
            SigV4AuthzInput {
                action: action.into(),
                resource_arn: arn,
                ..Default::default()
            },
            auth::VerificationFreshness::LiveControlPlane,
        )
        .await
        .is_err()
    {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Full::new(Bytes::new()))
            .expect("403");
    }
    let sqs = gateway
        .stack_pool
        .as_ref()
        .expect("pool")
        .sqs_client()
        .expect("sqs");
    if action == sqs_actions::GET_QUEUE_URL {
        match sqs
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: name.into(),
                ..Default::default()
            })
            .await
        {
            Ok(r) => Response::new(Full::new(Bytes::from(
                json!({"QueueUrl": r.queue_url}).to_string(),
            ))),
            Err(_) => Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from_static(
                    br#"{"__type":"QueueDoesNotExist"}"#,
                )))
                .expect("400"),
        }
    } else {
        let r = sqs
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: url.into(),
                attribute_names: vec!["All".into()],
            })
            .await
            .expect("queue attrs");
        Response::new(Full::new(Bytes::from(
            json!({"Attributes": r.attributes, "GamjaRevision": r.revision, "GamjaGeneration": r.generation}).to_string(),
        )))
    }
}

async fn handle_ddb_http(
    gateway: &GatewaySigV4Authorizer,
    table_pool: &AgentPool,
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
                    ownership: TableOwnership::User,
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
                    created_at_ms: model::time::now_ms(),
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
    let h = PreviewHarness::start(&["shop", "preview-42"]).await?;
    deploy_main_stack(&h).await?;
    let (main_digest_before, main_snapshot_before) = snapshot_main(&h).await?;

    let t0_ms = now_secs() * 1000;
    let clock = FakeClock::new_ms(t0_ms);
    let controller = PreviewController::new(CLUSTER_UID).with_clock(clock.clone());

    let created_ts = k8s_openapi::jiff::Timestamp::from_millisecond(t0_ms as i64)
        .expect("ts")
        .to_string();
    h.cluster.lock().previews.insert(
        ("preview-42".into(), "pr-42".into()),
        json!({
            "apiVersion": "stack.gamja.io/v1alpha1",
            "kind": "GamjaPreview",
            "metadata": {
                "uid": "preview-42-uid",
                "resourceVersion": "1",
                "name": "pr-42",
                "namespace": "preview-42",
                "generation": 1,
                "creationTimestamp": created_ts
            },
            "spec": {
                "stack": base_stack_spec_json(false),
                "appServiceAccount": "preview-app",
                "ttl": "24h"
            }
        }),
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
    let tc = h.table_pool.table_client()?;
    let schema = tc.get_table_schema_by_name(&TableName::parse("orders")?)?;
    let btc = h.table_pool.branch_table_client()?;
    let mut preview_item = BTreeMap::new();
    preview_item.insert("pk".into(), AttributeValue::S("preview-only".into()));
    preview_item.insert("v".into(), AttributeValue::S("from-pr-42".into()));
    let put_req = PutItemReq {
        table_id: schema.id,
        item: preview_item,
        condition: None,
        return_values: ReturnValues::None,
    };
    match btc.call(BranchTableRpcReqRef::PutItem {
        req: &put_req,
        ctx: &branch_ctx,
    })? {
        BranchTableRpcResp::PutItem(_) => {}
        other => panic!("unexpected branch put response: {other:?}"),
    }
    for (pk, expected_v) in [("main-item", "baseline"), ("preview-only", "from-pr-42")] {
        let get_req = GetItemReq {
            table_id: schema.id,
            key: table_key_s(pk),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        };
        let got = match btc.call(BranchTableRpcReqRef::GetItem {
            req: &get_req,
            ctx: &branch_ctx,
        })? {
            BranchTableRpcResp::GetItem(resp) => resp.item.expect("item visible on branch"),
            other => panic!("unexpected branch get response: {other:?}"),
        };
        assert_eq!(got["v"], AttributeValue::S(expected_v.into()));
    }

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
    {
        let mut c = h.cluster.lock();
        let cr = c
            .previews
            .get_mut(&("preview-42".into(), "pr-42".into()))
            .expect("cr");
        cr["metadata"]["deletionTimestamp"] = json!("2026-12-17T06:00:00Z");
    }
    controller
        .reconcile(&h.ctx, "preview-42", "pr-42")
        .await
        .expect("delete preview");
    controller
        .reconcile(&h.ctx, "preview-42", "pr-42")
        .await
        .expect("idempotent delete");

    {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-42".into(), "pr-42".into())];
        assert_eq!(cr["metadata"]["finalizers"], json!([]));
        assert!(
            !c.configmaps
                .contains_key(&("preview-42".into(), "pr-42-gamja".into()))
        );
        assert!(
            !c.secrets
                .contains_key(&("preview-42".into(), "pr-42-gamja".into()))
        );
    }
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-42".into(),
                ..Default::default()
            })
            .await
            .is_err()
    );
    assert!(
        h.svc
            .authority
            .authz_store()
            .get_role(ACCOUNT, "app--pr-42")?
            .is_none()
    );
    assert!(matches!(
        h.branch_pool
            .branch_client()?
            .get(&stack_auth_ctx(), &stack_branch_name("shop", &branch)),
        Err(StackBranchError::StackNotFound(_))
    ));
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
    let h = PreviewHarness::start(&["shop", "preview-bad"]).await?;
    deploy_main_stack(&h).await?;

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
    h.cluster.lock().previews.insert(
        ("preview-bad".into(), "pr-bad".into()),
        json!({
            "apiVersion": "stack.gamja.io/v1alpha1",
            "kind": "GamjaPreview",
            "metadata": {
                "uid": "preview-bad-uid",
                "resourceVersion": "1",
                "name": "pr-bad",
                "namespace": "preview-bad",
                "generation": 1
            },
            "spec": {
                "stack": bad_spec,
                "appServiceAccount": "preview-app"
            }
        }),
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

    let bad_branch = BranchName::parse("pr-bad").expect("branch");
    assert!(matches!(
        h.branch_pool
            .branch_client()?
            .get(&stack_auth_ctx(), &stack_branch_name("shop", &bad_branch)),
        Err(StackBranchError::StackNotFound(_))
    ));
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-bad".into(),
                ..Default::default()
            })
            .await
            .is_err()
    );

    h.shutdown().await
}

#[tokio::test]
async fn preview_ttl_expiry_destroys_resources_keeps_cr_and_ttl_raise_redeploys() -> Result<()> {
    let h = PreviewHarness::start(&["shop", "preview-ttl"]).await?;
    deploy_main_stack(&h).await?;
    let (main_digest_before, _) = snapshot_main(&h).await?;

    let t0_ms = now_secs() * 1000;
    let clock = FakeClock::new_ms(t0_ms);
    let controller = PreviewController::new(CLUSTER_UID).with_clock(clock.clone());
    let created_ts = k8s_openapi::jiff::Timestamp::from_millisecond(t0_ms as i64)
        .expect("ts")
        .to_string();

    h.cluster.lock().previews.insert(
        ("preview-ttl".into(), "pr-ttl".into()),
        json!({
            "apiVersion": "stack.gamja.io/v1alpha1",
            "kind": "GamjaPreview",
            "metadata": {
                "uid": "preview-ttl-uid",
                "resourceVersion": "1",
                "name": "pr-ttl",
                "namespace": "preview-ttl",
                "generation": 1,
                "creationTimestamp": created_ts
            },
            "spec": {
                "stack": base_stack_spec_json(false),
                "appServiceAccount": "preview-app",
                "ttl": "1h"
            }
        }),
    );

    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("initial preview deploy");
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-ttl".into(),
                ..Default::default()
            })
            .await
            .is_ok()
    );

    // Advance past 1h TTL -> resources & stack branch & outputs destroyed, status is Expired, CR remains!
    clock.advance_secs(3660);
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("expire preview");
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("idempotent expired reconcile");

    {
        let c = h.cluster.lock();
        let cr = c
            .previews
            .get(&("preview-ttl".into(), "pr-ttl".into()))
            .expect("CR must remain after TTL expiry");
        let conds = cr["status"]["conditions"].as_array().expect("conditions");
        assert_eq!(conds[0]["type"], "Ready");
        assert_eq!(conds[0]["status"], "False");
        assert_eq!(conds[0]["reason"], "Expired");
        assert_eq!(conds[2]["type"], "Degraded");
        assert_eq!(conds[2]["status"], "False");
        assert_eq!(cr["status"]["expired"], true);
        assert!(
            !c.configmaps
                .contains_key(&("preview-ttl".into(), "pr-ttl-gamja".into()))
        );
    }
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-ttl".into(),
                ..Default::default()
            })
            .await
            .is_err()
    );
    let ttl_branch = BranchName::parse("pr-ttl").expect("branch");
    assert!(matches!(
        h.branch_pool
            .branch_client()?
            .get(&stack_auth_ctx(), &stack_branch_name("shop", &ttl_branch)),
        Err(StackBranchError::StackNotFound(_))
    ));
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
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-ttl".into(),
                ..Default::default()
            })
            .await
            .is_ok()
    );

    h.shutdown().await
}

#[tokio::test]
async fn preview_orphan_sweep_enforces_grace_and_refuses_main_foreign_cluster_and_cli() -> Result<()>
{
    let h = PreviewHarness::start(&["shop", "preview-orphan"]).await?;
    deploy_main_stack(&h).await?;
    let (main_digest_before, _) = snapshot_main(&h).await?;

    let t0_ms = now_secs() * 1000;
    let clock = FakeClock::new_ms(t0_ms);
    let controller = PreviewController::new(CLUSTER_UID)
        .with_clock(clock.clone())
        .with_sweep_config(Duration::from_secs(600), Duration::from_secs(3600));

    h.cluster.lock().previews.insert(
        ("preview-orphan".into(), "pr-orphan".into()),
        json!({
            "apiVersion": "stack.gamja.io/v1alpha1",
            "kind": "GamjaPreview",
            "metadata": {
                "uid": "preview-orphan-uid",
                "resourceVersion": "1",
                "name": "pr-orphan",
                "namespace": "preview-orphan",
                "generation": 1
            },
            "spec": {
                "stack": base_stack_spec_json(false),
                "appServiceAccount": "preview-app"
            }
        }),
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
    controller.register_sweep_scope(
        "shop",
        SweepScope {
            account: ACCOUNT.into(),
            namespace: "shop".into(),
            role_arn: DEPLOY_ROLE.into(),
        },
    );

    // First sweep at T0: records missing, does NOT destroy before 1h grace.
    assert_eq!(controller.sweep_once(&h.ctx).await, 0);
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-orphan".into(),
                ..Default::default()
            })
            .await
            .is_ok()
    );

    // Inside 1h grace (59m elapsed): must NOT destroy yet!
    clock.advance_secs(59 * 60);
    assert_eq!(controller.sweep_once(&h.ctx).await, 0);
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-orphan".into(),
                ..Default::default()
            })
            .await
            .is_ok()
    );

    // Past 1h grace (61m elapsed): orphan sweep destroys ONLY `pr-orphan`!
    clock.advance_secs(2 * 60);
    assert_eq!(controller.sweep_once(&h.ctx).await, 1);

    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-orphan".into(),
                ..Default::default()
            })
            .await
            .is_err()
    );
    let orphan_branch = BranchName::parse("pr-orphan").expect("branch");
    assert!(matches!(
        h.branch_pool.branch_client()?.get(
            &stack_auth_ctx(),
            &stack_branch_name("shop", &orphan_branch)
        ),
        Err(StackBranchError::StackNotFound(_))
    ));

    // ALL THREE REFUSALS VERIFIED:
    let (main_digest_after, _) = snapshot_main(&h).await?;
    assert_eq!(main_digest_after, main_digest_before);

    let registry = StackRegistryClient::public(h.cli_client.clone(), vec![]);
    let (foreign_summary, foreign_record, _) = registry
        .get(&StackTarget::new(ACCOUNT, "shop", "branch/pr-foreign"))
        .await
        .expect("foreign branch");
    assert_eq!(
        foreign_summary.manager.as_deref(),
        Some("operator:cluster-b/preview-foreign/pr-foreign")
    );
    assert!(!foreign_record.inventory().is_empty());

    let (cli_summary, cli_record, _) = registry
        .get(&StackTarget::new(ACCOUNT, "shop", "branch/pr-cli"))
        .await
        .expect("cli branch");
    assert_eq!(cli_summary.manager.as_deref(), Some("cli"));
    assert!(!cli_record.inventory().is_empty());

    destroy_branch(
        &deploy_client_a,
        ACCOUNT,
        "shop",
        &foreign_branch,
        "operator:cluster-b/preview-foreign/pr-foreign",
    )
    .await
    .expect("cleanup foreign");
    destroy_branch(&cli_deploy_client, ACCOUNT, "shop", &cli_branch, "cli")
        .await
        .expect("cleanup cli");

    h.shutdown().await
}

#[tokio::test]
async fn preview_shared_shard_deploy_and_cleanup_with_active_branched_user_table() -> Result<()> {
    let h = PreviewHarness::start(&["shop", "preview-peer", "preview-fin", "preview-ttl"]).await?;
    assert_eq!(
        h.node
            .table_router()
            .expect("table router")
            .all_shard_engines()?
            .len(),
        1,
        "shared-shard test requires branched user tables and platform tables on the same shard"
    );
    deploy_main_stack(&h).await?;
    let (main_digest_before, main_snapshot_before) = snapshot_main(&h).await?;

    let t0_ms = now_secs() * 1000;
    let clock = FakeClock::new_ms(t0_ms);
    let controller = PreviewController::new(CLUSTER_UID).with_clock(clock.clone());
    let created_ts = k8s_openapi::jiff::Timestamp::from_millisecond(t0_ms as i64)
        .expect("ts")
        .to_string();

    let insert_preview = |ns: &str, name: &str, uid: &str, ttl: &str| {
        h.cluster.lock().previews.insert(
            (ns.into(), name.into()),
            json!({
                "apiVersion": "stack.gamja.io/v1alpha1",
                "kind": "GamjaPreview",
                "metadata": {
                    "uid": uid,
                    "resourceVersion": "1",
                    "name": name,
                    "namespace": ns,
                    "generation": 1,
                    "creationTimestamp": created_ts
                },
                "spec": {
                    "stack": base_stack_spec_json(false),
                    "appServiceAccount": "preview-app",
                    "ttl": ttl
                }
            }),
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
    let tc = h.table_pool.table_client()?;
    let orders_schema = tc.get_table_schema_by_name(&TableName::parse("orders")?)?;
    let btc = h.table_pool.branch_table_client()?;
    let mut peer_item = BTreeMap::new();
    peer_item.insert("pk".into(), AttributeValue::S("peer-only".into()));
    peer_item.insert(
        "v".into(),
        AttributeValue::S("alive-on-shared-shard".into()),
    );
    let peer_put = PutItemReq {
        table_id: orders_schema.id,
        item: peer_item,
        condition: None,
        return_values: ReturnValues::None,
    };
    assert!(matches!(
        btc.call(BranchTableRpcReqRef::PutItem {
            req: &peer_put,
            ctx: &peer_branch_ctx,
        })?,
        BranchTableRpcResp::PutItem(_)
    ));

    // 2. Preview deploy + finalizer cleanup while `pr-peer`'s branched user table shares shard 0.
    insert_preview("preview-fin", "pr-fin", "preview-fin-uid", "24h");
    controller
        .reconcile(&h.ctx, "preview-fin", "pr-fin")
        .await
        .expect("deploy pr-fin on shared shard");
    {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-fin".into(), "pr-fin".into())];
        assert_eq!(cr["status"]["conditions"][0]["type"], "Ready");
        assert_eq!(cr["status"]["conditions"][0]["status"], "True");
        assert!(
            c.configmaps
                .contains_key(&("preview-fin".into(), "pr-fin-gamja".into()))
        );
    }
    {
        let mut c = h.cluster.lock();
        let cr = c
            .previews
            .get_mut(&("preview-fin".into(), "pr-fin".into()))
            .expect("pr-fin cr");
        cr["metadata"]["deletionTimestamp"] = json!("2026-12-17T06:00:00Z");
    }
    controller
        .reconcile(&h.ctx, "preview-fin", "pr-fin")
        .await
        .expect("finalizer cleanup on shared shard");
    controller
        .reconcile(&h.ctx, "preview-fin", "pr-fin")
        .await
        .expect("idempotent finalizer cleanup on shared shard");
    {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-fin".into(), "pr-fin".into())];
        assert_eq!(cr["metadata"]["finalizers"], json!([]));
        assert!(
            !c.configmaps
                .contains_key(&("preview-fin".into(), "pr-fin-gamja".into()))
        );
    }
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-fin".into(),
                ..Default::default()
            })
            .await
            .is_err()
    );
    let fin_branch = BranchName::parse("pr-fin").expect("branch");
    assert!(matches!(
        h.branch_pool
            .branch_client()?
            .get(&stack_auth_ctx(), &stack_branch_name("shop", &fin_branch)),
        Err(StackBranchError::StackNotFound(_))
    ));

    // 3. Preview deploy + TTL expiry cleanup while `pr-peer`'s branched user table still shares shard 0.
    insert_preview("preview-ttl", "pr-ttl", "preview-ttl-shared-uid", "1h");
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("deploy pr-ttl on shared shard");
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-ttl".into(),
                ..Default::default()
            })
            .await
            .is_ok()
    );
    clock.advance_secs(3660);
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("TTL expiry cleanup on shared shard");
    controller
        .reconcile(&h.ctx, "preview-ttl", "pr-ttl")
        .await
        .expect("idempotent TTL expiry cleanup on shared shard");
    {
        let c = h.cluster.lock();
        let cr = &c.previews[&("preview-ttl".into(), "pr-ttl".into())];
        assert_eq!(cr["status"]["conditions"][0]["type"], "Ready");
        assert_eq!(cr["status"]["conditions"][0]["status"], "False");
        assert_eq!(cr["status"]["conditions"][0]["reason"], "Expired");
        assert_eq!(cr["status"]["expired"], true);
        assert!(
            !c.configmaps
                .contains_key(&("preview-ttl".into(), "pr-ttl-gamja".into()))
        );
    }
    assert!(
        h.sqs_pool
            .sqs_client()?
            .get_queue_url(&GetQueueUrlReq {
                namespace: ACCOUNT.into(),
                queue_name: "work--pr-ttl".into(),
                ..Default::default()
            })
            .await
            .is_err()
    );
    let ttl_branch = BranchName::parse("pr-ttl").expect("branch");
    assert!(matches!(
        h.branch_pool
            .branch_client()?
            .get(&stack_auth_ctx(), &stack_branch_name("shop", &ttl_branch)),
        Err(StackBranchError::StackNotFound(_))
    ));

    // 4. Both the independent branched user table (`pr-peer`) and `main` remain intact.
    for (pk, expected_v) in [
        ("main-item", "baseline"),
        ("peer-only", "alive-on-shared-shard"),
    ] {
        let get_req = GetItemReq {
            table_id: orders_schema.id,
            key: table_key_s(pk),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        };
        let got = match btc.call(BranchTableRpcReqRef::GetItem {
            req: &get_req,
            ctx: &peer_branch_ctx,
        })? {
            BranchTableRpcResp::GetItem(resp) => resp.item.expect("peer branch item intact"),
            other => panic!("unexpected branch get response: {other:?}"),
        };
        assert_eq!(got["v"], AttributeValue::S(expected_v.into()));
    }
    let (main_digest_after, main_snapshot_after) = snapshot_main(&h).await?;
    assert_eq!(main_snapshot_after, main_snapshot_before);
    assert_eq!(main_digest_after, main_digest_before);

    // 5. Clean up `pr-peer` cleanly as well.
    {
        let mut c = h.cluster.lock();
        let cr = c
            .previews
            .get_mut(&("preview-peer".into(), "pr-peer".into()))
            .expect("pr-peer cr");
        cr["metadata"]["deletionTimestamp"] = json!("2026-12-17T08:00:00Z");
    }
    controller
        .reconcile(&h.ctx, "preview-peer", "pr-peer")
        .await
        .expect("cleanup peer preview");

    h.shutdown().await
}
