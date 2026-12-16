//! Real-service Console stateful E2E suites executing against production `gamja-controller`,
//! `gamja-agent`, `gamja-console-admin`, and `gamja-console-user` (layer 6).
//!
//! Replaces the deleted Console `InMemory*Backend` test doubles while preserving all
//! persistence, ownership, denial, CAS, and failure assertions with isolated namespaces,
//! deterministic cleanup, and zero timing sleeps.

use crate::cluster::{prepare, sign_and_write_leaf};
use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{
    auto_rag::{
        CreateAutoRagPolicyReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp, PolicyMutation},
    },
    branch::{AsOfPoint, BranchId, BranchScope, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind as ContainerKind},
    controller::{AgentRecord, PeerRole},
    embedding::{EmbeddingProviderSpec, ProviderRequest},
    security_shield::ShieldStatusReply,
    table::{
        AttributeValue, Item, KeyScalar, PutItemReq, ReturnValues, TableKey, TableSpec,
        platform_specs::console_owners_spec,
    },
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use gamja_agent::{AgentNode, test_support::replicated_pair::k4_agent_cfg};
use gamja_console::{
    ConsoleAdminNode, ConsoleConfig, ConsoleUserNode,
    config::{AuthSettings, BootstrapSettings},
};
use gamja_controller::{ControllerNode, store::ControllerCommand};
use gateway_kit::http::test_support::cluster_peer_http_client;
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use model::{Error, Result, time::now_secs};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinHandle};
use transport::{
    ControllerClient, ControllerHandler, ControllerHttpRequest, ControllerHttpResponse as Chr,
    DirectPeerPool, MultiplexServices, ServerConfig, ServerHandle,
    http_client::{HttpClient, HttpRequest, HttpResponse, Method},
    start_controller_tls,
};

pub type AuthUpsertHook = Arc<
    dyn Fn(
            ControllerHttpRequest,
            HttpClient,
            String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Chr> + Send>>
        + Send
        + Sync,
>;

/// Isolated real `ControllerNode` + `AgentNode` cluster with mTLS peer helpers.
pub struct ConsoleCluster {
    pub dir: tempfile::TempDir,
    pub controller: ControllerNode,
    pub agent: AgentNode,
    pub ca: CaAuthority,
    pub ctrl_seed: String,
    pub edge_client: HttpClient,
    serial: AtomicU64,
}

impl ConsoleCluster {
    pub fn start(cluster_id: &str, id_byte: u8) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (ctrl_cfg, ca, ctrl_seed) = prepare(&dir, cluster_id, "ctrl-1", id_byte)?;
        let controller = ControllerNode::start(ctrl_cfg)?;

        let agent_pki = dir.path().join("agent-pki");
        sign_and_write_leaf(&ca, &agent_pki, 200, PeerRole::Agent, "agent-1")?;
        let mut cfg = k4_agent_cfg(
            "agent-1",
            "rack-a",
            &dir.path().join("agent-data"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        cfg.security.tls_dir = None;
        cfg.cluster = Some(
            toml::from_str(&format!(
                "controller_seeds=[{ctrl_seed:?}]\npki_dir={agent_pki:?}"
            ))
            .unwrap(),
        );
        let agent = AgentNode::start(cfg)?;
        for shard in agent.microstore_router().shards().iter() {
            shard.runtime().read_fence()?;
        }
        // Ensure agent heartbeat record is registered in Controller Raft before consoles connect.
        let status = contracts::agent::AgentAdmin::status(&agent.agent_admin())?;
        let record = AgentRecord {
            replica_id: status.replica_id,
            pool_id: status.pool_id.clone(),
            node_id: status.node_id.clone(),
            rack: status.rack.clone(),
            rpc_addr: agent.rpc_addr().to_string(),
            metrics_addr: None,
            role: status.role,
            node_state: status.node_state,
            last_heartbeat_ms: model::time::now_ms(),
            last_status: Some(status),
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        };
        controller
            .consensus()
            .propose(ControllerCommand::UpsertAgent {
                record: Box::new(record),
            })?
            .into_result()?;

        let (edge_cert, edge_key) = Self::sign_leaf_bytes(&ca, 201, PeerRole::Edge, "edge-e2e")?;
        let edge_client = cluster_peer_http_client(&edge_cert, &edge_key, ca.cert_pem().as_bytes());
        Ok(Self {
            dir,
            controller,
            agent,
            ca,
            ctrl_seed,
            edge_client,
            serial: AtomicU64::new(300),
        })
    }

    pub fn next_serial(&self) -> u64 {
        self.serial.fetch_add(1, Ordering::Relaxed)
    }

    pub fn sign_leaf_bytes(
        ca: &CaAuthority,
        serial: u64,
        role: PeerRole,
        node_id: &str,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let dns = vec!["localhost".to_owned()];
        let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let leaf = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now_secs(),
        })?;
        Ok((leaf.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    }

    pub fn issue_pki_dir(&self, role: PeerRole, node_id: &str) -> Result<PathBuf> {
        let serial = self.next_serial();
        let pki_dir = self.dir.path().join(format!("pki-{node_id}-{serial}"));
        sign_and_write_leaf(&self.ca, &pki_dir, serial, role, node_id)?;
        Ok(pki_dir)
    }

    pub fn controller_client(&self, role: PeerRole, node_id: &str) -> Result<ControllerClient> {
        let (cert, key) = Self::sign_leaf_bytes(&self.ca, self.next_serial(), role, node_id)?;
        ControllerClient::connect_mtls(
            vec![self.ctrl_seed.clone()],
            self.ca.cert_pem().as_bytes(),
            &cert,
            &key,
        )
    }

    pub fn direct_peer_pool(&self, role: PeerRole, node_id: &str) -> Result<DirectPeerPool> {
        let (cert, key) = Self::sign_leaf_bytes(&self.ca, self.next_serial(), role, node_id)?;
        DirectPeerPool::new_mtls(self.ca.cert_pem().as_bytes(), &cert, &key)
    }

    pub async fn start_admin(
        &self,
        node_id: &str,
        password: &str,
        seed_override: Option<String>,
        configure: impl FnOnce(&mut ConsoleConfig),
    ) -> Result<(ConsoleAdminNode, String)> {
        let pki_dir = self.issue_pki_dir(PeerRole::Console, node_id)?;
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let origin = format!("https://{}", listener.local_addr()?);
        let mut cfg = ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bootstrap: Some(BootstrapSettings {
                    controller_seeds: vec![seed_override.unwrap_or_else(|| self.ctrl_seed.clone())],
                    pki_dir: Some(pki_dir),
                    node_id: Some(node_id.into()),
                    ..Default::default()
                }),
                ..gateway_kit::BaseConfig::with_bind(listener.local_addr()?)
            },
            public_origin: origin.clone(),
            allow_insecure_loopback: true,
            auth: AuthSettings {
                bootstrap_admin_password: Some(password.into()),
                ..Default::default()
            },
            ..Default::default()
        };
        configure(&mut cfg);
        let node = ConsoleAdminNode::start_with_listener(cfg, listener).await?;
        Ok((node, origin))
    }

    pub async fn start_user(
        &self,
        node_id: &str,
        origin: &str,
        password: &str,
        configure: impl FnOnce(&mut ConsoleConfig),
    ) -> Result<ConsoleUserNode> {
        let pki_dir = self.issue_pki_dir(PeerRole::Console, node_id)?;
        let mut cfg = ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bootstrap: Some(BootstrapSettings {
                    controller_seeds: vec![self.ctrl_seed.clone()],
                    pki_dir: Some(pki_dir),
                    node_id: Some(node_id.into()),
                    ..Default::default()
                }),
                ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            },
            public_origin: origin.to_owned(),
            allow_insecure_loopback: true,
            auth: AuthSettings {
                bootstrap_admin_password: Some(password.into()),
                ..Default::default()
            },
            ..Default::default()
        };
        configure(&mut cfg);
        ConsoleUserNode::start(cfg).await
    }

    pub fn create_owned_bucket(
        &self,
        authority: &auth::Authority,
        name: &str,
        account: &str,
    ) -> Result<contracts::containers::Container> {
        let (cert, key) =
            Self::sign_leaf_bytes(&self.ca, self.next_serial(), PeerRole::Console, "cat-seed")?;
        let catalog = transport::CatalogClient::with_tls(
            transport::ClientConfig::mtls(self.agent.rpc_addr()),
            self.ca.cert_pem().as_bytes(),
            &cert,
            &key,
        )?;
        let reserved = authority
            .authz_store()
            .reserve_bucket_owner(name, account, None)?;
        let bucket = catalog.create(Create {
            kind: ContainerKind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: reserved.creation_token.clone(),
        })?;
        authority.authz_store().activate_bucket_owner(
            &bucket.name,
            reserved.generation,
            &bucket.bucket_instance().id(),
            reserved.creation_token.as_deref().unwrap(),
        )?;
        Ok(bucket)
    }

    pub fn create_user_table(&self, name: &str) -> Result<contracts::table::TableSchema> {
        let ctrl = self.controller_client(PeerRole::Console, "tbl-seed")?;
        let spec: TableSpec = serde_json::from_value(json!({
            "name": name,
            "key_schema": {
                "partition_key": { "name": "pk", "kind": "String" },
                "sort_key": null
            },
            "lsis": [],
            "gsis": [],
            "vector_indexes": [],
            "sparse_indexes": [],
            "payload_indexes": [],
            "multi_vector_indexes": [],
            "ttl": null,
            "throughput": { "read_capacity_units": 0, "write_capacity_units": 0 },
            "created_at_ms": model::time::now_ms()
        }))
        .unwrap();
        let schema = ctrl
            .create_table(&transport::CreateTableRequest {
                spec,
                initial_partitions: 1,
            })?
            .schema;
        // Materialize table placement on the live AgentNode synchronously so subsequent
        // table-scoped branch operations resolve deterministically to the same shard.
        let pool = self.direct_peer_pool(PeerRole::Console, "tbl-warm")?;
        let tcli = pool.table_client(self.agent.rpc_addr(), Duration::from_secs(10))?;
        let _ = contracts::table::PartitionDirectoryPort::get_table_schema_by_name(
            &tcli,
            &contracts::table::TableName::parse(name)?,
        )?;
        Ok(schema)
    }

    pub fn create_embedding_provider(
        &self,
        account: &str,
        spec: EmbeddingProviderSpec,
    ) -> Result<()> {
        let pool = self.direct_peer_pool(PeerRole::Console, "rag-prov-seed")?;
        let client = pool.autorag_client(self.agent.rpc_addr(), Duration::from_secs(10))?;
        let _ = client.call(&AutoRagRpcReq::Provider {
            account: account.into(),
            request: ProviderRequest::CreateEmbeddingProvider(spec),
        })?;
        Ok(())
    }

    /// Start a real mTLS forwarding proxy in front of `self.controller` with an optional
    /// interceptor for `/v1/ctrl/ops/auth/upsert` (for deterministic lost-reply / concurrent-write tests).
    pub fn start_controller_proxy(
        &self,
        on_auth_upsert: AuthUpsertHook,
    ) -> Result<(ServerHandle, String)> {
        let (srv_cert, srv_key) = Self::sign_leaf_bytes(
            &self.ca,
            self.next_serial(),
            PeerRole::Controller,
            "ctrl-proxy",
        )?;
        let (cli_cert, cli_key) = Self::sign_leaf_bytes(
            &self.ca,
            self.next_serial(),
            PeerRole::Console,
            "ctrl-proxy-client",
        )?;
        let upstream_http =
            cluster_peer_http_client(&cli_cert, &cli_key, self.ca.cert_pem().as_bytes());
        let upstream_seed = self.ctrl_seed.clone();
        let handler: Arc<ControllerHandler> = Arc::new(move |req| {
            let http = upstream_http.clone();
            let seed = upstream_seed.clone();
            let hook = Arc::clone(&on_auth_upsert);
            Box::pin(async move {
                if req.path == "/v1/ctrl/ops/auth/upsert" {
                    return hook(req, http, seed).await;
                }
                forward_controller_req(&http, &seed, &req).await
            })
        });
        let srv = start_controller_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            MultiplexServices::default().with_controller_api(handler),
            &srv_cert,
            &srv_key,
            self.ca.cert_pem().as_bytes(),
        )?;
        let seed = format!("https://{}", srv.address());
        Ok((srv, seed))
    }

    pub async fn shutdown(self) {
        let Self {
            dir,
            controller,
            agent,
            ..
        } = self;
        tokio::task::spawn_blocking(move || {
            let _ = agent.shutdown();
            drop(controller);
            drop(dir);
        })
        .await
        .expect("cluster teardown");
    }
}

pub async fn forward_controller_req(
    http: &HttpClient,
    seed: &str,
    req: &ControllerHttpRequest,
) -> Chr {
    let url = format!("{seed}{}", req.path);
    let mut out = HttpRequest::post(url).body(req.body.clone());
    if !req.body.is_empty() {
        out = out.header("content-type", &req.content_type).unwrap();
    }
    match http.send(out).await {
        Ok(resp) => {
            let status = resp.status.as_u16();
            let is_bin = resp
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.contains("+bin") || ct.contains("octet-stream"));
            let body = resp.body.to_vec();
            if is_bin {
                Chr::binary(status, body)
            } else {
                Chr::json(status, body)
            }
        }
        Err(err) => Chr::json(
            502,
            transport::http_json::encode_status_error_body(502, &err.to_string()),
        ),
    }
}

/// Authenticated Console HTTP session targeting either `ConsoleAdminNode` or `ConsoleUserNode`.
pub struct ConsoleSession {
    client: HttpClient,
    target_base: String,
    origin: String,
    cookie: Option<String>,
    csrf: Option<String>,
    access_key_id: Option<String>,
    session_token: Option<String>,
}

impl ConsoleSession {
    pub fn from_sts(
        client: HttpClient,
        target_addr: SocketAddr,
        origin: &str,
        access_key_id: String,
        session_token: String,
    ) -> Self {
        Self {
            client,
            target_base: format!("https://{target_addr}"),
            origin: origin.to_owned(),
            cookie: None,
            csrf: None,
            access_key_id: Some(access_key_id),
            session_token: Some(session_token),
        }
    }

    pub async fn login_local(
        client: HttpClient,
        admin_addr: SocketAddr,
        origin: &str,
        password: &str,
    ) -> Result<Self> {
        let req = HttpRequest::post(format!("https://{admin_addr}/auth/local/login"))
            .header("origin", origin)
            .map_err(Error::backend)?
            .header("x-forwarded-proto", "https")
            .map_err(Error::backend)?
            .header("content-type", "application/json")
            .map_err(Error::backend)?
            .body(
                json!({"username": "admin", "password": password})
                    .to_string()
                    .into_bytes(),
            );
        let resp = client.send(req).await.map_err(Error::backend)?;
        assert_eq!(resp.status, 200, "local login failed: {:?}", resp.text());
        let body: Value = resp.json().map_err(Error::backend)?;
        let cookie = resp
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                v.split(';')
                    .next()
                    .filter(|s| s.starts_with("gamja_session="))
            })
            .expect("gamja_session cookie")
            .to_owned();
        Ok(Self {
            client,
            target_base: format!("https://{admin_addr}"),
            origin: origin.to_owned(),
            cookie: Some(cookie),
            csrf: Some(body["csrf_token"].as_str().unwrap().to_owned()),
            access_key_id: None,
            session_token: None,
        })
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<HttpResponse> {
        let mut req = HttpRequest::new(method, format!("{}{path}", self.target_base))
            .header("x-forwarded-proto", "https")
            .map_err(Error::backend)?;
        if let Some(ref ak) = self.access_key_id {
            req = req
                .header("authorization", &format!("Bearer {ak}"))
                .map_err(Error::backend)?;
            if let Some(ref tok) = self.session_token {
                req = req
                    .header("x-amz-security-token", tok)
                    .map_err(Error::backend)?;
            }
        } else {
            req = req
                .header("origin", &self.origin)
                .map_err(Error::backend)?
                .header("cookie", self.cookie.as_deref().unwrap())
                .map_err(Error::backend)?
                .header("x-csrf-token", self.csrf.as_deref().unwrap())
                .map_err(Error::backend)?;
        }
        for (k, v) in extra_headers {
            req = req.header(k, v).map_err(Error::backend)?;
        }
        if let Some(payload) = body {
            req = req.json(payload).map_err(Error::backend)?;
        }
        self.client.send(req).await.map_err(Error::backend)
    }

    pub async fn get(&self, path: &str) -> Result<HttpResponse> {
        self.send(Method::GET, path, &[], None).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<HttpResponse> {
        self.send(Method::POST, path, &[], Some(body)).await
    }

    pub async fn put(&self, path: &str, body: &Value) -> Result<HttpResponse> {
        self.send(Method::PUT, path, &[], Some(body)).await
    }

    pub async fn get_ok(&self, path: &str) -> Result<Value> {
        let resp = self.get(path).await?;
        assert_eq!(resp.status, 200, "GET {path}: {:?}", resp.text());
        Ok(resp.json()?)
    }

    pub async fn post_ok(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = self.post(path, body).await?;
        assert_eq!(resp.status, 200, "POST {path}: {:?}", resp.text());
        Ok(resp.json()?)
    }

    pub async fn put_ok(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = self.put(path, body).await?;
        assert_eq!(resp.status, 200, "PUT {path}: {:?}", resp.text());
        Ok(resp.json()?)
    }
}

/// Multi-subject EdDSA JWKS server for web-identity sessions in `gateway-e2e`.
pub struct JwksIdp {
    pub issuer: String,
    signing: EncodingKey,
    task: JoinHandle<()>,
}

impl JwksIdp {
    pub async fn start(seed_byte: u8) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        let iss = issuer.clone();
        let key = SigningKey::from_bytes(&[seed_byte; 32]);
        let public = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
        let signing = EncodingKey::from_ed_der(key.to_pkcs8_der().unwrap().as_bytes());
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = streaming::net::accept_resilient(&listener).await;
                let iss = iss.clone();
                let public = public.clone();
                let svc = service_fn(async |req: Request<Incoming>| {
                    let body = match req.uri().path() {
                        "/.well-known/openid-configuration" => json!({
                            "issuer": iss,
                            "jwks_uri": format!("{iss}/jwks"),
                        }),
                        "/jwks" => json!({"keys":[{
                            "kty":"OKP","crv":"Ed25519","kid":"k1","alg":"EdDSA","use":"sig","x":public
                        }]}),
                        _ => return Err(std::io::Error::other("unexpected JWKS path")),
                    };
                    Response::builder()
                        .header("content-type", "application/json")
                        .header("connection", "close")
                        .body(Full::new(bytes::Bytes::from(body.to_string())))
                        .map_err(std::io::Error::other)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });
        Ok(Self {
            issuer,
            signing,
            task,
        })
    }

    pub fn sign(&self, sub: &str, aud: &str, tenant_id: &str, tenant_suffix: &str) -> String {
        let now = now_secs();
        let claims = json!({
            "iss": self.issuer,
            "sub": sub,
            "aud": aud,
            "iat": now - 5,
            "exp": now + 3600,
            "tenant_id": tenant_id,
            "tenant_suffix": tenant_suffix,
        });
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".into());
        jsonwebtoken::encode(&header, &claims, &self.signing).unwrap()
    }
}

impl Drop for JwksIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn login_web_identity(
    client: &HttpClient,
    user_node: &ConsoleUserNode,
    origin: &str,
    role_arn: &str,
    jwt: &str,
    session_name: &str,
) -> Result<ConsoleSession> {
    let auth = user_node.authority().expect("user authority");
    auth.sync_authz_epoch()?;
    let (identity, token_exp) = auth.verify_external_workload_token(jwt).await?;
    let creds = auth
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn,
            session_name,
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials;
    Ok(ConsoleSession::from_sts(
        client.clone(),
        user_node.http_addr(),
        origin,
        creds.access_key_id,
        creds.session_token,
    ))
}

/// Covers stateful lifecycles formerly tested with `InMemoryBranchBackend`,
/// `InMemoryProjectionBackend`, `InMemoryOpsBackend`, and `InMemoryShieldBackend`
/// against live `ControllerNode`, `AgentNode`, and `ConsoleAdminNode`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_admin_branch_projection_ops_and_shield_lifecycle() -> Result<()> {
    let cluster = ConsoleCluster::start("console-admin-lifecycle", 11)?;
    let password = "Admin-Lifecycle-Pass-1234!";
    let (admin, origin) = cluster
        .start_admin("console-admin-life", password, None, |_| {})
        .await?;
    let authority = admin.authority().expect("admin authority");
    let adm = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin.http_addr(),
        &origin,
        password,
    )
    .await?;

    // 1. Branch lifecycle (create, child with parent + as_of generation, parent delete conflict,
    //    scope list, resolve-as-of, diff, merge, delete, empty list).
    let _orders = cluster.create_user_table("orders")?;
    let c1 = adm
        .post_ok(
            "/console/api/admin/branches",
            &json!({"branch_id":"exp/t1","scope":{"kind":"table","target":"orders"}}),
        )
        .await?;
    assert_eq!(c1["status"], "active");
    let base_gen = c1["base_generation"].as_u64().unwrap();
    let c2 = adm
        .post_ok(
            "/console/api/admin/branches",
            &json!({
                "branch_id":"exp/t1-sub",
                "parent_branch":"exp/t1",
                "scope":{"kind":"table","target":"orders"},
                "as_of":{"kind":"generation","value":base_gen}
            }),
        )
        .await?;
    assert_eq!(c2["base_generation"], base_gen);
    // Deleting parent while child is active MUST fail closed with 409 Conflict.
    assert_eq!(
        adm.post(
            "/console/api/admin/branches/delete",
            &json!({"branch_id":"exp/t1"})
        )
        .await?
        .status,
        409
    );
    let listed = adm
        .get_ok("/console/api/admin/branches?kind=table&target=orders")
        .await?;
    assert_eq!(listed["branches"].as_array().unwrap().len(), 2);

    let resolved = adm
        .post_ok(
            "/console/api/admin/branches/resolve-as-of",
            &json!({"as_of": {"kind": "latest"}}),
        )
        .await?;
    let latest_gen = resolved["generation"].as_u64().unwrap();
    assert!(latest_gen >= 1);
    let resolved_gen = adm
        .post_ok(
            "/console/api/admin/branches/resolve-as-of",
            &json!({"generation": latest_gen}),
        )
        .await?;
    assert_eq!(resolved_gen["generation"], latest_gen);
    assert_eq!(
        adm.post(
            "/console/api/admin/branches/resolve-as-of",
            &json!({"generation": 999_999})
        )
        .await?
        .status,
        404
    );

    let diff = adm
        .post_ok(
            "/console/api/admin/branches/diff",
            &json!({"source_branch":"exp/t1-sub","target_branch":"main","limit":64}),
        )
        .await?;
    assert!(diff["entries"].is_array());

    let merged = adm
        .post_ok(
            "/console/api/admin/branches/merge",
            &json!({"source_branch":"exp/t1-sub","target_branch":"main","strategy":"fail_on_conflict"}),
        )
        .await?;
    assert_eq!(merged["strategy"], "fail_on_conflict");

    adm.post_ok(
        "/console/api/admin/branches/delete",
        &json!({"branch_id":"exp/t1-sub"}),
    )
    .await?;
    adm.post_ok(
        "/console/api/admin/branches/delete",
        &json!({"branch_id":"exp/t1"}),
    )
    .await?;
    assert!(
        adm.get_ok("/console/api/admin/branches").await?["branches"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 2. Projection lifecycle (create, conflict on duplicate, source_kind filter, delete, empty list).
    let _bucket = cluster.create_owned_bucket(authority, "bucket-proj", "root")?;
    let proj_req = json!({
        "projection_id":"proj-live-1",
        "export_path":"/s3/proj-live",
        "source":{"kind":"s3_bucket","bucket":"bucket-proj","prefix":""}
    });
    let created_proj = adm
        .post_ok("/console/api/admin/projections/create", &proj_req)
        .await?;
    assert_eq!(created_proj["copied_bytes"], 0);
    assert_eq!(
        adm.post("/console/api/admin/projections/create", &proj_req)
            .await?
            .status,
        409
    );
    let projs = adm
        .get_ok("/console/api/admin/projections?source_kind=s3_bucket")
        .await?;
    assert_eq!(projs["projections"].as_array().unwrap().len(), 1);
    assert_eq!(projs["projections"][0]["projection_id"], "proj-live-1");
    adm.post_ok(
        "/console/api/admin/projections/proj-live-1/delete",
        &json!({}),
    )
    .await?;
    assert!(
        adm.get_ok("/console/api/admin/projections").await?["projections"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 3. Control-plane Ops lifecycle (quotas, ILM, backup schedules, outbox SSE).
    adm.post_ok(
        "/console/api/ops/quotas",
        &json!({
            "tenant_id":"bucket-proj","soft_bytes":1000,"hard_bytes":2000,
            "max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80
        }),
    )
    .await?;
    assert_eq!(
        adm.get_ok("/console/api/ops/quotas").await?["quotas"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    adm.post_ok(
        "/console/api/ops/ilm",
        &json!({
            "policy_id":"ilm-1","dataset":"bucket-proj",
            "rules":[{"id":"r1","prefix":"logs/","action":{"action":"expire","after_days":7},"enabled":true}],
            "updated_at_ms":1
        }),
    )
    .await?;
    assert_eq!(
        adm.get_ok("/console/api/ops/ilm").await?["policies"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    adm.post_ok(
        "/console/api/ops/backups/schedules",
        &json!({
            "schedule_id":"sched-1","dataset":"bucket-proj",
            "interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true
        }),
    )
    .await?;
    assert_eq!(
        adm.get_ok("/console/api/ops/backups/schedules").await?["schedules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let sse = adm.get("/console/api/events/stream?once=1").await?;
    assert_eq!(sse.status, 200);

    // 4. Shield lifecycle (policy CAS, WORM seal + duplicate conflict + restore, quarantine mirror + unquarantine).
    let pol = json!({
        "enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":24,
        "min_burst_bytes":524288,"window_secs":20,"auto_worm_freeze":true,
        "auto_quarantine_principal":true,"worm_retain_secs":3600,
        "exempt_principals":[],"exempt_buckets":[]
    });
    let pol_reply = adm
        .post_ok(
            "/console/api/admin/shield/policy",
            &json!({"expected_policy_revision":0,"policy":pol}),
        )
        .await?;
    assert!(pol_reply["policy_revision"].as_u64().unwrap() > 0);
    assert_eq!(
        adm.post(
            "/console/api/admin/shield/policy",
            &json!({"expected_policy_revision":0,"policy":pol})
        )
        .await?
        .status,
        409
    );

    let seal = json!({
        "lock_id":"worm-1","scope":"bucket:bucket-proj","snapshot_id":"snap-1",
        "base_generation":1,"retain_secs":3600,"principal_id":"alice","reason":"test"
    });
    let locked = adm
        .post_ok("/console/api/admin/shield/worm/seal", &seal)
        .await?;
    assert_eq!(locked["lock_id"], "worm-1");
    assert_eq!(
        adm.post("/console/api/admin/shield/worm/seal", &seal)
            .await?
            .status,
        409
    );
    let restored = adm
        .post_ok(
            "/console/api/admin/shield/worm/restore",
            &json!({"lock_id":"worm-1","reason":"verify"}),
        )
        .await?;
    assert_eq!(restored["restored"], true);
    assert_eq!(restored["target_generation"], 1);

    adm.post_ok(
        "/console/api/admin/shield/quarantine",
        &json!({"principal_id":"alice","reason":"burst"}),
    )
    .await?;
    assert!(authority.is_quarantined("alice"));
    let status: ShieldStatusReply = adm.get("/console/api/admin/shield/status").await?.json()?;
    assert_eq!(status.quarantined_principals.len(), 1);
    assert_eq!(
        status.quarantined_principals[0].target.principal_id,
        "alice"
    );

    adm.post_ok(
        "/console/api/admin/shield/unquarantine",
        &json!({"principal_id":"alice"}),
    )
    .await?;
    assert!(!authority.is_quarantined("alice"));

    admin.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

/// Covers cross-tenant identity-derived branch isolation, unowned branch denials,
/// user/admin projections, and Auto-RAG ownership/isolation against live production services.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_user_tenant_isolation_branches_projections_and_autorag() -> Result<()> {
    let cluster = ConsoleCluster::start("console-tenant-iso", 12)?;
    let password = "Tenant-Iso-Admin-Pass-1234!";
    let idp_a = JwksIdp::start(21).await?;
    let idp_b = JwksIdp::start(22).await?;
    let (admin, origin) = cluster
        .start_admin("console-admin-iso", password, None, |_| {})
        .await?;
    let user = cluster
        .start_user("console-user-iso", &origin, password, |_| {})
        .await?;

    let admin_auth = admin.authority().expect("admin authority");
    let user_auth = user.authority().expect("user authority");
    admin_auth
        .replace_workload_oidc_issuers(vec![
            contracts::ops::WorkloadOidcIssuerConfig {
                name: "idp-a".into(),
                issuer_url: idp_a.issuer.clone(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                enabled: true,
                ..Default::default()
            },
            contracts::ops::WorkloadOidcIssuerConfig {
                name: "idp-b".into(),
                issuer_url: idp_b.issuer.clone(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                enabled: true,
                ..Default::default()
            },
        ])
        .await?;

    // Real buckets (with verified owners) + real tables + real deterministic embedding provider.
    cluster.create_owned_bucket(admin_auth, "bucket-a", "tenant-a")?;
    cluster.create_owned_bucket(admin_auth, "bucket-b", "tenant-b")?;
    cluster.create_owned_bucket(admin_auth, "shared-bucket", "tenant-a")?;
    cluster.create_user_table("team_a_rag")?;
    cluster.create_user_table("team_b_rag")?;
    cluster.create_embedding_provider(
        "tenant-a",
        EmbeddingProviderSpec::deterministic("offline", 4, 42),
    )?;

    // Seed namespaces and IAM roles in real authz store.
    let actor = ActorAuthority::root();
    let store = admin_auth.authz_store();
    for ns in ["tenant-a", "tenant-b"] {
        store.upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#;
    let upsert_role = |ns: &str, name: &str, policy: &str| -> Result<()> {
        store.upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: ns.into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust.into(),
                attached_policies: vec![],
                inline_policy_json: Some(policy.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
        Ok(())
    };
    upsert_role(
        "tenant-a",
        "dev-a",
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
            {"Effect":"Allow","Action":["storage:ProjectionList","storage:ProjectionManage"],"Resource":"arn:gamja:storage:::projection/*"},
            {"Effect":"Allow","Action":["storage:AutoRagList","storage:AutoRagManage"],"Resource":"arn:gamja:storage:::autorag/*"},
            {"Effect":"Allow","Action":"rag:GetEmbeddingProvider","Resource":"arn:gamja:rag:*:tenant-a:provider/offline"},
            {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::bucket-a","arn:gamja:s3:::bucket-a/*","arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]},
            {"Effect":"Allow","Action":"registry:*","Resource":"arn:gamja:registry:*:*:repository/team-a/*"},
            {"Effect":"Allow","Action":"tables-console:*","Resource":"arn:gamja:table:*:*:table/team_a_*"}
        ]}"#,
    )?;
    upsert_role(
        "tenant-b",
        "dev-b",
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-b:stack/*"},
            {"Effect":"Allow","Action":["storage:ProjectionList","storage:ProjectionManage"],"Resource":"arn:gamja:storage:::projection/*"},
            {"Effect":"Allow","Action":["storage:AutoRagList","storage:AutoRagManage"],"Resource":"arn:gamja:storage:::autorag/*"},
            {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::bucket-b","arn:gamja:s3:::bucket-b/*","arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]},
            {"Effect":"Allow","Action":"registry:*","Resource":"arn:gamja:registry:*:*:repository/team-b/*"},
            {"Effect":"Allow","Action":"tables-console:*","Resource":"arn:gamja:table:*:*:table/team_b_*"}
        ]}"#,
    )?;
    upsert_role(
        "tenant-b",
        "no-branch-b",
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]},
            {"Effect":"Allow","Action":"tables-console:*","Resource":"*"}
        ]}"#,
    )?;
    admin_auth.sync_authz_epoch()?;
    user_auth.sync_authz_epoch()?;

    let adm = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin.http_addr(),
        &origin,
        password,
    )
    .await?;
    let sess_a = login_web_identity(
        &cluster.edge_client,
        &user,
        &origin,
        "arn:gamja:iam::tenant-a:role/dev-a",
        &idp_a.sign("alice", "gamja-sts", "tenant-a", "a"),
        "alice",
    )
    .await?;
    let sess_b = login_web_identity(
        &cluster.edge_client,
        &user,
        &origin,
        "arn:gamja:iam::tenant-b:role/dev-b",
        &idp_a.sign("bob", "gamja-sts", "tenant-b", "b"),
        "bob",
    )
    .await?;
    // Same display name ("alice") in tenant-b namespace.
    let sess_b_same_name = login_web_identity(
        &cluster.edge_client,
        &user,
        &origin,
        "arn:gamja:iam::tenant-b:role/dev-b",
        &idp_a.sign("alice", "gamja-sts", "tenant-b", "b"),
        "alice",
    )
    .await?;
    // Same subject ("bob") from a different issuer (`idp_b`).
    let sess_b_other_idp = login_web_identity(
        &cluster.edge_client,
        &user,
        &origin,
        "arn:gamja:iam::tenant-b:role/dev-b",
        &idp_b.sign("bob", "gamja-sts", "tenant-b", "b"),
        "bob",
    )
    .await?;
    let sess_no_branch_b = login_web_identity(
        &cluster.edge_client,
        &user,
        &origin,
        "arn:gamja:iam::tenant-b:role/no-branch-b",
        &idp_a.sign("bob-limited", "gamja-sts", "tenant-b", "b"),
        "bob-limited",
    )
    .await?;

    // Tenant A creates stack branch on bucket-a; Tenant B creates stack branch on shared-bucket.
    let stack_a = sess_a
        .post_ok(
            "/console/api/user/stack-branches",
            &json!({"name":"iso-a","as_of":{"kind":"latest"},"members":[{"service":"s3","resource":"bucket-a"}]}),
        )
        .await?;
    let branch_a = stack_a["members"][0]["branch_id"].as_str().unwrap();
    let stack_b = sess_b
        .post_ok(
            "/console/api/user/stack-branches",
            &json!({"name":"iso-b","as_of":{"kind":"latest"},"members":[{"service":"s3","resource":"shared-bucket"}]}),
        )
        .await?;
    let branch_b = stack_b["members"][0]["branch_id"].as_str().unwrap();

    // Seed an unowned (`owner: None`) legacy branch directly on real AgentNode.
    let peer_pool = cluster.direct_peer_pool(PeerRole::Console, "legacy-branch")?;
    let branch_cli = peer_pool.branch_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?;
    let legacy = BranchId::parse("legacy-shared")?;
    let BranchRpcResp::CreatedBranch(_) =
        branch_cli.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: legacy.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: Some(AsOfPoint::Latest),
            owner: None,
        }))?
    else {
        panic!("expected CreatedBranch");
    };

    // Identity-derived cross-tenant branch selector checks (same display name across namespace,
    // different issuer, unowned branch, cross-tenant branch, missing branch IAM, unauthenticated).
    for (label, sess, target_branch) in [
        (
            "same display different namespace",
            &sess_b_same_name,
            branch_a,
        ),
        ("same subject different issuer", &sess_b_other_idp, branch_b),
        ("unowned legacy branch", &sess_b, "legacy-shared"),
        ("cross-tenant branch", &sess_b, branch_a),
        ("no branch IAM permission", &sess_no_branch_b, branch_b),
    ] {
        let resp = sess
            .send(
                Method::GET,
                "/console/api/user/tables",
                &[(contracts::headers::BRANCH, target_branch)],
                None,
            )
            .await?;
        assert_eq!(resp.status, 403, "{label}: {:?}", resp.text());
    }
    // Unauthenticated request fails closed with 401.
    let unauthed = cluster
        .edge_client
        .send(
            HttpRequest::get(format!(
                "https://{}/console/api/user/tables",
                user.http_addr()
            ))
            .header("x-forwarded-proto", "https")?
            .header(contracts::headers::BRANCH, branch_a)?,
        )
        .await?;
    assert_eq!(unauthed.status, 401);

    // Owner allowed to attach COW projection to own branch; unowned branch denied.
    assert_eq!(
        sess_b
            .post(
                "/console/api/user/projections/create",
                &json!({
                    "projection_id":"legacy-attach","export_path":"/legacy-attach",
                    "source":{"kind":"s3_bucket","bucket":"shared-bucket","prefix":""},
                    "mode":{"kind":"cow_branch_overlay","branch_id":"legacy-shared"}
                }),
            )
            .await?
            .status,
        403
    );

    // User projection isolation: cross-tenant bucket, OCI, and spoofed owner denied (403).
    for bad_proj in [
        json!({"projection_id":"px","export_path":"/s3/b","source":{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}),
        json!({"projection_id":"px","export_path":"/oci/b","source":{"kind":"oci_repository_tag","repository":"team-b/app","reference":"latest"}}),
        json!({"projection_id":"px","export_path":"/s3/s","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""},"rbac":{"owner_principal":"bob","allowed_principals":[],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true}}),
    ] {
        assert_eq!(
            sess_a
                .post("/console/api/user/projections/create", &bad_proj)
                .await?
                .status,
            403
        );
    }
    let proj_s3 = sess_a
        .post_ok(
            "/console/api/user/projections/create",
            &json!({
                "projection_id":"proj-a-s3","export_path":"/s3/bucket-a",
                "source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":"ml/"},
                "mode":{"kind":"cow_branch_overlay","branch_id":branch_a}
            }),
        )
        .await?;
    assert_eq!(proj_s3["copied_bytes"], 0);
    sess_a
        .post_ok(
            "/console/api/user/projections/create",
            &json!({
                "projection_id":"proj-a-oci","export_path":"/oci/a",
                "source":{"kind":"oci_repository_tag","repository":"team-a/app","reference":"latest"}
            }),
        )
        .await?;

    // Auto-RAG provider & policy isolation.
    sess_a
        .post_ok(
            "/console/api/user/autorag/provider/get",
            &json!({"GetEmbeddingProvider":{"provider_id":"offline"}}),
        )
        .await?;
    assert_eq!(
        sess_a
            .post(
                "/console/api/user/autorag/provider/get",
                &json!({"GetEmbeddingProvider":{"provider_id":"private"}}),
            )
            .await?
            .status,
        403
    );
    assert_eq!(
        sess_a
            .post(
                "/console/api/user/autorag/provider/delete",
                &json!({"DeleteEmbeddingProvider":{"provider_id":"offline"}}),
            )
            .await?
            .status,
        403
    );
    assert_eq!(
        sess_a
            .post(
                "/console/api/user/autorag/create",
                &json!({"policy_id":"rx","source_bucket":"bucket-b","target_table":"team_a_rag"}),
            )
            .await?
            .status,
        403
    );
    assert_eq!(
        sess_a
            .post(
                "/console/api/user/autorag/create",
                &json!({"policy_id":"rx","source_bucket":"bucket-a","target_table":"team_b_rag"}),
            )
            .await?
            .status,
        403
    );

    let rag_created = sess_a
        .post(
            "/console/api/user/autorag/create",
            &json!({
                "policy_id":"rag-a","source_bucket":"bucket-a","prefix_filter":"docs/",
                "target_table":"team_a_rag","chunk_tokens":512,"chunk_overlap":64,"provider_id":"offline"
            }),
        )
        .await?;
    assert_eq!(rag_created.status, 200, "{:?}", rag_created.text());
    let rag_txt = rag_created.text().unwrap();
    assert!(rag_txt.contains("offline") && !rag_txt.contains("arn:gamja:iam::tenant-a:role/embed"));

    let rag_updated = sess_a
        .post(
            "/console/api/user/autorag/upsert",
            &json!({
                "policy_id":"rag-a","source_bucket":"bucket-a","prefix_filter":"docs/",
                "target_table":"team_a_rag","chunk_tokens":256,"chunk_overlap":32,
                "sparse_bm25":true,"provider_id":"offline"
            }),
        )
        .await?;
    assert_eq!(rag_updated.status, 200, "{:?}", rag_updated.text());
    assert!(rag_updated.text().unwrap().contains("offline"));

    let rag_list_a = sess_a.get_ok("/console/api/user/autorag").await?;
    assert_eq!(rag_list_a["policies"].as_array().unwrap().len(), 1);
    assert!(
        sess_b.get_ok("/console/api/user/projections").await?["projections"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        sess_b.get_ok("/console/api/user/autorag").await?["policies"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        sess_b
            .post("/console/api/user/projections/proj-a-s3/delete", &json!({}))
            .await?
            .status,
        403
    );
    assert_eq!(
        sess_b.get("/console/api/user/autorag/rag-a").await?.status,
        403
    );
    assert_eq!(
        sess_b
            .post("/console/api/user/autorag/rag-a/dlq/replay", &json!({}))
            .await?
            .status,
        403
    );
    assert_eq!(
        sess_b
            .post("/console/api/user/autorag/rag-a/delete", &json!({}))
            .await?
            .status,
        403
    );

    // Admin unscoped branch, projection, and Auto-RAG lifecycle on the same live agent.
    adm.post_ok(
        "/console/api/admin/branches",
        &json!({"branch_id":"admin/r1","scope":{"kind":"namespace","target":"global"}}),
    )
    .await?;
    let adm_merge = adm
        .post_ok(
            "/console/api/admin/branches/merge",
            &json!({"source_branch":"admin/r1","target_branch":"main","strategy":"fail_on_conflict","merge_id":"admin-r1-merge"}),
        )
        .await?;
    assert_eq!(adm_merge["merge_id"], "admin-r1-merge");
    assert_eq!(adm_merge["strategy"], "fail_on_conflict");
    adm.post_ok(
        "/console/api/admin/branches/delete",
        &json!({"branch_id":"admin/r1"}),
    )
    .await?;
    adm.post_ok(
        "/console/api/admin/projections/create",
        &json!({"projection_id":"proj-admin","export_path":"/admin/s","source":{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}),
    )
    .await?;
    adm.post_ok(
        "/console/api/admin/projections/proj-admin/delete",
        &json!({}),
    )
    .await?;
    adm.post_ok(
        "/console/api/admin/autorag",
        &json!({"policy_id":"rag-adm","source_bucket":"bucket-b","target_table":"team_b_rag"}),
    )
    .await?;
    let replay = adm
        .post_ok("/console/api/admin/autorag/rag-adm/dlq/replay", &json!({}))
        .await?;
    assert_eq!(replay["attempted"], 0);
    adm.post_ok("/console/api/admin/autorag/rag-adm/delete", &json!({}))
        .await?;

    // User cleanup + verify real owner-state persistence in `_gamja.console.owners`.
    sess_a
        .post_ok("/console/api/user/projections/proj-a-s3/delete", &json!({}))
        .await?;
    sess_a
        .post_ok(
            "/console/api/user/projections/proj-a-oci/delete",
            &json!({}),
        )
        .await?;
    sess_a
        .post_ok("/console/api/user/autorag/rag-a/delete", &json!({}))
        .await?;

    // Verify table owner persistence through live platform tables on real AgentNode.
    let plat = contracts::table::PlatformTableClient::from_unified(Arc::new(
        peer_pool
            .table_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?
            .with_platform(),
    ));
    let owner_tid = plat.ensure_table(&console_owners_spec())?;
    let item = Item::from([
        ("resource_kind".into(), AttributeValue::S("table".into())),
        ("resource_id".into(), AttributeValue::S("team_a_rag".into())),
        ("val".into(), AttributeValue::B(b"alice".to_vec())),
    ]);
    plat.tables().put_item(&PutItemReq {
        table_id: owner_tid,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let fetched = plat.tables().get_item(&contracts::table::GetItemReq {
        table_id: owner_tid,
        key: TableKey {
            pk: KeyScalar::String("table".into()),
            sk: Some(KeyScalar::String("team_a_rag".into())),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    })?;
    assert_eq!(
        fetched.item.as_ref().and_then(|i| i.get("val")),
        Some(&AttributeValue::B(b"alice".to_vec()))
    );

    user.shutdown().await?;
    admin.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

/// Covers Auto-RAG policy recreation ownership checks and `PolicyBinding` CAS conflicts
/// formerly tested with `InMemoryAutoRagBackend` in `apps/console/src/user/autorag.rs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_autorag_recreation_ownership_and_cas_isolation() -> Result<()> {
    let cluster = ConsoleCluster::start("console-autorag-cas", 13)?;
    let password = "AutoRag-Cas-Pass-1234!";
    let idp = JwksIdp::start(23).await?;
    let (admin, origin) = cluster
        .start_admin("console-admin-cas", password, None, |_| {})
        .await?;
    let user = cluster
        .start_user("console-user-cas", &origin, password, |_| {})
        .await?;

    let admin_auth = admin.authority().expect("admin authority");
    let user_auth = user.authority().expect("user authority");
    admin_auth
        .replace_workload_oidc_issuers(vec![contracts::ops::WorkloadOidcIssuerConfig {
            name: "idp".into(),
            issuer_url: idp.issuer.clone(),
            audiences: vec!["gamja-sts".into()],
            allowed_algorithms: vec!["EdDSA".into()],
            enabled: true,
            ..Default::default()
        }])
        .await?;

    cluster.create_owned_bucket(admin_auth, "public-bucket", "root")?;
    cluster.create_user_table("chunks")?;

    let actor = ActorAuthority::root();
    admin_auth.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "rag-user".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
            attached_policies: vec![],
            inline_policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":["storage:AutoRagList","storage:AutoRagManage","tables-console:Write","tables-console:Query"],"Resource":"*"},
                    {"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:gamja:s3:::public-bucket","arn:gamja:s3:::public-bucket/*"]}
                ]}"#
                .into(),
            ),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    admin_auth.sync_authz_epoch()?;
    user_auth.sync_authz_epoch()?;

    let alice = login_web_identity(
        &cluster.edge_client,
        &user,
        &origin,
        "arn:gamja:iam::root:role/rag-user",
        &idp.sign("alice", "gamja-sts", "root", "a"),
        "alice",
    )
    .await?;
    let bob = login_web_identity(
        &cluster.edge_client,
        &user,
        &origin,
        "arn:gamja:iam::root:role/rag-user",
        &idp.sign("bob", "gamja-sts", "root", "b"),
        "bob",
    )
    .await?;

    let req_race =
        json!({"policy_id":"rag-race","source_bucket":"public-bucket","target_table":"chunks"});
    let alice_resp = alice
        .post("/console/api/user/autorag/create", &req_race)
        .await?;
    assert_eq!(alice_resp.status, 200, "{:?}", alice_resp.text());
    let alice_policy =
        serde_json::from_slice::<contracts::auto_rag::AutoRagStatusReply>(&alice_resp.body)
            .unwrap()
            .policy;
    let alice_binding = alice_policy.binding.clone().expect("alice binding");

    // Alice deletes rag-race and Bob recreates the same policy_id with a new PolicyBinding.
    alice
        .post_ok("/console/api/user/autorag/rag-race/delete", &json!({}))
        .await?;
    let bob_resp = bob
        .post("/console/api/user/autorag/create", &req_race)
        .await?;
    assert_eq!(bob_resp.status, 200, "{:?}", bob_resp.text());
    let bob_policy =
        serde_json::from_slice::<contracts::auto_rag::AutoRagStatusReply>(&bob_resp.body)
            .unwrap()
            .policy;
    assert_ne!(bob_policy.binding, Some(alice_binding.clone()));

    // Every User Portal route denies Alice on Bob's recreated policy and leaves Bob's policy intact.
    assert!(
        alice.get_ok("/console/api/user/autorag").await?["policies"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        alice
            .get("/console/api/user/autorag/rag-race")
            .await?
            .status,
        403
    );
    assert_eq!(
        alice
            .get("/console/api/user/autorag/rag-race/dlq")
            .await?
            .status,
        403
    );
    assert_eq!(
        alice
            .post("/console/api/user/autorag/upsert", &req_race)
            .await?
            .status,
        403
    );
    assert_eq!(
        alice
            .post("/console/api/user/autorag/rag-race/delete", &json!({}))
            .await?
            .status,
        403
    );
    assert_eq!(
        alice
            .post("/console/api/user/autorag/rag-race/dlq/replay", &json!({}))
            .await?
            .status,
        403
    );

    // Real AgentNode CAS rejects Alice's stale PolicyBinding on Upsert, Delete, and Replay
    // (simulating the mid-request recreation window after pre-authorization).
    let pool = cluster.direct_peer_pool(PeerRole::Console, "cas-probe")?;
    let rag_cli = pool.autorag_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?;
    let mut candidate = serde_json::from_value::<CreateAutoRagPolicyReq>(req_race)
        .unwrap()
        .into_policy(model::time::now_ms())?;
    candidate.source_owner = bob_policy.source_owner.clone();

    assert!(matches!(
        rag_cli.call(&AutoRagRpcReq::Mutate {
            policy_id: "rag-race".into(),
            change: PolicyMutation::Upsert {
                provider_etag: None,
                policy: Box::new(candidate.clone()),
                principal: "alice".into(),
                expected: Some(alice_binding.clone()),
            },
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        rag_cli.call(&AutoRagRpcReq::Mutate {
            policy_id: "rag-race".into(),
            change: PolicyMutation::Delete {
                expected: alice_binding.clone(),
            },
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        rag_cli.call(&AutoRagRpcReq::Mutate {
            policy_id: "rag-race".into(),
            change: PolicyMutation::Replay {
                expected: alice_binding,
                entry_id: None,
                limit: 64,
            },
        }),
        Err(Error::Conflict(_))
    ));

    // Absent policy created by Bob mid-upsert cannot be overwritten by Alice's `expected: None` create.
    let req_absent =
        json!({"policy_id":"rag-absent","source_bucket":"public-bucket","target_table":"chunks"});
    let bob_absent_resp = bob
        .post("/console/api/user/autorag/create", &req_absent)
        .await?;
    assert_eq!(bob_absent_resp.status, 200, "{:?}", bob_absent_resp.text());
    let bob_absent_policy =
        serde_json::from_slice::<contracts::auto_rag::AutoRagStatusReply>(&bob_absent_resp.body)
            .unwrap()
            .policy;
    let mut absent_cand = serde_json::from_value::<CreateAutoRagPolicyReq>(req_absent)
        .unwrap()
        .into_policy(model::time::now_ms())?;
    absent_cand.source_owner = bob_absent_policy.source_owner.clone();
    assert!(matches!(
        rag_cli.call(&AutoRagRpcReq::Mutate {
            policy_id: "rag-absent".into(),
            change: PolicyMutation::Upsert {
                provider_etag: None,
                policy: Box::new(absent_cand),
                principal: "alice".into(),
                expected: None,
            },
        }),
        Err(Error::Conflict(_))
    ));

    // Verify Bob's policies remain untouched on the live AgentNode.
    for (id, expected) in [
        ("rag-race", &bob_policy),
        ("rag-absent", &bob_absent_policy),
    ] {
        let AutoRagRpcResp::Status(Some(live)) = rag_cli.call(&AutoRagRpcReq::GetStatus {
            policy_id: id.into(),
        })?
        else {
            panic!("expected live status for {id}");
        };
        assert_eq!(&live.policy, expected);
    }

    user.shutdown().await?;
    admin.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}
