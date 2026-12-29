//! Real-service Console E2E suites executing against live `gamja-controller`,
//! `gamja-agent`, `gamja-console-admin`, and `gamja-console-user`.

use crate::cluster::{prepare, sign_and_write_leaf};
use auth::{
    authz::{ActorAuthority, UpsertRoleInput},
    test_support::MockOidcIdp,
};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, NodeState},
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::AsOfPoint,
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    branch_stack::{CreateStackReq, MemberService, MemberSpec, Page, StackRef, stack_arn},
    containers::{Create, Directory, Kind as ContainerKind},
    controller::{AgentRecord, AuditListReply, PeerRole, verify_audit_chain},
    files::{
        FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesWriteIoPort,
    },
    headers::{AS_OF, BRANCH},
    iam_actions::{branch, s3},
    ops::TenantQuota,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    routing::{OwnerEpoch, ShardId},
    table::{
        AttributeValue, Item, PutItemReq, ReturnValues, TablePort, TableSpec,
        platform_specs::console_owners_spec,
    },
};
use gamja_agent::{AgentNode, test_support::replicated_pair::k4_agent_cfg};
use gamja_console::{
    ConsoleAdminNode, ConsoleConfig, ConsoleUserNode,
    config::{AuthSettings, BootstrapSettings},
};
use gamja_controller::{ControllerNode, store::ControllerCommand};
use gateway_kit::http::test_support::cluster_peer_http_client;
use model::{DatasetId, Error, Result, time::now_secs};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::net::TcpListener;
use transport::{
    CatalogClient, ClientConfig, ControllerClient, ControllerHandler, ControllerHttpRequest,
    ControllerHttpResponse as Chr, DirectPeerPool, FilesClient, MultiplexServices, ObjectClient,
    ServerConfig, ServerHandle,
    http_client::{HttpClient, HttpRequest, HttpResponse, Method},
    start_controller_tls,
};

const VOL_A_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VOL_B_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TRUST_OIDC_TAGS: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["sts:AssumeRoleWithWebIdentity","sts:TagSession"]}]}"#;

pub type AuthUpsertHook = Arc<
    dyn Fn(
            ControllerHttpRequest,
            HttpClient,
            String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Chr> + Send>>
        + Send
        + Sync,
>;

fn j(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn assert_subset(actual: &Value, expected: &Value) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .for_each(|(k, ev)| assert_subset(a.get(k).unwrap_or(&Value::Null), ev)),
        (Value::Array(a), Value::Array(e)) => {
            assert!(
                a.len() >= e.len(),
                "array too short: {actual} vs {expected}"
            );
            a.iter().zip(e).for_each(|(av, ev)| assert_subset(av, ev));
        }
        _ => assert_eq!(actual, expected),
    }
}

fn flush_approval_checkpoint(rt: &pool::approval::Runtime) -> Result<()> {
    let limit = rt.checkpoint_batch_limit();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match rt.checkpoint(limit) {
            Ok(_) => return Ok(()),
            Err(Error::ResourceExhausted(_)) if std::time::Instant::now() < deadline => {
                rt.wait_checkpoint(Duration::from_millis(20));
            }
            Err(err) => return Err(err),
        }
    }
}

fn http_get_raw(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.into()),
    ))
}

fn sign_tenant_jwt(
    idp: &MockOidcIdp,
    sub: &str,
    tenant_id: &str,
    tenant_suffix: &str,
    aws_tags: bool,
) -> String {
    let now = idp.now_secs();
    let mut claims = json!({
        "iss": idp.issuer,
        "sub": sub,
        "aud": "gamja-sts",
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 3600,
        "tenant_id": tenant_id,
        "tenant_suffix": tenant_suffix,
    });
    if aws_tags {
        claims["https://aws.amazon.com/tags"] = json!({
            "principal_tags": { "tenant_id": tenant_id, "tenant_suffix": tenant_suffix },
            "transitive_tag_keys": ["tenant_id", "tenant_suffix"],
        });
    }
    idp.sign_claims(&claims)
}

fn upsert_role(
    authority: &auth::Authority,
    ns: &str,
    name: &str,
    trust: &str,
    policy: &str,
) -> Result<()> {
    authority.authz_store().upsert_role(
        &ActorAuthority::root(),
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
}

fn tenant_template_policy(volume_actions: Value) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:ListAllMyBuckets", "system:Status", "storage:Status", "webdav:List",
                    "tables-console:List", "volumes:List", "cluster:HooksManage", "sts:AssumeRole"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow", "Action": "s3:*",
                "Resource": [
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}",
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow", "Action": "webdav:*",
                "Resource": [
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow", "Action": "registry:*",
                "Resource": [
                    "arn:gamja:registry:us-east-1:root:repository/team-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:registry:us-east-1:root:repository/team-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": ["tables-console:*", "dynamodb:*", "gamjavector:*"],
                "Resource": [
                    "arn:aws:dynamodb:*:*:table/team_${aws:PrincipalTag/tenant_suffix}_*",
                    "arn:aws:dynamodb:*:*:table/rag.bucket-${aws:PrincipalTag/tenant_suffix}"
                ]
            },
            {
                "Effect": "Allow", "Action": volume_actions,
                "Resource": "arn:gamja:volumes::${aws:PrincipalTag/tenant_id}:volume/*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "branch:*", "storage:ProjectionList", "storage:ProjectionManage",
                    "storage:AutoRagList", "storage:AutoRagManage", "rag:GetEmbeddingProvider", "rag:CreateEmbeddingProvider", "rag:InvokeEmbeddingProvider"
                ],
                "Resource": [
                    "arn:gamja:branch:*:*:stack/*", "arn:gamja:storage:::projection/*",
                    "arn:gamja:storage:::autorag/*", "arn:gamja:rag:*:*:provider/offline"
                ]
            }
        ]
    })
    .to_string()
}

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
        Self::start_with_agent_config(cluster_id, id_byte, |_| {})
    }

    pub fn start_with_agent_config(
        cluster_id: &str,
        id_byte: u8,
        configure_agent: impl FnOnce(&mut gamja_agent::AgentConfig),
    ) -> Result<Self> {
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
        configure_agent(&mut cfg);
        let zone = cfg.storage.zone.clone();
        let media_class = Some(cfg.storage.media_class_str().to_owned());
        let tier_role = cfg.storage.tier_role_str().map(str::to_owned);
        let labels = cfg.storage.labels.clone();
        let primary_affinity = cfg.storage.primary_affinity;
        let agent = AgentNode::start(cfg)?;
        for shard in agent.microstore_router().shards().iter() {
            shard.runtime().read_fence()?;
        }
        let status = AgentAdmin::status(&agent.agent_admin())?;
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
            zone,
            media_class,
            tier_role,
            labels,
            primary_affinity,
            disks: Vec::new(),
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

    fn console_cfg(
        &self,
        node_id: &str,
        bind: SocketAddr,
        origin: &str,
        password: &str,
        seed_override: Option<String>,
    ) -> Result<ConsoleConfig> {
        let pki_dir = self.issue_pki_dir(PeerRole::Console, node_id)?;
        Ok(ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bootstrap: Some(BootstrapSettings {
                    controller_seeds: vec![seed_override.unwrap_or_else(|| self.ctrl_seed.clone())],
                    pki_dir: Some(pki_dir),
                    node_id: Some(node_id.into()),
                    ..Default::default()
                }),
                ..gateway_kit::BaseConfig::with_bind(bind)
            },
            public_origin: origin.to_owned(),
            allow_insecure_loopback: true,
            auth: AuthSettings {
                bootstrap_admin_password: Some(password.into()),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    pub async fn start_admin(
        &self,
        node_id: &str,
        password: &str,
        seed_override: Option<String>,
        configure: impl FnOnce(&mut ConsoleConfig),
    ) -> Result<(ConsoleAdminNode, String)> {
        self.start_admin_with_auth_sync_gate(node_id, password, seed_override, None, configure)
            .await
    }

    pub async fn start_admin_with_auth_sync_gate(
        &self,
        node_id: &str,
        password: &str,
        seed_override: Option<String>,
        gate: Option<gamja_console::AuthSyncWorkerGate>,
        configure: impl FnOnce(&mut ConsoleConfig),
    ) -> Result<(ConsoleAdminNode, String)> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let origin = format!("https://{}", listener.local_addr()?);
        let mut cfg = self.console_cfg(
            node_id,
            listener.local_addr()?,
            &origin,
            password,
            seed_override,
        )?;
        configure(&mut cfg);
        let node = match gate {
            Some(gate) => {
                ConsoleAdminNode::start_with_listener_and_auth_sync_gate(cfg, listener, gate)
                    .await?
            }
            None => ConsoleAdminNode::start_with_listener(cfg, listener).await?,
        };
        Ok((node, origin))
    }

    pub async fn start_user(
        &self,
        node_id: &str,
        origin: &str,
        password: &str,
        configure: impl FnOnce(&mut ConsoleConfig),
    ) -> Result<ConsoleUserNode> {
        let mut cfg = self.console_cfg(
            node_id,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            origin,
            password,
            None,
        )?;
        configure(&mut cfg);
        ConsoleUserNode::start(cfg).await
    }

    pub fn create_owned_bucket(
        &self,
        authority: &auth::Authority,
        name: &str,
        account: &str,
    ) -> Result<contracts::containers::Container> {
        let (cert, key) = Self::sign_leaf_bytes(
            &self.ca,
            self.next_serial(),
            PeerRole::GatewayS3,
            "cat-seed",
        )?;
        let catalog = CatalogClient::with_tls(
            ClientConfig::mtls(self.agent.rpc_addr()),
            self.ca.cert_pem().as_bytes(),
            &cert,
            &key,
        )?;
        let reserved = authority
            .authz_store()
            .reserve_bucket_owner(name, account, None)?;
        let create = Create {
            kind: ContainerKind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: reserved.creation_token.clone(),
        };
        let bucket = catalog.create(create)?;
        authority.authz_store().activate_bucket_owner(
            &bucket.name,
            reserved.generation,
            &bucket.bucket_instance()?.id(),
            reserved.creation_token.as_deref().unwrap(),
        )?;
        Ok(bucket)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn login_web_identity(
        &self,
        authority: &auth::Authority,
        target_addr: SocketAddr,
        user_addr: Option<SocketAddr>,
        origin: &str,
        role_arn: &str,
        jwt: &str,
        session_name: &str,
    ) -> Result<ConsoleSession> {
        authority.sync_authz_epoch()?;
        let (identity, token_exp) = authority.verify_external_workload_token(jwt).await?;
        let creds = authority
            .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified: None,
                role_arn,
                session_name,
                duration_seconds: Some(3600),
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await?
            .credentials;
        let mut sess = ConsoleSession::from_sts(
            self.edge_client.clone(),
            target_addr,
            origin,
            creds.access_key_id,
            creds.session_token,
        );
        if let Some(u) = user_addr {
            sess = sess.with_user_addr(u);
        }
        Ok(sess)
    }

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
    user_base: Option<String>,
    origin: String,
    cookie: Option<String>,
    csrf: Option<String>,
    access_key_id: Option<String>,
    session_token: Option<String>,
}

impl ConsoleSession {
    pub fn with_user_addr(mut self, user_addr: SocketAddr) -> Self {
        self.user_base = Some(format!("https://{user_addr}"));
        self
    }

    pub fn cookie(&self) -> Option<&str> {
        self.cookie.as_deref()
    }

    pub fn csrf(&self) -> Option<&str> {
        self.csrf.as_deref()
    }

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
            user_base: None,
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
            user_base: None,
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
        let base = if (path.starts_with("/console/api/user/")
            || path.starts_with("/console/user/")
            || path.starts_with("/auth/v1/denials/"))
            && let Some(ref user_base) = self.user_base
        {
            user_base
        } else {
            &self.target_base
        };
        let mut req = HttpRequest::new(method, format!("{base}{path}"))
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
        resp.json().map_err(Error::backend)
    }

    pub async fn post_ok(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = self.post(path, body).await?;
        assert_eq!(resp.status, 200, "POST {path}: {:?}", resp.text());
        resp.json().map_err(Error::backend)
    }

    pub async fn put_ok(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = self.put(path, body).await?;
        assert_eq!(resp.status, 200, "PUT {path}: {:?}", resp.text());
        resp.json().map_err(Error::backend)
    }
}

async fn post_raw_admin(
    client: &HttpClient,
    admin_addr: SocketAddr,
    cookie: &str,
    path: &str,
    origin: Option<&str>,
    csrf: Option<&str>,
    body: &str,
) -> u16 {
    let mut req = HttpRequest::post(format!("https://{admin_addr}{path}"))
        .header("x-forwarded-proto", "https")
        .unwrap()
        .header("cookie", cookie)
        .unwrap()
        .header("content-type", "application/json")
        .unwrap()
        .body(body.as_bytes().to_vec());
    if let Some(o) = origin {
        req = req.header("origin", o).unwrap();
    }
    if let Some(c) = csrf {
        req = req.header("x-csrf-token", c).unwrap();
    }
    client.send(req).await.unwrap().status.as_u16()
}

async fn exec_op(sess: &ConsoleSession, op: &str) -> Value {
    let pv = sess
        .post_ok(
            "/console/api/admin/ops/preview",
            &j(&format!(r#"{{"op":{op}}}"#)),
        )
        .await
        .unwrap();
    let body = j(&format!(
        r#"{{"op":{op},"confirmation_token":"{}","confirm_target":"{}"}}"#,
        pv["confirmation_token"].as_str().unwrap(),
        pv["expected_confirmation"].as_str().unwrap()
    ));
    let path = "/console/api/admin/ops";
    let reply = sess.post_ok(path, &body).await.unwrap();
    if body["op"]["action"] == "repl_promote" {
        assert_eq!(sess.post(path, &body).await.unwrap().status, 401);
    }
    reply
}

fn sanitize_route(path: &str) -> String {
    path.split_once('?')
        .map_or(path, |(p, _)| p)
        .split('/')
        .map(|s| {
            if s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                "{id}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

async fn run_cases(sess: &ConsoleSession, spec: &str) {
    for (idx, line) in spec
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let mut p = line.split(" | ");
        let (m, path) = p.next().unwrap().split_once(' ').unwrap();
        let codes: Vec<u16> = p
            .next()
            .unwrap()
            .split('|')
            .map(|c| c.parse().unwrap())
            .collect();
        let body = p.next().filter(|s| !s.is_empty() && *s != "-").map(j);
        let (route, started) = (sanitize_route(path), std::time::Instant::now());
        let r = sess
            .send(m.parse().unwrap(), path, &[], body.as_ref())
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "case #{idx} {m} {route} failed after {}ms: {e}",
                    started.elapsed().as_millis()
                )
            });
        let (st, txt) = (r.status.as_u16(), r.text().unwrap());
        assert!(
            codes.contains(&st),
            "case #{idx} {m} {route} after {}ms: got {st}, expected {codes:?}: {txt}",
            started.elapsed().as_millis()
        );
        if let Some(e) = p.next().filter(|s| !s.is_empty()) {
            assert_subset(&j(txt), &j(e));
        }
    }
}

/// Real direct-mode `AgentNode` + `ConsoleAdminNode` + `ConsoleUserNode`:
/// health probes, anon guards, telemetry snapshot, CSRF/Origin guards, audited ops, fence/unfence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_direct_health_guards_telemetry_and_audited_admin_ops() -> Result<()> {
    let (dir, agent, edge_client, console_pki) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let dir = tempfile::tempdir()?;
            let (_, ca) = CaAuthority::generate("console-direct-e2e", now_secs())?;
            let agent_pki = dir.path().join("agent-pki");
            sign_and_write_leaf(&ca, &agent_pki, 10, PeerRole::Agent, "agent-direct-1")?;
            let console_pki = dir.path().join("console-pki");
            sign_and_write_leaf(&ca, &console_pki, 11, PeerRole::Console, "console-direct")?;
            let (edge_cert, edge_key) =
                ConsoleCluster::sign_leaf_bytes(&ca, 12, PeerRole::Edge, "edge-direct")?;
            let edge_client =
                cluster_peer_http_client(&edge_cert, &edge_key, ca.cert_pem().as_bytes());

            let mut cfg = k4_agent_cfg(
                "agent-direct-1",
                "rack-a",
                &dir.path().join("agent-data"),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                false,
                32,
            );
            cfg.security.tls_dir = Some(agent_pki);
            cfg.cluster = None;
            let group_id = ReplicaGroupId([0x44; 16]);
            let replica_id = ReplicaId([1; 16]);
            cfg.identity.replica_id = Some(replica_id);
            let catchup = dir.path().join("clog-direct");
            cfg.replication = Some(
                toml::from_str(&format!(
                    "replica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"primary\"\ncatchup_directory={:?}\nmax_catchup_bytes=16777216\nrpc_timeout_ms=2000\n[reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n",
                    replica_id.to_hex(),
                    group_id.to_hex(),
                    catchup.to_str().unwrap(),
                ))
                .unwrap(),
            );
            let agent = AgentNode::start(cfg)?;
            for shard in agent.microstore_router().shards().iter() {
                shard.runtime().read_fence()?;
            }

            let spec: TableSpec = serde_json::from_str(
                r#"{"name":"docs-vec","ownership":{"User":{"namespace":"root"}},"key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}},"lsis":[],"gsis":[],"vector_indexes":[{"name":"emb_idx","vector_attr":"emb","dimension":4,"metric":"Cosine","quantization":"Int8Scalar","nlist":4}],"sparse_indexes":[{"name":"bm25_body","attribute":"body","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"payload_indexes":[{"name":"pl_tenant","attribute":"tenant","field_type":"Keyword"},{"name":"pl_tags","attribute":"tags","field_type":"TagSet"}],"multi_vector_indexes":[{"name":"mv_colbert","attribute":"tok_embs","dimensions":4,"metric":"Dot","compression":"RaBitQ4"}],"ttl":{"attr_name":"ttl","enabled":true},"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1700000000000}"#,
            )
            .unwrap();
            let table_router = agent.table_router().expect("table router");
            let schema = table_router.create_table(&spec)?;
            let mut item = Item::new();
            item.insert("pk".into(), AttributeValue::S("doc-1".into()));
            item.insert("sk".into(), AttributeValue::N("1".into()));
            item.insert("body".into(), AttributeValue::S("nvme latency".into()));
            item.insert("emb".into(), AttributeValue::V(vec![0.1, 0.2, 0.3, 0.4]));
            table_router
                .engine_for_table(schema.id)?
                .engine()
                .put_item(&PutItemReq {
                    table_id: schema.id,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                })?;
            Ok((dir, agent, edge_client, console_pki))
        })
        .await
        .map_err(|_| Error::backend_message("direct agent init worker failed"))??;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let origin = format!("https://{}", listener.local_addr()?);
    let cfg = ConsoleConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bootstrap: Some(BootstrapSettings {
                node_id: Some("console-direct".into()),
                agent_addr: Some(agent.rpc_addr().to_string()),
                tls_dir: Some(console_pki),
                ..Default::default()
            }),
            ..gateway_kit::BaseConfig::with_bind(listener.local_addr()?)
        },
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        interval_seconds: 1,
        auth: AuthSettings {
            bootstrap_admin_password: Some("pw-direct-123".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let admin = ConsoleAdminNode::start_with_listener(cfg.clone(), listener).await?;
    let user = ConsoleUserNode::start(ConsoleConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: None,
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            ..cfg.base
        },
        ..cfg
    })
    .await?;

    // 1. Health probes and anonymous route guards.
    let maddr = admin.metrics_addr().unwrap();
    assert!(http_get_raw(maddr, "/livez")?.0 == 200 && http_get_raw(maddr, "/readyz")?.0 == 200);
    for (path, expected) in [
        ("/console/assets/console.js", 200_u16),
        ("/console/assets/console.css", 200),
        ("/console/api/cluster/snapshot", 401),
        ("/console/api/autopilot/status", 401),
        ("/console/api/hooks", 401),
        ("/console/api/ops/telemetry", 401),
        ("/console/api/ops/erasure", 401),
    ] {
        let resp = edge_client
            .send(
                HttpRequest::get(format!("https://{}{path}", admin.http_addr()))
                    .header("x-forwarded-proto", "https")
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status.as_u16(), expected, "{path}");
    }

    // 2. Authenticated snapshot, telemetry bands, direct-mode catalog and 503 guards.
    let adm = ConsoleSession::login_local(
        edge_client.clone(),
        admin.http_addr(),
        &origin,
        "pw-direct-123",
    )
    .await?
    .with_user_addr(user.http_addr());
    for kind in ["bucket", "share"] {
        adm.post_ok(
            "/console/api/user/containers",
            &json!({"operation":"create","kind":kind,"name":"photos"}),
        )
        .await?;
    }
    assert_eq!(
        admin
            .authority()
            .unwrap()
            .authz_store()
            .container_count("root")?,
        2
    );
    let snap = adm.get_ok("/console/api/snapshot").await?;
    let cl = adm.get_ok("/console/api/cluster/snapshot").await?;
    assert_eq!(snap["source"], "agent");
    assert!(!snap["devices"].as_array().unwrap().is_empty(), "{snap}");
    assert_subset(
        &cl,
        &j(
            r#"{"mode":"direct","agents":[{"node_id":"agent-direct-1"}],"tables":[{"name":"docs-vec","sparse_indexes":[{"metric":"BM25"}],"multi_vector_indexes":[{"compression":"RaBitQ4"}]}]}"#,
        ),
    );
    assert!(cl["table_telemetry"].is_object(), "{cl}");
    assert_eq!(cl["latency_histogram"].as_array().unwrap().len(), 64);
    for key in [
        "read_write_series",
        "qos_pipe",
        "micro_stores",
        "capacity_waterfall",
        "elastic_memory",
        "workload_mix",
    ] {
        assert!(!cl[key].is_null(), "missing telemetry band {key}");
    }
    run_cases(
        &adm,
        r#"
GET /console/api/user/catalog | 200 | - | {"buckets":["photos"]}
GET /console/api/ops/erasure | 503
GET /console/api/ops/telemetry?window=5m | 503
"#,
    )
    .await;

    // 3. CSRF / Origin guards and audited admin operations.
    let gc = r#"{"action":"gc_trigger","target_node_id":"agent-direct-1","mark_timeout_ms":5000,"dry_run":false}"#;
    let pb = format!(r#"{{"op":{gc}}}"#);
    for (p, o, c, b) in [
        (
            "/console/api/admin/ops/preview",
            None,
            adm.csrf(),
            pb.as_str(),
        ),
        (
            "/console/api/admin/ops/preview",
            Some(origin.as_str()),
            Some("bad"),
            pb.as_str(),
        ),
        (
            "/console/api/autopilot/ask",
            None,
            adm.csrf(),
            r#"{"question":"q"}"#,
        ),
        (
            "/console/api/autopilot/ask",
            Some(origin.as_str()),
            Some("bad"),
            r#"{"question":"q"}"#,
        ),
        (
            "/console/api/tables/docs-vec/hybrid-search",
            Some(origin.as_str()),
            None,
            r#"{"sparse_index":"bm25_body","text_query":"nvme"}"#,
        ),
    ] {
        assert_eq!(
            post_raw_admin(
                &edge_client,
                admin.http_addr(),
                adm.cookie().unwrap(),
                p,
                o,
                c,
                b
            )
            .await,
            401,
            "{p}"
        );
    }
    let prev = adm
        .post_ok("/console/api/admin/ops/preview", &j(&pb))
        .await?;
    assert_subset(
        &prev,
        &j(r#"{"expected_confirmation":"agent-direct-1","ttl_seconds":60}"#),
    );
    let tok = prev["confirmation_token"].as_str().unwrap();
    run_cases(
        &adm,
        &format!(
            r#"
POST /console/api/admin/ops | 400 | {{"op":{gc},"confirmation_token":"{tok}","confirm_target":"wrong"}}
POST /console/api/admin/ops | 401 | {{"op":{gc},"confirmation_token":"v1.9999999999.bad.sig","confirm_target":"agent-direct-1"}}
"#
        ),
    )
    .await;

    let ghex = "44".repeat(16);
    for op in [
        gc.to_owned(),
        r#"{"action":"repl_reconcile","target_node_id":"agent-direct-1"}"#.into(),
        r#"{"action":"node_cordon","target_node_id":"agent-direct-1","reason":"maint"}"#.into(),
        r#"{"action":"node_uncordon","target_node_id":"agent-direct-1","reason":"done"}"#.into(),
        r#"{"action":"table_compact_vectors","table":"docs-vec","index_name":"emb_idx"}"#.into(),
        format!(
            r#"{{"action":"repl_promote","target_node_id":"agent-direct-1","group":"{ghex}","min_required_order":0}}"#
        ),
        format!(
            r#"{{"action":"repl_step_down","target_node_id":"agent-direct-1","group":"{ghex}","expected_term":1}}"#
        ),
    ] {
        assert_eq!(exec_op(&adm, &op).await["ok"], true, "op failed: {op}");
    }

    let agent_admin = agent.agent_admin();
    let (tel_fenced, tel_resumed) = tokio::task::spawn_blocking(move || -> Result<_> {
        let fenced = agent_admin.telemetry()?;
        assert!(!fenced.status.replication.as_ref().unwrap().fenced);
        let _ = agent_admin.promote_term(contracts::agent::PromoteTermRequest {
            group: ReplicaGroupId([0x44; 16]),
            min_required_order: 0,
            peers: vec![],
        })?;
        let resumed = agent_admin.telemetry()?;
        Ok((fenced, resumed))
    })
    .await
    .map_err(|_| Error::backend_message("telemetry worker failed"))??;
    assert!(tel_fenced.status.disk.gc_runs_total >= 1);
    assert_eq!(tel_fenced.status.node_state, NodeState::Fenced);
    assert_eq!(tel_fenced.status.last_term, AuthorityTerm(1));
    assert_eq!(tel_resumed.status.node_state, NodeState::Active);
    assert_eq!(tel_resumed.status.last_term, AuthorityTerm(2));

    let audit: AuditListReply = adm
        .get("/console/api/admin/audit?after_seq=0&limit=32")
        .await?
        .json()
        .unwrap();
    verify_audit_chain(&audit.entries, Some([0; 32]))?;
    assert_eq!(audit.head_seq, 7);
    assert_eq!(audit.entries[0].action, "gc_trigger");

    let _ = user.shutdown().await;
    let _ = admin.shutdown().await;
    tokio::task::spawn_blocking(move || {
        let _ = agent.shutdown();
        drop(dir);
    })
    .await
    .expect("direct agent teardown");
    Ok(())
}

/// Shared multi-tenant real `ConsoleCluster` covering admin stateful lifecycles (branches,
/// projections, ops, shield), stack-branch intake IAM, user-space object/file/registry/table/volume
/// isolation, table branch + as_of routing, route IAM matrix, identity-derived tenant isolation,
/// and Auto-RAG recreation ownership + `PolicyBinding` CAS conflicts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_tenant_isolation_branches_as_of_and_route_iam() -> Result<()> {
    let cluster = ConsoleCluster::start_with_agent_config("console-tenant-e2e", 41, |cfg| {
        cfg.block = Some(Default::default());
        cfg.limits.memory_bytes = Some(128 * 1024 * 1024);
    })?;
    let pw = "console-pw-w25-123";
    let set_endpoints = |cfg: &mut ConsoleConfig| {
        cfg.s3_endpoint = Some("https://s3.wave25.test".into());
        cfg.table_endpoint = Some("https://table.wave25.test".into());
        cfg.registry_endpoint = Some("https://registry.wave25.test".into());
        cfg.webdav_endpoint = Some("https://webdav.wave25.test".into());
    };
    let (admin, origin) = cluster
        .start_admin("console-admin-e2e", pw, None, set_endpoints)
        .await?;
    use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
    use gamja_gateway::s3::{S3GatewayConfig, S3GatewayNode};
    let mut sc = S3GatewayConfig::default();
    (sc.base.bind, sc.base.metrics_bind) = (SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), None);
    let agent_addr = Some(cluster.agent.rpc_addr().to_string());
    let tls_dir = Some(cluster.issue_pki_dir(PeerRole::GatewayS3, "s3")?);
    sc.base.bootstrap = Some(transport::BootstrapSettings {
        agent_addr,
        tls_dir,
        ..Default::default()
    });
    (sc.auth.public_origin, sc.auth.allow_insecure_loopback) = (origin.clone(), true);
    let s3_gw = S3GatewayNode::start(sc).await?;
    use gamja_gateway::table::{TableGatewayConfig, TableGatewayNode};
    let mut tc = TableGatewayConfig::default();
    (tc.base.bind, tc.base.metrics_bind) = (SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), None);
    tc.base.bootstrap = Some(BootstrapSettings {
        controller_seeds: vec![cluster.ctrl_seed.clone()],
        pki_dir: Some(cluster.issue_pki_dir(PeerRole::GatewayTable, "gw-table")?),
        ..Default::default()
    });
    (tc.auth.public_origin, tc.auth.allow_insecure_loopback) = (origin.clone(), true);
    let tg = TableGatewayNode::start(tc).await?;
    let (ec, ek) =
        ConsoleCluster::sign_leaf_bytes(&cluster.ca, cluster.next_serial(), PeerRole::Edge, "e")?;
    let ca = cluster.ca.cert_pem().as_bytes();
    let etls = gateway_kit::http::ClusterTlsReloader::new().install_material(&ec, &ek, ca)?;
    let gw = s3_gw.s3_addr().to_string();
    let e = EdgeUnderTest::start(EdgeRole::Data, etls, |u| {
        u.gw_table = UpstreamTarget::new(tg.http_addr().to_string(), "localhost");
        u.gw_s3 = UpstreamTarget::new(gw, "localhost");
    })
    .await;
    let s3_url = format!("http://{}", e.addr);
    let authority = admin.authority().unwrap();
    let adm =
        ConsoleSession::login_local(cluster.edge_client.clone(), admin.http_addr(), &origin, pw)
            .await?;
    let idp = MockOidcIdp::builder()
        .rs256("rsa-test-1")
        .subject("tenant-a")
        .audience("console-client")
        .groups(&[])
        .extra_claim("gamja_role", json!("team-a"))
        .extra_claim("email", json!("tenant-a@example.com"))
        .start()
        .await;
    let iss = idp.issuer.clone();

    run_cases(
        &adm,
        &format!(
            r#"
PUT /console/api/admin/auth/config | 200 | {{"replace_issuers":[{{"name":"k8s-prod","issuer_url":"{iss}","audiences":["gamja-sts"],"allowed_algorithms":["RS256"],"enabled":true}}]}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":0,"change":{{"oidc":{{"enabled":true,"preset":"custom","issuer_url":"{iss}","client_id":"console-client","client_secret":"s"}}}}}}}}
"#
        ),
    )
    .await;
    upsert_role(
        authority,
        "root",
        "tenant-rw",
        TRUST_OIDC_TAGS,
        &tenant_template_policy(json!("volumes:*")),
    )?;
    upsert_role(
        authority,
        "root",
        "tenant-ro-vol",
        TRUST_OIDC_TAGS,
        &tenant_template_policy(json!("volumes:Get")),
    )?;
    // Load the interactive issuer at startup, before the first cookie request.
    let user = cluster
        .start_user("console-user-e2e", &origin, pw, |cfg| {
            set_endpoints(cfg);
            cfg.s3_endpoint = Some(s3_url.clone());
            cfg.table_endpoint = Some(s3_url.clone());
        })
        .await?;
    let user_auth = user.authority().unwrap();
    let adm = adm.with_user_addr(user.http_addr());
    let login_role =
        async |role_name: &str, sub: &str, tid: &str, suffix: &str| -> Result<ConsoleSession> {
            let jwt = sign_tenant_jwt(&idp, sub, tid, suffix, true);
            cluster
                .login_web_identity(
                    authority,
                    admin.http_addr(),
                    Some(user.http_addr()),
                    &origin,
                    &format!("arn:gamja:iam::root:role/{role_name}"),
                    &jwt,
                    sub,
                )
                .await
        };
    let a = login_role("tenant-rw", "tenant-a", "tenant-a", "a").await?;
    let b = login_role("tenant-ro-vol", "tenant-b", "tenant-b", "b").await?;

    // Seed real buckets, shares, objects, files, quota, block volumes, and owners table.
    let bucket_a = cluster.create_owned_bucket(authority, "bucket-a", "root")?;
    authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        serde_json::from_value(json!({"namespace":"tenant-b"})).unwrap(),
    )?;
    let bucket_b = cluster.create_owned_bucket(authority, "bucket-b", "tenant-b")?;
    let (seed_c, seed_k) = ConsoleCluster::sign_leaf_bytes(
        &cluster.ca,
        cluster.next_serial(),
        PeerRole::Console,
        "e2e-seed",
    )?;
    let mut shares = Vec::new();
    for name in ["share-a", "share-b"] {
        shares.push(
            adm.post_ok(
                "/console/api/user/containers",
                &json!({"operation":"create","kind":"share","name":name}),
            )
            .await?,
        );
    }
    let share_a: contracts::containers::Container =
        serde_json::from_value(shares[0]["container"].clone()).unwrap();
    let obj_cli = ObjectClient::with_tls(
        ClientConfig::mtls(cluster.agent.rpc_addr()),
        1,
        cluster.ca.cert_pem().as_bytes(),
        &seed_c,
        &seed_k,
    )?
    .with_scope("user")?;
    obj_cli.put_object_bytes(
        DatasetId(bucket_a.dataset),
        "hello.txt",
        b"s3-obj",
        model::ObjectCondition::Any,
        &[],
    )?;
    let files_cli = FilesClient::with_tls(
        ClientConfig::mtls(cluster.agent.rpc_addr()),
        Some(DatasetId(share_a.dataset)),
        cluster.ca.cert_pem().as_bytes(),
        &seed_c,
        &seed_k,
    )?;
    let notes = files_cli.create(
        1,
        "notes",
        FileKind::Directory,
        &FileSetAttributes {
            mode: Some(0o755),
            ..Default::default()
        },
        None,
    )?;
    let v1 = files_cli.create(
        notes,
        "v1.txt",
        FileKind::File,
        &FileSetAttributes {
            mode: Some(0o644),
            ..Default::default()
        },
        None,
    )?;
    files_cli.write(v1, 0, &[0u8; 16])?;

    let ctrl_cli = cluster.controller_client(PeerRole::Console, "quota-seed")?;
    let quota: TenantQuota = serde_json::from_value(json!({
        "tenant_id": "bucket:bucket-a", "soft_bytes": 1_000_000, "hard_bytes": 2_000_000,
        "max_iops": 1_000, "max_bandwidth_bps": 10_000_000, "warn_at_pct": 80
    }))
    .unwrap();
    ctrl_cli.upsert_tenant_quota(&quota)?;

    let block_router = cluster.agent.block_router().expect("block_router");
    let vol_a_attachment = Attachment {
        generation: 1,
        writer: [0xaa; 16],
    };
    tokio::task::spawn_blocking(move || -> Result<()> {
        let block_shard = ShardId(0);
        let block_admin = block_router.stripe_admin(block_shard);
        let epoch = OwnerEpoch(1);
        let cap = (SECTOR_BYTES * 8) as u64;
        let vol_a = VolumeId::from_hex(VOL_A_ID)?;
        let vol_b = VolumeId::from_hex(VOL_B_ID)?;
        block_admin.create(vol_a, epoch, cap)?;
        block_admin.grant(vol_a, epoch, vol_a_attachment)?;
        block_router.write_and_flush(
            Access {
                volume: vol_a,
                shard: block_shard,
                owner_epoch: epoch,
                attachment: vol_a_attachment,
            },
            0,
            &vec![0x5c; SECTOR_BYTES],
        )?;
        flush_approval_checkpoint(block_router.shard_for_volume(vol_a)?.runtime())?;
        block_admin.create(vol_b, epoch, cap)?;
        block_admin.grant(
            vol_b,
            epoch,
            Attachment {
                generation: 1,
                writer: [0xbb; 16],
            },
        )?;
        Ok(())
    })
    .await
    .map_err(|_| Error::backend_message("block volume seed worker failed"))??;

    let ppool = cluster.direct_peer_pool(PeerRole::Console, "owners-seed")?;
    let plat = contracts::table::PlatformTableClient::from_unified(Arc::new(
        ppool
            .table_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?
            .with_platform(),
    ));
    let owners_tid = plat.ensure_table(&console_owners_spec())?;
    for (id, own) in [(VOL_A_ID, "tenant-a"), (VOL_B_ID, "tenant-b")] {
        let mut item = Item::new();
        item.insert("resource_kind".into(), AttributeValue::S("volume".into()));
        item.insert("resource_id".into(), AttributeValue::S(id.to_owned()));
        item.insert(
            "val".into(),
            AttributeValue::B(
                format!(r#"{{"namespace":"{own}","tier":"nvme","storage_class":"gamja-nvme","owner":"{own}"}}"#)
                    .into_bytes(),
            ),
        );
        plat.tables().put_item(&PutItemReq {
            table_id: owners_tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    // Phase 1: Stack branch intake denial leaves agent member branches untouched + live GSI pagination.
    {
        let req = CreateStackReq {
            name: "iam-stack-1".into(),
            as_of: AsOfPoint::Latest,
            creation_token: None,
            members: vec![
                MemberSpec::new(MemberService::S3, "bucket-a"),
                MemberSpec::new(MemberService::S3, "bucket-b"),
            ],
        };
        let body = serde_json::to_value(&req).unwrap();
        let path = "/console/api/user/stack-branches";
        let bcli = ppool.branch_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?;
        let list_member_branches = || -> Result<usize> {
            let BranchRpcResp::Branches(members) =
                bcli.call(&BranchRpcReq::ListBranches { scope: None })?
            else {
                panic!("expected member branches from live agent");
            };
            Ok(members.len())
        };
        let full = (0..16)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        for suffix in [
            format!("?{full}&cursor=next"),
            format!("?{full}&prefix=restricted"),
            "?cursor=a&%63ursor=b".into(),
            "?limit=1&limit=2".into(),
            "/get?name=a&name=b".into(),
        ] {
            assert_eq!(
                a.get(&format!("{path}{suffix}")).await?.status,
                400,
                "{suffix}"
            );
            assert_eq!(list_member_branches()?, 0);
        }
        for (role, can_create, can_read_second, status, expected_members) in [
            ("stack-no-create", false, true, 403, 0_usize),
            ("stack-no-second-read", true, false, 403, 0),
            ("stack-full", true, true, 200, 2),
        ] {
            let mut grants = vec![
                json!({"Effect":"Allow","Action":s3::GET_OBJECT,"Resource":"arn:gamja:s3:::bucket-a/*"}),
            ];
            if can_create {
                grants.push(json!({"Effect":"Allow","Action":branch::LIST_BRANCHES,"Resource":stack_arn("", "root", "*")}));
                grants.push(json!({"Effect":"Allow","Action":branch::CREATE_BRANCH,"Resource":stack_arn("", "root", "iam-*")}));
            }
            if can_read_second {
                grants.push(json!({"Effect":"Allow","Action":s3::GET_OBJECT,"Resource":"arn:gamja:s3:::bucket-b/*"}));
            }
            upsert_role(
                authority,
                "root",
                role,
                TRUST_OIDC_TAGS,
                &json!({"Version":"2012-10-17","Statement":grants}).to_string(),
            )?;
            let session = login_role(role, role, "root", "a").await?;
            if !can_create {
                assert_eq!(session.get(path).await?.status, 403);
            }
            let response = session.post(path, &body).await?;
            assert_eq!(
                response.status,
                status,
                "{role}: {}",
                response.text().unwrap()
            );
            assert_eq!(list_member_branches()?, expected_members);
            if can_create && can_read_second {
                let created1: StackRef = response.json().unwrap();
                assert_eq!(created1.owner_principal, role);
                assert_eq!(
                    created1
                        .members
                        .iter()
                        .map(|m| m.resource.as_str())
                        .collect::<Vec<_>>(),
                    ["bucket-a", "bucket-b"]
                );
                let req2 = CreateStackReq {
                    name: "iam-stack-2".into(),
                    as_of: AsOfPoint::Latest,
                    creation_token: None,
                    members: vec![MemberSpec::new(MemberService::S3, "bucket-a")],
                };
                let created2: StackRef = session
                    .post(path, &serde_json::to_value(&req2).unwrap())
                    .await?
                    .json()
                    .unwrap();
                let url = format!("{path}?limit=1&prefix=iam-");
                let page1: Page<StackRef> = session.get(&url).await?.json().unwrap();
                assert_eq!(page1.items.len(), 1);
                let token = page1.next_cursor.expect("live pagination cursor");
                for invalid in [
                    format!("{url}&cursor=bad"),
                    format!("{path}?limit=1&prefix=other&cursor={token}"),
                ] {
                    assert_eq!(session.get(&invalid).await?.status, 400, "{invalid}");
                }
                let page2: Page<StackRef> = session
                    .get(&format!("{url}&cursor={token}"))
                    .await?
                    .json()
                    .unwrap();
                assert_eq!(page2.items.len(), 1);
                assert!(page2.next_cursor.is_none());
                let mut names = vec![page1.items[0].name.clone(), page2.items[0].name.clone()];
                names.sort();
                assert_eq!(names, [created1.name, created2.name]);
            }
        }
    }

    // Phase 2: User-space objects, files, registry, tables, and volumes isolation + COW snapshot restore.
    run_cases(
        &a,
        &format!(
            r#"
GET /console/api/user/endpoints | 200 | - | {{"s3":"{s3_url}"}}
GET /console/api/user/objects/summary?bucket=bucket-a | 200 | - | {{"soft_bytes":1000000}}
GET /console/api/user/objects/summary?bucket=bucket-b | 403
POST /console/api/user/objects/copy | 200 | {{"source_bucket":"bucket-a","source_key":"hello.txt","dest_bucket":"bucket-a","dest_key":"hello-copy.txt"}}
POST /console/api/user/files/rename | 400 | {{"share":"share-a","path":"notes/v1.txt","target":"../escape.txt"}}
POST /console/api/user/files/rename | 200 | {{"share":"share-a","path":"notes/v1.txt","target":"notes/v2.txt"}}
POST /console/api/user/registry/repositories | 403 | {{"repository":"team-a/app"}}
POST /console/api/user/registry/repositories | 403 | {{"repository":"team-b/app"}}
POST /console/api/user/tables | 200 | {{"name":"team_a_docs","partition_key":{{"name":"pk","kind":"S"}},"sort_key":{{"name":"sk","kind":"S"}},"vector_indexes":[{{"name":"emb_idx","vector_attr":"emb","dimension":4,"metric":"cosine","quantization":"f32"}}],"multi_vector_indexes":[{{"name":"mv_idx","attribute":"mv","dimensions":4,"metric":"cosine"}}]}}
POST /console/api/user/tables/team_a_docs/items/put | 200 | {{"item":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}},"title":{{"S":"hello"}},"old":{{"BOOL":true}},"exact":{{"N":"9007199254740993.125"}},"blobs":{{"BS":["AQ=="]}},"emb":{{"V":[0.1,0.2,0.3,0.4]}}}}}}
POST /console/api/user/tables/team_a_docs/items/query | 200 | {{"mode":"get","pk":"doc-1","sk":"v1"}} | {{"count":1}}
POST /console/api/user/tables/team_a_docs/items/update | 200 | {{"key":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}}}},"set":{{"title":{{"S":"u"}}}},"remove":["old"]}} | {{"attributes":{{"title":{{"S":"u"}},"exact":{{"N":"9007199254740993.125"}},"blobs":{{"BS":["AQ=="]}}}}}}
POST /console/api/user/tables/team_a_docs/hybrid-search | 200 | {{"dense_index":"emb_idx","dense_vector":[0.1,0.2,0.3,0.4],"top_k":5}}
POST /console/api/user/tables/team_a_docs/multivec-search | 200 | {{"index_name":"mv_idx","query_vectors":[[0.1,0.2,0.3,0.4]],"top_k":5}}
GET /console/api/user/volumes | 200 | - | {{"volumes":[{{"id":"{VOL_A_ID}","mount_state":"attached"}}]}}
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 403
"#
        ),
    )
    .await;
    run_cases(
        &b,
        &format!(
            r#"
GET /console/api/user/volumes | 200 | - | {{"volumes":[{{"id":"{VOL_B_ID}"}}]}}
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 200
POST /console/api/user/volumes/{VOL_B_ID}/snapshots | 403 | {{"name":"ro-denied"}}
POST /console/api/user/volumes/{VOL_B_ID}/snapshots/snap-1/restore | 403 | {{}}
POST /console/api/user/tables/team_a_docs/items/query | 403 | {{"mode":"scan","limit":10}}
"#
        ),
    )
    .await;
    assert!(
        obj_cli
            .head_object(DatasetId(bucket_a.dataset), "hello-copy.txt")
            .is_ok()
            && files_cli.lookup(notes, "v2.txt").is_ok()
            && a.get_ok("/console/api/user/tables").await?["tables"]
                .as_array()
                .unwrap()
                .len()
                == 1
            && b.get_ok("/console/api/user/tables").await?["tables"]
                .as_array()
                .unwrap()
                .is_empty()
    );
    let sid = a
        .post_ok(
            &format!("/console/api/user/volumes/{VOL_A_ID}/snapshots"),
            &json!({"name": "snap-1"}),
        )
        .await?["snap_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let block_router = cluster.agent.block_router().unwrap();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let vol_a = VolumeId::from_hex(VOL_A_ID)?;
        block_router.write_and_flush(
            Access {
                volume: vol_a,
                shard: ShardId(0),
                owner_epoch: OwnerEpoch(1),
                attachment: vol_a_attachment,
            },
            0,
            &vec![0x99; SECTOR_BYTES],
        )?;
        flush_approval_checkpoint(block_router.shard_for_volume(vol_a)?.runtime())
    })
    .await
    .map_err(|_| Error::backend_message("block overwrite worker failed"))??;
    run_cases(
        &a,
        &format!(
            r#"
POST /console/api/user/tables/team_a_docs/items/delete | 200 | {{"key":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}}}}}}
POST /console/api/user/tables/team_a_docs/delete | 200 | {{}}
POST /console/api/user/volumes/{VOL_A_ID}/snapshots/{sid}/restore | 409 | {{}}
"#
        ),
    )
    .await;
    let block_router = cluster.agent.block_router().unwrap();
    tokio::task::spawn_blocking(move || -> Result<()> {
        block_router.stripe_admin(ShardId(0)).revoke(
            VolumeId::from_hex(VOL_A_ID)?,
            OwnerEpoch(1),
            vol_a_attachment,
        )
    })
    .await
    .map_err(|_| Error::backend_message("block revoke worker failed"))??;
    let restored = a
        .post_ok(
            &format!("/console/api/user/volumes/{VOL_A_ID}/snapshots/{sid}/restore"),
            &json!({}),
        )
        .await?;
    assert_eq!(restored["ok"], true);
    assert_eq!(restored["restored_sectors"].as_u64(), Some(1));

    // Phase 3: Table branch and `as_of_ms` routing isolates from main, promotes, and fails closed.
    run_cases(
        &a,
        r#"
POST /console/api/user/tables | 200 | {"name":"team_a_orders","partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"String"}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}}
"#,
    )
    .await;
    let as_of_ts = model::time::now_ms();
    let ms_router = cluster.agent.microstore_router();
    tokio::task::spawn_blocking(move || -> Result<()> {
        for shard in ms_router.shards().iter() {
            let _ = shard.branch_store().record_timestamp(as_of_ts)?;
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::backend_message("timestamp cut worker failed"))??;
    run_cases(
        &a,
        &format!(
            r#"
POST /console/api/user/tables/team_a_orders/items/put | 400 | {{"item":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"mutated-hist"}}}},"as_of_ms":{as_of_ts}}}
POST /console/api/user/tables/team_a_orders/items/update | 400 | {{"key":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}}}},"as_of_ms":{as_of_ts},"set":{{"status":{{"S":"mutated-hist"}}}},"remove":[]}}
POST /console/api/user/tables/team_a_orders/items/delete | 400 | {{"key":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}}}},"as_of_ms":{as_of_ts}}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
"#
        ),
    )
    .await;
    let root = "/console/api/user/stack-branches";
    let scope = json!({"name":"orders","members":[{"service":"table","resource":"team_a_orders"}]});
    let mut create = scope.clone();
    create["as_of"] = json!({"kind":"latest"});
    let stack = a.post_ok(root, &create).await?;
    let branch_id = stack["members"][0]["branch_id"].as_str().unwrap();
    run_cases(
        &a,
        &format!(
            r#"
POST /console/api/user/tables/team_a_orders/items/put | 200 | {{"item":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-v2"}}}},"branch_name":"{branch_id}"}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {{"item":{{"pk":{{"S":"o2"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-only"}}}},"branch_name":"{branch_id}"}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o2","sk":"v1"}} | {{"count":0,"items":[]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1","branch_name":"{branch_id}"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-v2"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o2","sk":"v1","branch_name":"{branch_id}"}} | {{"count":1,"items":[{{"pk":{{"S":"o2"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-only"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"o1"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"o1","branch_name":"{branch_id}"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-v2"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"o1","as_of_ms":{as_of_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"scan","limit":10}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"scan","limit":10,"branch_name":"{branch_id}"}} | {{"count":2}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"scan","limit":10,"as_of_ms":{as_of_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/update | 200 | {{"key":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}}}},"branch_name":"{branch_id}","set":{{"status":{{"S":"branch-v3"}}}},"remove":[]}} | {{"ok":true,"attributes":{{"status":{{"S":"branch-v3"}}}}}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1","as_of_ms":{as_of_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
"#
        ),
    )
    .await;
    let (mut cur, mut pks) = (None::<String>, Vec::new());
    for want in [1u64, 1, 0] {
        let mut body = json!({"mode":"scan","limit":1,"branch_name":branch_id});
        if let Some(c) = cur.take() {
            body["cursor"] = json!(c);
        }
        let pg = a
            .post_ok("/console/api/user/tables/team_a_orders/items/query", &body)
            .await?;
        assert_eq!(pg["count"].as_u64(), Some(want));
        if want == 1 {
            pks.push(pg["items"][0]["pk"]["S"].as_str().unwrap().to_owned());
        }
        cur = pg["next_cursor"].as_str().map(str::to_owned);
    }
    pks.sort();
    assert_eq!(
        (pks.as_slice(), cur),
        (["o1".into(), "o2".into()].as_slice(), None)
    );
    run_cases(
        &a,
        &format!(
            r#"
POST /console/api/user/tables/team_a_orders/items/delete | 200 | {{"key":{{"pk":{{"S":"o2"}},"sk":{{"S":"v1"}}}},"branch_name":"{branch_id}"}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o2","sk":"v1","branch_name":"{branch_id}"}} | {{"count":0,"items":[]}}
"#
        ),
    )
    .await;
    let browser_body = json!({"operation":"page","request":{"collection":{"id":"Items","name":"Items","kind":"items","container_id":"team_a_orders"},"limit":25}});
    let page = a
        .send(
            Method::POST,
            "/console/api/user/tables/team_a_orders/items/query?browser=table",
            &[(BRANCH, branch_id)],
            Some(&browser_body),
        )
        .await?;
    assert_eq!(page.status, 200, "{:?}", page.text());
    assert_eq!(
        page.json::<Value>().unwrap()["rows"][0][2]["value"]["status"]["S"],
        "branch-v3"
    );
    assert_eq!(
        a.post(&format!("{root}/preview"), &json!({"PromoteBranch": scope}))
            .await?
            .status,
        400
    );
    let diff = a
        .post_ok(
            &format!("{root}/diff"),
            &json!({"DiffBranch": [scope, {"member": 0, "detail": true, "limit": 8}]}),
        )
        .await?;
    assert_eq!(
        diff["details"][0]["branch"]["Table"]["status"]["S"],
        "branch-v3"
    );
    assert_eq!(
        a.post_ok(
            &format!("{root}/preview"),
            &json!({"PreviewBranch": [scope, "Promote"]})
        )
        .await?["eligible"],
        true
    );
    assert_eq!(
        a.send(
            Method::GET,
            "/console/api/user/tables",
            &[(BRANCH, branch_id)],
            None
        )
        .await?
        .status,
        400
    );
    let promote = a
        .post(&format!("{root}/promote"), &json!({"PromoteBranch": scope}))
        .await?;
    assert_eq!(promote.status, 200, "{:?}", promote.text());
    run_cases(
        &a,
        r#"POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"branch-v3"}}]}"#,
    )
    .await;
    let ts_str = as_of_ts.to_string();
    let historical = (AS_OF, ts_str.as_str());
    let query = "/console/api/user/tables/team_a_orders/items/query";
    for (case, method, path, header, body, expected) in [
        (
            "retired branch after promote",
            Method::GET,
            "/console/api/user/tables",
            (BRANCH, branch_id),
            None,
            404,
        ),
        (
            "as-of on table list",
            Method::GET,
            "/console/api/user/tables",
            historical,
            None,
            400,
        ),
        (
            "as-of query",
            Method::POST,
            query,
            historical,
            Some(json!({"mode":"get","pk":"o1","sk":"v1"})),
            200,
        ),
        (
            "conflicting as-of",
            Method::POST,
            query,
            historical,
            Some(json!({"mode":"get","pk":"o1","sk":"v1","as_of_ms":9999})),
            400,
        ),
        (
            "as-of write",
            Method::POST,
            "/console/api/user/tables/team_a_orders/items/put",
            historical,
            Some(json!({"item":{"pk":"o3","sk":"v1","status":"blocked"}})),
            400,
        ),
        (
            "as-of catalog",
            Method::GET,
            "/console/api/user/catalog",
            historical,
            None,
            400,
        ),
    ] {
        let response = a.send(method, path, &[header], body.as_ref()).await?;
        assert_eq!(response.status, expected, "{case}: {path}");
    }

    // Exact sort-key identity across get/query on main, branch, as_of_ms, pagination, and schema errors.
    run_cases(
        &a,
        r#"
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"ws"},"sk":{"S":"v1"},"status":{"S":"main-trim"}}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"ws"},"sk":{"S":" v1 "},"status":{"S":"main-padded"}}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"ws"},"sk":{"S":" "},"status":{"S":"main-space"}}}
POST /console/api/user/tables | 200 | {"name":"team_a_pk","partition_key":{"name":"pk","kind":"String"}}
POST /console/api/user/tables/team_a_pk/items/put | 200 | {"item":{"pk":{"S":"p1"},"status":{"S":"pk-only"}}}
POST /console/api/user/tables | 200 | {"name":"team_a_num","partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}}
POST /console/api/user/tables/team_a_num/items/put | 200 | {"item":{"pk":{"S":"n1"},"sk":{"N":"1"},"status":{"S":"num-1"}}}
"#,
    )
    .await;
    let ws_ts = model::time::now_ms().max(as_of_ts + 1);
    let ms_router = cluster.agent.microstore_router();
    tokio::task::spawn_blocking(move || -> Result<()> {
        for shard in ms_router.shards().iter() {
            let _ = shard.branch_store().record_timestamp(ws_ts)?;
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::backend_message("ws timestamp cut worker failed"))??;
    let ws_branch = a.post_ok(root, &create).await?["members"][0]["branch_id"]
        .as_str()
        .unwrap()
        .to_owned();
    run_cases(
        &a,
        &format!(
            r#"
POST /console/api/user/tables/team_a_orders/items/put | 200 | {{"item":{{"pk":{{"S":"ws"}},"sk":{{"S":" v1 "}},"status":{{"S":"main-padded-v2"}}}}}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {{"item":{{"pk":{{"S":"ws"}},"sk":{{"S":" v1 "}},"status":{{"S":"branch-padded"}}}},"branch_name":"{ws_branch}"}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {{"item":{{"pk":{{"S":"ws"}},"sk":{{"S":" "}},"status":{{"S":"branch-space"}}}},"branch_name":"{ws_branch}"}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"ws","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":"v1"}},"status":{{"S":"main-trim"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"ws","sk":" v1 "}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" v1 "}},"status":{{"S":"main-padded-v2"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"ws","sk":" "}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" "}},"status":{{"S":"main-space"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"ws","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":"v1"}},"status":{{"S":"main-trim"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"ws","sk":" v1 "}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" v1 "}},"status":{{"S":"main-padded-v2"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"ws","sk":" "}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" "}},"status":{{"S":"main-space"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"ws","sk":" v1 ","branch_name":"{ws_branch}"}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" v1 "}},"status":{{"S":"branch-padded"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"ws","sk":" ","branch_name":"{ws_branch}"}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" "}},"status":{{"S":"branch-space"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"ws","sk":" v1 ","as_of_ms":{ws_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" v1 "}},"status":{{"S":"main-padded"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"ws","sk":" v1 ","as_of_ms":{ws_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" v1 "}},"status":{{"S":"main-padded"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"query","pk":"ws","sk":" ","as_of_ms":{ws_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"ws"}},"sk":{{"S":" "}},"status":{{"S":"main-space"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 400 | {{"mode":"get","pk":"ws"}}
POST /console/api/user/tables/team_a_pk/items/query | 400 | {{"mode":"get","pk":"p1","sk":"v1"}}
POST /console/api/user/tables/team_a_pk/items/query | 400 | {{"mode":"query","pk":"p1","sk":" "}}
POST /console/api/user/tables/team_a_num/items/query | 400 | {{"mode":"query","pk":"n1","sk":" "}}
POST /console/api/user/tables/team_a_num/items/query | 200 | {{"mode":"query","pk":"n1","sk":"1"}} | {{"count":1,"items":[{{"pk":{{"S":"n1"}},"sk":{{"N":"1"}},"status":{{"S":"num-1"}}}}]}}
"#
        ),
    )
    .await;
    let p1 = a
        .post_ok(query, &json!({"mode":"query","pk":"ws","limit":2}))
        .await?;
    let p2 = a
        .post_ok(
            query,
            &json!({"mode":"query","pk":"ws","limit":2,"cursor":p1["next_cursor"]}),
        )
        .await?;
    let mut sks: Vec<&str> = [
        p1["items"].as_array().unwrap(),
        p2["items"].as_array().unwrap(),
    ]
    .into_iter()
    .flatten()
    .map(|it| it["sk"]["S"].as_str().unwrap())
    .collect();
    sks.sort();
    assert_eq!(
        (
            p1["count"].as_u64(),
            p2["count"].as_u64(),
            p2["next_cursor"].is_null(),
            sks.as_slice()
        ),
        (Some(2), Some(1), true, [" ", " v1 ", "v1"].as_slice())
    );

    // Phase 4: Route IAM requirements across admin/user routes and tenant tags.
    upsert_role(
        authority,
        "root",
        "ops-viewer",
        TRUST_OIDC_TAGS,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cluster:Snapshot","cluster:ExternalAuthGet","storage:TriggerGc"],"Resource":"*"}]}"#,
    )?;
    upsert_role(
        authority,
        "root",
        "no-perms",
        TRUST_OIDC_TAGS,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}]}"#,
    )?;
    let ops = login_role("ops-viewer", "ops-user", "root", "ops").await?;
    let empty = login_role("no-perms", "empty-user", "root", "none").await?;
    run_cases(
        &ops,
        r#"
GET /console/api/snapshot | 200
GET /console/api/admin/auth/config | 200
POST /console/api/admin/ops/preview | 200 | {"op":{"action":"gc_trigger","target_node_id":"agent-1","mark_timeout_ms":5000,"dry_run":true}}
POST /console/api/admin/ops/preview | 403 | {"op":{"action":"node_cordon","target_node_id":"agent-1","reason":"maint"}}
GET /console/api/admin/audit | 403
GET /console/api/ops/telemetry | 403
GET /console/api/ops/doctor | 403
GET /console/api/admin/shield/status | 403
GET /console/api/hooks | 403
GET /console/api/admin/branches | 403
GET /console/api/admin/projections | 403
GET /console/api/admin/autorag | 403
GET /console/api/user/tables | 403
GET /console/api/user/volumes | 403
"#,
    )
    .await;
    run_cases(
        &empty,
        r#"
GET /console/api/snapshot | 403
GET /console/api/cluster/snapshot | 403
GET /console/api/admin/auth/config | 403
GET /console/api/admin/audit | 403
GET /console/api/ops/doctor | 403
GET /console/api/user/endpoints | 403
GET /console/api/user/tables | 403
GET /console/api/user/volumes | 403
GET /console/api/user/projections | 403
GET /console/api/user/stack-branches | 403
GET /console/api/user/autorag | 403
GET /console/api/user/objects/summary?bucket=bucket-a | 403
POST /console/api/user/tables | 403 | {"name":"team_a_blocked","partition_key":{"name":"pk","kind":"S"}}
"#,
    )
    .await;
    run_cases(
        &a,
        &format!(
            r#"
GET /console/api/user/objects/summary?bucket=bucket-a | 200
GET /console/api/user/objects/summary?bucket=bucket-b | 403
POST /console/api/user/tables | 200 | {{"name":"team_a_wp3b","partition_key":{{"name":"pk","kind":"S"}}}}
POST /console/api/user/tables | 403 | {{"name":"team_b_wp3b","partition_key":{{"name":"pk","kind":"S"}}}}
GET /console/api/user/volumes/{VOL_A_ID}/snapshots | 200
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 403
POST /console/api/user/projections/create | 200 | {{"projection_id":"proj-wp3b-a","export_path":"/s3/wp3b-a","source":{{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}}}
POST /console/api/user/projections/create | 403 | {{"projection_id":"proj-wp3b-b","export_path":"/s3/wp3b-b","source":{{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}}}
POST /console/api/user/projections/proj-wp3b-a/delete | 200 | {{}}
POST /console/api/user/tables/team_a_wp3b/delete | 200 | {{}}
"#
        ),
    )
    .await;

    // Phase 5: Tenant RAG Playground E2E (auto-index, 128->129, retrieval, replay, authz).
    let (ds, rb) = (DatasetId(bucket_a.dataset), json!({"bucket":"bucket-a"}));
    let rec = "/console/api/user/autorag/bucket/reconcile";
    let hs = "/console/api/user/tables/rag.bucket-a/hybrid-search";
    run_cases(&a, r#"POST /console/api/user/autorag/provider/create | 200 | {"CreateEmbeddingProvider":{"provider_id":"offline","kind":{"Deterministic":{"version":"V1","seed":17}},"dims":64,"max_input_tokens":8192}}"#).await;
    let raft = "raft consensus leader election quorum log replication";
    run_cases(&a, r#"POST /console/api/user/autorag/bucket/put | 200 | {"bucket":"bucket-a","enabled":true,"provider_id":"offline","sparse_bm25":true,"include_suffixes":[".md"]} | {"target_table":"rag.bucket-a"}"#).await;
    let put =
        |k: &str, v: &[u8]| obj_cli.put_object_bytes(ds, k, v, model::ObjectCondition::Any, &[]);
    put("docs/raft.md", raft.as_bytes())?;
    put("docs/b.md", b"nvme")?;
    put("docs/c.md", b"oidc")?;
    let e1 = a.post_ok(rec, &rb).await?;
    let status = "/console/api/user/autorag/bucket/get";
    let g1 = a.post_ok(status, &rb).await?;
    assert!(e1["enqueued_missing_or_stale"].as_u64().unwrap() <= 3);
    // Status counts publications. The completed reconcile must expose one row per short document.
    let scan = "/console/api/user/tables/rag.bucket-a/items/query";
    let page = a.post_ok(scan, &json!({"mode":"scan","limit":4})).await?;
    assert!(page["next_cursor"].is_null());
    let mut keys = Vec::new();
    for item in page["items"].as_array().unwrap() {
        assert_eq!(item["bucket"]["S"], "bucket-a");
        keys.push(item["object_key"]["S"].as_str().unwrap());
    }
    keys.sort_unstable();
    assert_eq!(keys, ["docs/b.md", "docs/c.md", "docs/raft.md"]);
    let ms = cluster.agent.microstore_router();
    let st = || {
        ms.shards()
            .iter()
            .try_for_each(|s| s.runtime().settle_all_pending_objects())
    };
    for i in 0..contracts::MAX_OBJECT_BATCH - 5 {
        put(&format!("p/{i:03}.txt"), b"")?;
        if i % 32 == 31 || i + 1 == contracts::MAX_OBJECT_BATCH - 5 {
            tokio::task::block_in_place(st)?;
        }
    }
    run_cases(&a, r#"POST /console/api/user/autorag/bucket/reconcile | 200 | {"bucket":"bucket-a"} | {"enqueued_missing_or_stale":0}"#).await;
    put("p/overflow.md", b"overflowsentinel")?;
    tokio::task::block_in_place(st)?;
    let overflow = a.post_ok(rec, &rb).await?;
    assert!(overflow["enqueued_missing_or_stale"].as_u64().unwrap() <= 1);
    run_cases(&a, r#"POST /console/api/user/autorag/bucket/reconcile | 200 | {"bucket":"bucket-a"} | {"enqueued_missing_or_stale":0}"#).await;
    let ts = a.get_ok("/console/api/user/tables").await?;
    let tb = ts["tables"].as_array().unwrap();
    let serving = tb.iter().find(|t| t["name"] == "rag.bucket-a").unwrap();
    let si = &serving["sparse_indexes"][0]["name"];
    let q = json!({"sparse_index":si,"text_query":"raft consensus quorum","top_k":3,"include_item":true,"explain":true});
    let (r1, r2) = (a.post_ok(hs, &q).await?, a.post_ok(hs, &q).await?);
    let dense = &serving["vector_indexes"][0]["name"];
    let mut query = json!({"dense_index":dense,"text_query":raft,"top_k":3});
    let explicit = json!({"dense_index":dense,"dense_vector":vec![0.1;64],"top_k":3});
    assert!(a.post_ok(hs, &explicit).await?.get("embedding").is_none());
    let first = a.post_ok(hs, &query).await?;
    assert_eq!(first["embedding"]["provider_id"], "offline");
    query["sparse_index"] = si.clone();
    let hit = a.post_ok(hs, &query).await?;
    assert_eq!(hit["embedding"]["cached"], true);
    assert_eq!(hit["embedding"]["generation"], g1["generation"]);
    let top = &hit["items"][0];
    assert_eq!(top["item"]["object_key"]["S"], "docs/raft.md");
    assert!(top["score"].is_number() && top["dense_rank"] == 1 && top["sparse_rank"] == 1);
    let ov = a.post_ok(hs, &json!({"sparse_index":si,"text_query":"overflowsentinel","top_k":3,"include_item":true})).await?;
    let (i1, i2) = (&r1["items"][0], &r2["items"][0]);
    assert_eq!(i1["item"]["object_key"]["S"], "docs/raft.md");
    assert_eq!(ov["items"][0]["item"]["object_key"]["S"], "p/overflow.md");
    assert_eq!((&i1["key"], &i1["score"]), (&i2["key"], &i2["score"]));
    let pb = json!({"bucket":"bucket-a","key":"docs/raft.md","method":"GET","expires_secs":300});
    let u = a.post_ok("/console/api/user/objects/presign", &pb).await?;
    let dl = cluster
        .edge_client
        .send(HttpRequest::new(Method::GET, u["url"].as_str().unwrap()))
        .await
        .unwrap();
    assert_eq!((dl.status.as_u16(), dl.text().unwrap()), (200, raft));
    let bc = format!("POST {hs} | 403 | {q}\nPOST /console/api/user/objects/presign | 403 | {pb}");
    run_cases(&b, &bc).await;
    run_cases(&a, &format!("POST {hs} | 400 | {{\"dense_index\":\"missing_idx\",\"dense_vector\":[0.1,0.2],\"top_k\":3}}")).await;
    for (h, s) in [((BRANCH, "feat-x"), 404), (historical, 400)] {
        assert_eq!(a.send(Method::POST, hs, &[h], Some(&q)).await?.status, s);
    }
    // Unfinished creation intent: delete (write guard) and reconcile + waiting writer must not deadlock.
    {
        use contracts::auto_rag::{BucketAutoIndexCreationIntent, PolicyBinding, SourceOwner};
        let (rag_rt, mut b_pol) = cluster
            .agent
            .table_router()
            .unwrap()
            .all_shard_engines()?
            .into_iter()
            .find_map(|rt| {
                rt.auto_rag()
                    .get_policy("bucket.bucket-a")
                    .ok()?
                    .map(|p| (rt, p))
            })
            .expect("autorag authority shard");
        let rag_w = table::auto_rag::AutoRagWorker::zero_egress(rag_rt.engine().clone());
        let mut b_inst = bucket_b.bucket_instance()?;
        b_inst.owner_generation = authority
            .authz_store()
            .get_bucket_owner("bucket-b")?
            .unwrap()
            .generation;
        (b_pol.policy_id, b_pol.source_bucket, b_pol.target_table) = (
            "bucket.bucket-b".into(),
            "bucket-b".into(),
            "rag.bucket-b".into(),
        );
        b_pol.source_owner = Some(SourceOwner::verified("tenant-b".into(), b_inst)?);
        let seed_intent = || -> Result<()> {
            let mut p = b_pol.clone();
            p.binding = Some(PolicyBinding::new(p.binding.unwrap().owner)?);
            rag_w.upsert_policy(&p)?;
            rag_w.put_bucket_creation_intent(
                "bucket-b",
                &BucketAutoIndexCreationIntent {
                    target_table: p.target_table.clone(),
                    incarnation: contracts::table::allocate_table_incarnation(),
                    provider_fingerprint: p.provider_fingerprint(),
                },
            )
        };
        tokio::task::block_in_place(|| -> Result<()> {
            let ar = rag_rt.auto_rag();
            seed_intent()?;
            ar.delete_bucket_auto_index("bucket-b")?;
            assert!(ar.get_policy("bucket.bucket-b")?.is_none());
            seed_intent()?;
            let (w_res, r_res) = std::thread::scope(|s| {
                let w = s.spawn(|| ar.delete_policy("bucket.bucket-b"));
                let r = ar.reconcile_bucket_auto_index("bucket-b");
                (w.join().expect("writer"), r)
            });
            assert!(
                w_res.is_ok() && matches!(r_res, Ok(_) | Err(Error::NotFound | Error::Conflict(_)))
            );
            assert!(matches!(
                ar.delete_bucket_auto_index("bucket-b"),
                Ok(()) | Err(Error::NotFound)
            ));
            Ok(())
        })?;
    }
    let role =
        |policy: &str| upsert_role(authority, "root", "a-playground", TRUST_OIDC_TAGS, policy);
    let invoke = "rag:InvokeEmbeddingProvider";
    let search = "gamjavector:HybridSearch";
    let actions = ["tables-console:Query", search, invoke, "sts:AssumeRole"];
    let allow = |n: usize| json!({"Effect":"Allow","Action":&actions[..n],"Resource":"*"});
    let grants = allow(actions.len());
    role(&json!({"Version":"2012-10-17","Statement":[grants]}).to_string())?;
    let login = idp.login(authority).await?;
    let cookie = ConsoleSession {
        cookie: Some(format!("gamja_session={}", login.cookie)),
        csrf: Some(login.csrf_token.clone()),
        ..adm
    };
    let output = cookie.post_ok(hs, &query).await?;
    assert_eq!(output["items"], hit["items"]);
    assert!(!output.to_string().contains("ASIA"));
    run_cases(&cookie,r#"POST /console/api/user/sts/credentials | 400 | {"duration_secs":900,"scope":"hybrid-search"}"#).await;
    let target = transport::DescribeTableRequest::by_name("rag.bucket-a");
    let schema = ctrl_cli.describe_table(&target)?.schema;
    let (c, t, region) = (&login.cookie, &login.csrf_token, "us-east-1");
    let lease = user_auth
        .lease_hybrid_search(c, t, region, &schema, dense.as_str())
        .await?;
    let key = lease.credentials().access_key_id.clone();
    let signing = user_auth.signing_session(&key).await?.unwrap();
    use contracts::authz::Arn;
    assert!(!signing.allows(search, &Arn::table(region, "root", "other").to_gamja_arn())?);
    let other = Arn::rag_provider(region, "root", "other").to_gamja_arn();
    assert!(!signing.allows(invoke, &other)?);
    drop(lease);
    let deny = json!({"Effect":"Deny","Action":invoke,"Resource":"*"});
    for (statements, missing) in [
        (json!([grants, deny]), invoke),
        (json!([allow(1)]), search),
        (json!([allow(2)]), invoke),
    ] {
        role(&json!({"Version":"2012-10-17","Statement":statements}).to_string())?;
        user_auth.sync_authz_epoch()?;
        let denied = cookie.post(hs, &query).await?;
        assert_eq!(denied.status, 403);
        assert!(denied.text().unwrap().contains(missing));
    }
    assert!(user_auth.signing_session(&key).await?.is_none());
    e.stop().await;
    assert_eq!(cookie.post(hs, &q).await?.status, 502);
    authority.logout(&login.cookie, &login.csrf_token).await?;
    assert_eq!(cookie.post(hs, &query).await?.status, 401);
    tg.shutdown().await?;
    let _ = s3_gw.shutdown().await;

    idp.shutdown().await;
    let _ = (&user_auth, &plat, owners_tid);

    let _ = user.shutdown().await;
    let _ = admin.shutdown().await;
    cluster.shutdown().await;
    Ok(())
}
