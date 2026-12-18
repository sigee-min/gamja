//! Real-service Console E2E suites executing against live `gamja-controller`,
//! `gamja-agent`, `gamja-console-admin`, and `gamja-console-user`.

use crate::cluster::{prepare, sign_and_write_leaf};
use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    test_support::MockOidcIdp,
};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, NodeState},
    auto_rag::{
        CreateAutoRagPolicyReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp, PolicyMutation},
    },
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::{AsOfPoint, BranchId, BranchScope, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    branch_stack::{CreateStackReq, MemberService, MemberSpec, Page, StackRef, stack_arn},
    containers::{Create, Directory, Kind as ContainerKind},
    controller::{AgentRecord, AuditListReply, PeerRole, verify_audit_chain},
    embedding::{EmbeddingProviderSpec, ProviderRequest},
    files::{
        FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesWriteIoPort,
    },
    headers::{AS_OF, BRANCH},
    iam_actions::{branch, s3},
    ops::{TenantQuota, WorkloadOidcIssuerConfig},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    routing::{OwnerEpoch, ShardId},
    security_shield::ShieldStatusReply,
    table::{
        AttributeValue, Item, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort, TableSpec,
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
const TRUST_OIDC: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#;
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
                "Resource": "arn:aws:dynamodb:*:*:table/team_${aws:PrincipalTag/tenant_suffix}_*"
            },
            {
                "Effect": "Allow", "Action": volume_actions,
                "Resource": "arn:gamja:volumes::${aws:PrincipalTag/tenant_id}:volume/*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "branch:*", "storage:ProjectionList", "storage:ProjectionManage",
                    "storage:AutoRagList", "storage:AutoRagManage", "rag:GetEmbeddingProvider"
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
        let (cert, key) =
            Self::sign_leaf_bytes(&self.ca, self.next_serial(), PeerRole::Console, "cat-seed")?;
        let catalog = CatalogClient::with_tls(
            ClientConfig::mtls(self.agent.rpc_addr()),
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

    pub fn create_user_table(
        &self,
        name: &str,
        namespace: &str,
    ) -> Result<contracts::table::TableSchema> {
        let ctrl = self.controller_client(PeerRole::Console, "tbl-seed")?;
        let spec: TableSpec = serde_json::from_value(json!({
            "name": name,
            "ownership": { "User": { "namespace": namespace } },
            "key_schema": { "partition_key": { "name": "pk", "kind": "String" }, "sort_key": null },
            "lsis": [], "gsis": [], "vector_indexes": [], "sparse_indexes": [],
            "payload_indexes": [], "multi_vector_indexes": [], "ttl": null,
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
    sess.post_ok(
        "/console/api/admin/ops",
        &j(&format!(
            r#"{{"op":{op},"confirmation_token":"{}","confirm_target":"{}"}}"#,
            pv["confirmation_token"].as_str().unwrap(),
            pv["expected_confirmation"].as_str().unwrap()
        )),
    )
    .await
    .unwrap()
}

async fn run_cases(sess: &ConsoleSession, spec: &str) {
    for line in spec.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut p = line.split(" | ");
        let (m, path) = p.next().unwrap().split_once(' ').unwrap();
        let codes: Vec<u16> = p
            .next()
            .unwrap()
            .split('|')
            .map(|c| c.parse().unwrap())
            .collect();
        let body = p.next().filter(|s| !s.is_empty() && *s != "-").map(j);
        let r = sess
            .send(m.parse().unwrap(), path, &[], body.as_ref())
            .await
            .unwrap();
        let (st, txt) = (r.status.as_u16(), r.text().unwrap());
        assert!(
            codes.contains(&st),
            "{m} {path}: got {st}, expected {codes:?}: {txt}"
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
                    "replica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"primary\"\nterm=4\ncatchup_directory={:?}\nmax_catchup_bytes=16777216\nrpc_timeout_ms=2000\n[reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n",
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

            let (cat_c, cat_k) =
                ConsoleCluster::sign_leaf_bytes(&ca, 13, PeerRole::Console, "direct-seed")?;
            let catalog = CatalogClient::with_tls(
                ClientConfig::mtls(agent.rpc_addr()),
                ca.cert_pem().as_bytes(),
                &cat_c,
                &cat_k,
            )?;
            let _ = catalog.create(Create {
                kind: ContainerKind::Bucket,
                name: "photos".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })?;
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
            r#"{{"action":"repl_promote","target_node_id":"agent-direct-1","group":"{ghex}","new_term":5,"min_required_order":0}}"#
        ),
        format!(
            r#"{{"action":"repl_step_down","target_node_id":"agent-direct-1","group":"{ghex}","expected_term":5}}"#
        ),
    ] {
        assert_eq!(exec_op(&adm, &op).await["ok"], true, "op failed: {op}");
    }

    let agent_admin = agent.agent_admin();
    let (tel_fenced, tel_resumed) = tokio::task::spawn_blocking(move || -> Result<_> {
        let fenced = agent_admin.telemetry()?;
        assert!(fenced.status.replication.as_ref().unwrap().fenced);
        let _ = agent_admin.promote_term(contracts::agent::PromoteTermRequest {
            group: ReplicaGroupId([0x44; 16]),
            new_term: AuthorityTerm(6),
            min_required_order: 0,
            peers: vec![],
            force_subquorum: false,
        })?;
        let resumed = agent_admin.telemetry()?;
        Ok((fenced, resumed))
    })
    .await
    .map_err(|_| Error::backend_message("telemetry worker failed"))??;
    assert!(tel_fenced.status.disk.gc_runs_total >= 1);
    assert_eq!(tel_fenced.status.node_state, NodeState::Fenced);
    assert_eq!(tel_fenced.status.last_term, AuthorityTerm(5));
    assert_eq!(tel_resumed.status.node_state, NodeState::Active);
    assert_eq!(tel_resumed.status.last_term, AuthorityTerm(6));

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
    let user = cluster
        .start_user("console-user-e2e", &origin, pw, set_endpoints)
        .await?;
    let authority = admin.authority().unwrap();
    let user_auth = user.authority().unwrap();
    let adm =
        ConsoleSession::login_local(cluster.edge_client.clone(), admin.http_addr(), &origin, pw)
            .await?
            .with_user_addr(user.http_addr());

    // Phase 0: Admin branch, projection, ops, and shield lifecycles.
    Box::pin(exercise_admin_stateful_lifecycles(
        &cluster, authority, &adm,
    ))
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
    let bucket_a = cluster.create_owned_bucket(authority, "bucket-a", "tenant-a")?;
    let _bucket_b = cluster.create_owned_bucket(authority, "bucket-b", "tenant-b")?;
    let (seed_c, seed_k) = ConsoleCluster::sign_leaf_bytes(
        &cluster.ca,
        cluster.next_serial(),
        PeerRole::Console,
        "e2e-seed",
    )?;
    let catalog = CatalogClient::with_tls(
        ClientConfig::mtls(cluster.agent.rpc_addr()),
        cluster.ca.cert_pem().as_bytes(),
        &seed_c,
        &seed_k,
    )?;
    let share_a = catalog.create(Create {
        kind: ContainerKind::Share,
        name: "share-a".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let _share_b = catalog.create(Create {
        kind: ContainerKind::Share,
        name: "share-b".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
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
        "tenant_id": "bucket-a", "soft_bytes": 1_000_000, "hard_bytes": 2_000_000,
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
GET /console/api/user/endpoints | 200 | - | {{"s3":"https://s3.wave25.test"}}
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
POST /console/api/user/tables/team_a_orders/items/update | 200 | {{"key":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}}}},"branch_name":"{branch_id}","set":{{"status":{{"S":"branch-v3"}}}},"remove":[]}} | {{"ok":true,"attributes":{{"status":{{"S":"branch-v3"}}}}}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1","as_of_ms":{as_of_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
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

    // Phase 5-6: Multi-tenant identity-derived branch, projection, and Auto-RAG isolation + CAS.
    idp.shutdown().await;
    Box::pin(exercise_identity_isolation_and_autorag_cas(
        &cluster,
        authority,
        user_auth,
        user.http_addr(),
        &origin,
        &adm,
        &plat,
        owners_tid,
    ))
    .await?;

    let _ = user.shutdown().await;
    let _ = admin.shutdown().await;
    cluster.shutdown().await;
    Ok(())
}

async fn exercise_admin_stateful_lifecycles(
    cluster: &ConsoleCluster,
    authority: &Arc<auth::Authority>,
    adm: &ConsoleSession,
) -> Result<()> {
    let _orders = cluster.create_user_table("orders", "root")?;
    let c1 = adm
        .post_ok(
            "/console/api/admin/branches",
            &j(r#"{"branch_id":"exp/t1","scope":{"kind":"table","target":"orders"}}"#),
        )
        .await?;
    assert_eq!(c1["status"], "active");
    let base_gen = c1["base_generation"].as_u64().unwrap();
    let latest_gen = adm
        .post_ok(
            "/console/api/admin/branches/resolve-as-of",
            &j(r#"{"as_of":{"kind":"latest"}}"#),
        )
        .await?["generation"]
        .as_u64()
        .unwrap();
    assert!(latest_gen >= 1);
    run_cases(
        adm,
        &format!(
            r#"
POST /console/api/admin/branches | 200 | {{"branch_id":"exp/t1-sub","parent_branch":"exp/t1","scope":{{"kind":"table","target":"orders"}},"as_of":{{"kind":"generation","value":{base_gen}}}}} | {{"base_generation":{base_gen}}}
POST /console/api/admin/branches/delete | 409 | {{"branch_id":"exp/t1"}}
POST /console/api/admin/branches/resolve-as-of | 200 | {{"generation":{latest_gen}}} | {{"generation":{latest_gen}}}
POST /console/api/admin/branches/resolve-as-of | 404 | {{"generation":999999}}
POST /console/api/admin/branches/diff | 200 | {{"source_branch":"exp/t1-sub","target_branch":"main","limit":64}}
POST /console/api/admin/branches/merge | 200 | {{"source_branch":"exp/t1-sub","target_branch":"main","strategy":"fail_on_conflict"}} | {{"strategy":"fail_on_conflict"}}
POST /console/api/admin/branches/delete | 200 | {{"branch_id":"exp/t1-sub"}}
POST /console/api/admin/branches/delete | 200 | {{"branch_id":"exp/t1"}}
"#
        ),
    )
    .await;
    assert!(
        adm.get_ok("/console/api/admin/branches").await?["branches"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let _bucket_proj = cluster.create_owned_bucket(authority, "bucket-proj", "root")?;
    let pol = r#"{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":24,"min_burst_bytes":524288,"window_secs":20,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":3600,"exempt_principals":[],"exempt_buckets":[]}"#;
    let seal = r#"{"lock_id":"worm-1","scope":"bucket:bucket-proj","snapshot_id":"snap-1","base_generation":1,"retain_secs":3600,"principal_id":"alice","reason":"test"}"#;
    run_cases(
        adm,
        &format!(
            r#"
POST /console/api/admin/projections/create | 200 | {{"projection_id":"proj-live-1","export_path":"/s3/proj-live","source":{{"kind":"s3_bucket","bucket":"bucket-proj","prefix":""}}}} | {{"copied_bytes":0}}
POST /console/api/admin/projections/create | 409 | {{"projection_id":"proj-live-1","export_path":"/s3/proj-live","source":{{"kind":"s3_bucket","bucket":"bucket-proj","prefix":""}}}}
GET /console/api/admin/projections?source_kind=s3_bucket | 200 | - | {{"projections":[{{"projection_id":"proj-live-1"}}]}}
POST /console/api/admin/projections/proj-live-1/delete | 200 | {{}}
POST /console/api/ops/quotas | 200 | {{"tenant_id":"bucket-proj","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80}}
GET /console/api/ops/quotas | 200 | - | {{"quotas":[{{"tenant_id":"bucket-proj"}}]}}
POST /console/api/ops/ilm | 200 | {{"policy_id":"ilm-1","dataset":"bucket-proj","rules":[{{"id":"r1","prefix":"logs/","action":{{"action":"expire","after_days":7}},"enabled":true}}],"updated_at_ms":1}}
GET /console/api/ops/ilm | 200 | - | {{"policies":[{{"policy_id":"ilm-1"}}]}}
POST /console/api/ops/backups/schedules | 200 | {{"schedule_id":"sched-1","dataset":"bucket-proj","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true}}
GET /console/api/ops/backups/schedules | 200 | - | {{"schedules":[{{"schedule_id":"sched-1"}}]}}
POST /console/api/admin/shield/policy | 200 | {{"expected_policy_revision":0,"policy":{pol}}}
POST /console/api/admin/shield/policy | 409 | {{"expected_policy_revision":0,"policy":{pol}}}
POST /console/api/admin/shield/worm/seal | 200 | {seal} | {{"lock_id":"worm-1"}}
POST /console/api/admin/shield/worm/seal | 409 | {seal}
POST /console/api/admin/shield/worm/restore | 200 | {{"lock_id":"worm-1","reason":"verify"}} | {{"restored":true,"target_generation":1}}
POST /console/api/admin/shield/quarantine | 200 | {{"principal_id":"alice","reason":"burst"}}
"#
        ),
    )
    .await;
    assert!(
        adm.get_ok("/console/api/admin/projections").await?["projections"]
            .as_array()
            .unwrap()
            .is_empty()
            && adm.get("/console/api/events/stream?once=1").await?.status == 200
            && authority.is_quarantined("alice")
    );
    let status: ShieldStatusReply = adm.get("/console/api/admin/shield/status").await?.json()?;
    assert!(
        status.quarantined_principals.len() == 1
            && status.quarantined_principals[0].target.principal_id == "alice"
    );
    adm.post_ok(
        "/console/api/admin/shield/unquarantine",
        &j(r#"{"principal_id":"alice"}"#),
    )
    .await?;
    assert!(!authority.is_quarantined("alice"));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn exercise_identity_isolation_and_autorag_cas(
    cluster: &ConsoleCluster,
    authority: &Arc<auth::Authority>,
    user_auth: &Arc<auth::Authority>,
    user_addr: std::net::SocketAddr,
    origin: &str,
    adm: &ConsoleSession,
    plat: &contracts::table::PlatformTableClient,
    owners_tid: contracts::table::TableId,
) -> Result<()> {
    let ppool = cluster.direct_peer_pool(PeerRole::Console, "legacy-branch")?;
    let idp_a = MockOidcIdp::builder().ed25519([21; 32], "k1").start().await;
    let idp_b = MockOidcIdp::builder().ed25519([22; 32], "k1").start().await;
    authority
        .replace_workload_oidc_issuers(vec![
            WorkloadOidcIssuerConfig {
                name: "idp-a".into(),
                issuer_url: idp_a.issuer.clone(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                enabled: true,
                ..Default::default()
            },
            WorkloadOidcIssuerConfig {
                name: "idp-b".into(),
                issuer_url: idp_b.issuer.clone(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                enabled: true,
                ..Default::default()
            },
        ])
        .await?;
    for (b, owner) in [("shared-bucket", "tenant-a"), ("public-bucket", "root")] {
        cluster.create_owned_bucket(authority, b, owner)?;
    }
    for (tbl, owner) in [
        ("team_a_rag", "tenant-a"),
        ("team_b_rag", "tenant-b"),
        ("chunks", "root"),
    ] {
        cluster.create_user_table(tbl, owner)?;
    }
    cluster.create_embedding_provider(
        "tenant-a",
        EmbeddingProviderSpec::deterministic("offline", 4, 42),
    )?;
    for ns in ["tenant-a", "tenant-b"] {
        authority.authz_store().upsert_namespace(
            &ActorAuthority::root(),
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }
    for (ns, role, policy) in [
        (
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
        ),
        (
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
        ),
        (
            "tenant-b",
            "no-branch-b",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]},
                {"Effect":"Allow","Action":"tables-console:*","Resource":"*"}
            ]}"#,
        ),
        (
            "root",
            "rag-user",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":["storage:AutoRagList","storage:AutoRagManage","tables-console:Write","tables-console:Query"],"Resource":"*"},
                {"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:gamja:s3:::public-bucket","arn:gamja:s3:::public-bucket/*"]}
            ]}"#,
        ),
    ] {
        upsert_role(authority, ns, role, TRUST_OIDC, policy)?;
    }
    authority.sync_authz_epoch()?;
    user_auth.sync_authz_epoch()?;

    let login_u = async |idp: &MockOidcIdp,
                         role_arn: &str,
                         sub: &str,
                         tid: &str,
                         sfx: &str|
           -> Result<ConsoleSession> {
        let jwt = sign_tenant_jwt(idp, sub, tid, sfx, false);
        cluster
            .login_web_identity(user_auth, user_addr, None, origin, role_arn, &jwt, sub)
            .await
    };
    let sess_a = login_u(
        &idp_a,
        "arn:gamja:iam::tenant-a:role/dev-a",
        "alice",
        "tenant-a",
        "a",
    )
    .await?;
    let sess_b = login_u(
        &idp_a,
        "arn:gamja:iam::tenant-b:role/dev-b",
        "bob",
        "tenant-b",
        "b",
    )
    .await?;
    let sess_b_same_name = login_u(
        &idp_a,
        "arn:gamja:iam::tenant-b:role/dev-b",
        "alice",
        "tenant-b",
        "b",
    )
    .await?;
    let sess_b_other_idp = login_u(
        &idp_b,
        "arn:gamja:iam::tenant-b:role/dev-b",
        "bob",
        "tenant-b",
        "b",
    )
    .await?;
    let sess_no_branch_b = login_u(
        &idp_a,
        "arn:gamja:iam::tenant-b:role/no-branch-b",
        "bob-limited",
        "tenant-b",
        "b",
    )
    .await?;

    let branch_a = sess_a
        .post_ok("/console/api/user/stack-branches", &json!({"name":"iso-a","as_of":{"kind":"latest"},"members":[{"service":"s3","resource":"bucket-a"}]}))
        .await?["members"][0]["branch_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let branch_b = sess_b
        .post_ok("/console/api/user/stack-branches", &json!({"name":"iso-b","as_of":{"kind":"latest"},"members":[{"service":"s3","resource":"shared-bucket"}]}))
        .await?["members"][0]["branch_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let branch_cli = ppool.branch_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?;
    let BranchRpcResp::CreatedBranch(_) =
        branch_cli.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: BranchId::parse("legacy-shared")?,
            parent_branch: None,
            scope: BranchScope::Bucket("shared-bucket".into()),
            as_of: Some(AsOfPoint::Latest),
            owner: None,
        }))?
    else {
        panic!("expected CreatedBranch");
    };

    for (label, sess, target_branch) in [
        (
            "same display different namespace",
            &sess_b_same_name,
            branch_a.as_str(),
        ),
        (
            "same subject different issuer",
            &sess_b_other_idp,
            branch_b.as_str(),
        ),
        ("unowned legacy branch", &sess_b, "legacy-shared"),
        ("cross-tenant branch", &sess_b, branch_a.as_str()),
        (
            "no branch IAM permission",
            &sess_no_branch_b,
            branch_b.as_str(),
        ),
    ] {
        assert_eq!(
            sess.send(
                Method::GET,
                "/console/api/user/tables",
                &[(BRANCH, target_branch)],
                None
            )
            .await?
            .status,
            403,
            "{label}"
        );
    }
    assert_eq!(
        cluster
            .edge_client
            .send(
                HttpRequest::get(format!("https://{user_addr}/console/api/user/tables"))
                    .header("x-forwarded-proto", "https")?
                    .header(BRANCH, &branch_a)?,
            )
            .await?
            .status,
        401
    );

    run_cases(
        &sess_a,
        &format!(
            r#"
POST /console/api/user/projections/create | 403 | {{"projection_id":"px","export_path":"/s3/b","source":{{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}}}
POST /console/api/user/projections/create | 403 | {{"projection_id":"px","export_path":"/oci/b","source":{{"kind":"oci_repository_tag","repository":"team-b/app","reference":"latest"}}}}
POST /console/api/user/projections/create | 403 | {{"projection_id":"px","export_path":"/s3/s","source":{{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}},"rbac":{{"owner_principal":"bob","allowed_principals":[],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true}}}}
POST /console/api/user/projections/create | 200 | {{"projection_id":"proj-a-s3","export_path":"/s3/bucket-a","source":{{"kind":"s3_bucket","bucket":"bucket-a","prefix":"ml/"}},"mode":{{"kind":"cow_branch_overlay","branch_id":"{branch_a}"}}}} | {{"copied_bytes":0}}
POST /console/api/user/projections/create | 200 | {{"projection_id":"proj-a-oci","export_path":"/oci/a","source":{{"kind":"oci_repository_tag","repository":"team-a/app","reference":"latest"}}}}
POST /console/api/user/autorag/provider/get | 200 | {{"GetEmbeddingProvider":{{"provider_id":"offline"}}}}
POST /console/api/user/autorag/provider/get | 403 | {{"GetEmbeddingProvider":{{"provider_id":"private"}}}}
POST /console/api/user/autorag/provider/delete | 403 | {{"DeleteEmbeddingProvider":{{"provider_id":"offline"}}}}
POST /console/api/user/autorag/create | 403 | {{"policy_id":"rx","source_bucket":"bucket-b","target_table":"team_a_rag"}}
POST /console/api/user/autorag/create | 403 | {{"policy_id":"rx","source_bucket":"bucket-a","target_table":"team_b_rag"}}
"#
        ),
    )
    .await;
    let rag_created = sess_a
        .post(
            "/console/api/user/autorag/create",
            &json!({"policy_id":"rag-a","source_bucket":"bucket-a","prefix_filter":"docs/","target_table":"team_a_rag","chunk_tokens":512,"chunk_overlap":64,"provider_id":"offline"}),
        )
        .await?;
    assert!(
        rag_created.status == 200
            && rag_created.text().unwrap().contains("offline")
            && !rag_created
                .text()
                .unwrap()
                .contains("arn:gamja:iam::tenant-a:role/embed")
    );
    let rag_updated = sess_a
        .post(
            "/console/api/user/autorag/upsert",
            &json!({"policy_id":"rag-a","source_bucket":"bucket-a","prefix_filter":"docs/","target_table":"team_a_rag","chunk_tokens":256,"chunk_overlap":32,"sparse_bm25":true,"provider_id":"offline"}),
        )
        .await?;
    assert!(rag_updated.status == 200 && rag_updated.text().unwrap().contains("offline"));
    assert!(
        sess_a.get_ok("/console/api/user/autorag").await?["policies"]
            .as_array()
            .unwrap()
            .len()
            == 1
            && sess_b.get_ok("/console/api/user/projections").await?["projections"]
                .as_array()
                .unwrap()
                .is_empty()
            && sess_b.get_ok("/console/api/user/autorag").await?["policies"]
                .as_array()
                .unwrap()
                .is_empty()
    );
    run_cases(
        &sess_b,
        r#"
POST /console/api/user/projections/create | 403 | {"projection_id":"legacy-attach","export_path":"/legacy-attach","source":{"kind":"s3_bucket","bucket":"shared-bucket","prefix":""},"mode":{"kind":"cow_branch_overlay","branch_id":"legacy-shared"}}
POST /console/api/user/projections/proj-a-s3/delete | 403 | {}
GET /console/api/user/autorag/rag-a | 403
POST /console/api/user/autorag/rag-a/dlq/replay | 403 | {}
POST /console/api/user/autorag/rag-a/delete | 403 | {}
"#,
    )
    .await;
    run_cases(
        adm,
        r#"
POST /console/api/admin/branches | 200 | {"branch_id":"admin/r1","scope":{"kind":"namespace","target":"global"}}
POST /console/api/admin/branches/merge | 200 | {"source_branch":"admin/r1","target_branch":"main","strategy":"fail_on_conflict","merge_id":"admin-r1-merge"} | {"merge_id":"admin-r1-merge","strategy":"fail_on_conflict"}
POST /console/api/admin/branches/delete | 200 | {"branch_id":"admin/r1"}
POST /console/api/admin/projections/create | 200 | {"projection_id":"proj-admin","export_path":"/admin/s","source":{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}
POST /console/api/admin/projections/proj-admin/delete | 200 | {}
POST /console/api/admin/autorag | 200 | {"policy_id":"rag-adm","source_bucket":"bucket-b","target_table":"team_b_rag"}
POST /console/api/admin/autorag/rag-adm/dlq/replay | 200 | {} | {"attempted":0}
POST /console/api/admin/autorag/rag-adm/delete | 200 | {}
"#,
    )
    .await;
    run_cases(
        &sess_a,
        r#"
POST /console/api/user/projections/proj-a-s3/delete | 200 | {}
POST /console/api/user/projections/proj-a-oci/delete | 200 | {}
POST /console/api/user/autorag/rag-a/delete | 200 | {}
"#,
    )
    .await;

    plat.tables().put_item(&PutItemReq {
        table_id: owners_tid,
        item: Item::from([
            ("resource_kind".into(), AttributeValue::S("table".into())),
            ("resource_id".into(), AttributeValue::S("team_a_rag".into())),
            ("val".into(), AttributeValue::B(b"alice".to_vec())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let fetched = plat.tables().get_item(&contracts::table::GetItemReq {
        table_id: owners_tid,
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

    let alice = login_u(
        &idp_a,
        "arn:gamja:iam::root:role/rag-user",
        "alice",
        "root",
        "a",
    )
    .await?;
    let bob = login_u(
        &idp_a,
        "arn:gamja:iam::root:role/rag-user",
        "bob",
        "root",
        "b",
    )
    .await?;
    let req_race =
        json!({"policy_id":"rag-race","source_bucket":"public-bucket","target_table":"chunks"});
    let alice_resp = alice
        .post("/console/api/user/autorag/create", &req_race)
        .await?;
    assert_eq!(alice_resp.status, 200, "{:?}", alice_resp.text());
    let alice_binding =
        serde_json::from_slice::<contracts::auto_rag::AutoRagStatusReply>(&alice_resp.body)
            .unwrap()
            .policy
            .binding
            .expect("alice binding");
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
    assert!(
        bob_policy.binding != Some(alice_binding.clone())
            && alice.get_ok("/console/api/user/autorag").await?["policies"]
                .as_array()
                .unwrap()
                .is_empty()
    );
    run_cases(
        &alice,
        r#"
GET /console/api/user/autorag/rag-race | 403
GET /console/api/user/autorag/rag-race/dlq | 403
POST /console/api/user/autorag/upsert | 403 | {"policy_id":"rag-race","source_bucket":"public-bucket","target_table":"chunks"}
POST /console/api/user/autorag/rag-race/delete | 403 | {}
POST /console/api/user/autorag/rag-race/dlq/replay | 403 | {}
"#,
    )
    .await;

    let rag_cli = ppool.autorag_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?;
    let mut candidate = serde_json::from_value::<CreateAutoRagPolicyReq>(req_race)
        .unwrap()
        .into_policy(model::time::now_ms())?;
    candidate.source_owner = bob_policy.source_owner.clone();
    for change in [
        PolicyMutation::Upsert {
            provider_etag: None,
            policy: Box::new(candidate),
            principal: "alice".into(),
            expected: Some(alice_binding.clone()),
        },
        PolicyMutation::Delete {
            expected: alice_binding.clone(),
        },
        PolicyMutation::Replay {
            expected: alice_binding,
            entry_id: None,
            limit: 64,
        },
    ] {
        assert!(matches!(
            rag_cli.call(&AutoRagRpcReq::Mutate {
                policy_id: "rag-race".into(),
                change
            }),
            Err(Error::Conflict(_))
        ));
    }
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

    idp_b.shutdown().await;
    idp_a.shutdown().await;
    Ok(())
}
