//! Shared multi-pod `K >= 4` E2E harness for `gamja-gw-kvstore` (`:6379` TLS RESP2/RESP3 + `:9090` probes).
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use auth::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::{SIGV4_ALGORITHM, derive_signing_key},
    static_key::CreateStaticKeyRequest,
    sts::assume::AssumeRoleRequest,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Bytes, BytesMut};
use contracts::{
    controller::PeerRole,
    ops::WorkloadOidcIssuerConfig,
    table::{
        AttributeValue, KeyCondition, PlatformTableClient, QueryReq, TableId,
        platform_specs::kvstore_data_spec,
    },
};
use gamja_agent::{AgentConfig, AgentNode};
use gamja_gw_kvstore::{KvGatewayConfig, KvGatewayNode, KvTlsMode, KvTlsSettings};
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use kvstore::{
    Keyspace, RespDecoder, RespValue, RespVersion, encode_frame,
    engine::{
        KEYSPACE_STRIPES,
        schema::{data_pk, is_generation_watermark, stripe_pk},
    },
};
use model::{encoding::uri_encode, fs::atomic_write, time::format_amz_date};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsConnector;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, BootstrapSettings, bootstrap::write_pki_files_atomic,
};
use volume::Limits;

type HmacSha256 = Hmac<Sha256>;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Lightweight Ed25519 mock OIDC IdP serving `/.well-known/openid-configuration` and `/jwks`.
pub struct MockOidcIdp {
    pub issuer: String,
    keypair: Ed25519KeyPair,
    task: JoinHandle<()>,
}

impl Drop for MockOidcIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockOidcIdp {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let seed = [11u8; 32];
        let keypair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let x = URL_SAFE_NO_PAD.encode(keypair.public_key().as_ref());
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "kv-k1",
                "alg": "EdDSA",
                "use": "sig",
                "x": x,
            }]
        });
        let iss = issuer.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = streaming::net::accept_resilient(&listener).await;
                let (iss, jwks) = (iss.clone(), jwks.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (iss, jwks) = (iss.clone(), jwks.clone());
                        async move {
                            let body = match req.uri().path() {
                                "/.well-known/openid-configuration" => json!({
                                    "issuer": iss,
                                    "authorization_endpoint": format!("{iss}/authorize"),
                                    "token_endpoint": format!("{iss}/token"),
                                    "jwks_uri": format!("{iss}/jwks"),
                                    "code_challenge_methods_supported": ["S256"],
                                }),
                                "/jwks" => jwks,
                                _ => json!({}),
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(body.to_string()),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self {
            issuer,
            keypair,
            task,
        }
    }

    pub fn workload_issuer_config(&self) -> WorkloadOidcIssuerConfig {
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "kvstore-e2e-idp".to_owned(),
            issuer_url: self.issuer.clone(),
            audiences: vec!["gamja-kvstore".to_owned()],
            allowed_algorithms: vec!["EdDSA".to_owned()],
            enabled: true,
            ..WorkloadOidcIssuerConfig::default()
        }
    }

    pub fn sign_jwt(&self, sub: &str, role_arn: &str) -> String {
        let now = now_secs();
        let header = json!({"alg": "EdDSA", "typ": "JWT", "kid": "kv-k1"});
        let claims = json!({
            "iss": self.issuer,
            "sub": sub,
            "aud": "gamja-kvstore",
            "iat": now.saturating_sub(5),
            "exp": now + 600,
            "role": role_arn,
        });
        let h_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let p_b64 = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self.keypair.sign(signing_input.as_bytes());
        let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{signing_input}.{s_b64}")
    }
}

/// Local stand-in for the shared Edge TCP endpoint. It binds independently of
/// either gateway pod, forwarding client TLS unchanged to the test TLS listener.
struct PublicRespEndpoint {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for PublicRespEndpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PublicRespEndpoint {
    fn start(listener: TcpListener, upstream: SocketAddr) -> Self {
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    (mut client, _) = streaming::net::accept_resilient(&listener), if connections.len() < 16 => {
                        connections.spawn(async move {
                            if let Ok(mut server) = TcpStream::connect(upstream).await {
                                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                            }
                        });
                    }
                }
            }
        });
        Self { addr, task }
    }
}

/// Live 2-pod stateless `gamja-gw-kvstore` stack backed by a `K = 4` multi-shard `gamja-agent`.
pub struct LiveKvStoreStack {
    pub _dir: TempDir,
    pub oidc: MockOidcIdp,
    pub agent: AgentNode,
    pub pod_a: KvGatewayNode,
    pub pod_b: KvGatewayNode,
    public_resp: PublicRespEndpoint,
    pub id_pool: AgentPool,
    pub gw_pool: AgentPool,
    pub id_authority: Arc<Authority>,
    pub ca_pem: Vec<u8>,
    pub edge_cert_pem: Vec<u8>,
    pub edge_key_pem: Vec<u8>,
    pub wrong_role_cert_pem: Vec<u8>,
    pub wrong_role_key_pem: Vec<u8>,
    gw_tls_dir: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
}

impl LiveKvStoreStack {
    pub async fn start() -> Self {
        Box::pin(Self::start_with_options(false, |_| {})).await
    }

    /// Start the stack with a bootstrapped local admin password for credential revocation tests.
    pub async fn start_with_admin() -> Self {
        Box::pin(Self::start_with_options(true, |_| {})).await
    }

    /// Start the stack applying `tune` to both gateway pod configs before launch.
    pub async fn start_with(tune: impl Fn(&mut KvGatewayConfig)) -> Self {
        Box::pin(Self::start_with_options(false, tune)).await
    }

    async fn start_with_options(enable_admin: bool, tune: impl Fn(&mut KvGatewayConfig)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("agent-kv-k4.img");
        drop(pool::Pool::create_image(&img, 128 << 20, Limits::default()).unwrap());

        let now = now_secs();
        let (_, ca) = CaAuthority::generate("kvstore-e2e-ca", now).unwrap();
        let ca_pem = ca.cert_pem().as_bytes().to_vec();

        let (ac, ak) = sign_leaf(&ca, now, 10, PeerRole::Agent, "agent-kv-k4", "127.0.0.1");
        let agent_tls_dir = dir.path().join("agent-pki");
        write_pki_files_atomic(&agent_tls_dir, &ca_pem, &ac, &ak).unwrap();

        let agent_toml = dir.path().join("agent.toml");
        let cfg_text = format!(
            "node_id = \"agent-kv-k4\"\n\
             devices = [\"{}\"]\n\
             rpc_bind = \"127.0.0.1:0\"\n\
             metrics_bind = \"127.0.0.1:0\"\n\
             tls_dir = \"{}\"\n\
             [storage]\n\
             media_class = \"nvme\"\n\
             nvme_shards_per_disk = 4\n",
            img.display(),
            agent_tls_dir.display(),
        );
        atomic_write(&agent_toml, cfg_text.as_bytes(), None).unwrap();
        let agent_cfg = AgentConfig::read(&agent_toml).unwrap();
        let agent = AgentNode::start(agent_cfg).unwrap();
        assert!(
            agent.microstore_router().shards().len() >= 4,
            "K >= 4 multi-shard requirement failed: got {} shards",
            agent.microstore_router().shards().len()
        );
        let rpc_addr = agent.rpc_addr();

        let oidc = MockOidcIdp::start().await;

        let (ic, ik) = sign_leaf(&ca, now, 15, PeerRole::IdVault, "id-vault-kv", "127.0.0.1");
        let id_pool = AgentPool::direct(
            AgentEndpoint::direct(rpc_addr),
            AgentPoolConfig::mtls(&ca_pem, &ic, &ik).unwrap(),
        )
        .unwrap();
        let mut id_auth_cfg = auth::OriginAuthFileSettings {
            allow_insecure_loopback: true,
            ..Default::default()
        }
        .to_auth_config()
        .unwrap();
        id_auth_cfg.providers.seed_workload_oidc_issuers = vec![oidc.workload_issuer_config()];
        if enable_admin {
            id_auth_cfg.providers.bootstrap_admin_password =
                Some("kvstore-test-admin-pw".to_owned().into());
        }
        let (id_authority, _) =
            gateway_kit::open_gateway_authority(&id_pool, 120, |tables| async move {
                Authority::new(tables, id_auth_cfg).await
            })
            .await
            .unwrap();

        // Provision GatewayKvstore mTLS identity + ServerTls cert/key + Edge client cert.
        let (gc, gk) = sign_leaf(
            &ca,
            now,
            20,
            PeerRole::GatewayKvstore,
            "gw-kvstore-a",
            "127.0.0.1",
        );
        let gw_tls_dir = dir.path().join("gw-kv-pki");
        write_pki_files_atomic(&gw_tls_dir, &ca_pem, &gc, &gk).unwrap();
        let gw_pool = AgentPool::direct(
            AgentEndpoint::direct(rpc_addr),
            AgentPoolConfig::mtls(&ca_pem, &gc, &gk).unwrap(),
        )
        .unwrap();

        let server_cert_path = dir.path().join("resp-server.crt");
        let server_key_path = dir.path().join("resp-server.key");
        atomic_write(&server_cert_path, &gc, None).unwrap();
        atomic_write(&server_key_path, &gk, None).unwrap();

        let (edge_cert_pem, edge_key_pem) =
            sign_leaf(&ca, now, 22, PeerRole::Edge, "gamja-edge-kv", "127.0.0.1");
        let (wrong_role_cert_pem, wrong_role_key_pem) =
            sign_leaf(&ca, now, 23, PeerRole::GatewayS3, "wrong-role", "127.0.0.1");

        let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let public_addr = public_listener.local_addr().unwrap();

        // Pod A: ServerTls mode (:6379 TLS + :9090 probes).
        let mut cfg_a = KvGatewayConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            api_bind: "127.0.0.1:0".parse().unwrap(),
            public_endpoint_host: public_addr.ip().to_string(),
            public_endpoint_port: public_addr.port(),
            metrics_bind: Some("127.0.0.1:0".parse().unwrap()),
            region: "us-east-1".into(),
            cluster: "default".into(),
            pod_id: Some("pod-a".into()),
            tls: KvTlsSettings {
                mode: KvTlsMode::ServerTls,
                cert_path: Some(server_cert_path.clone()),
                key_path: Some(server_key_path.clone()),
            },
            bootstrap: Some(BootstrapSettings {
                agent_addr: Some(rpc_addr.to_string()),
                tls_dir: Some(gw_tls_dir.clone()),
                ..Default::default()
            }),
            pubsub_poll_interval_ms: 20,
            ..Default::default()
        };
        cfg_a.auth.allow_insecure_loopback = true;
        tune(&mut cfg_a);
        let pod_a = KvGatewayNode::start(cfg_a).await.unwrap();

        // Pod B: EdgeMtls mode (:6379 mTLS behind edge).
        let mut cfg_b = KvGatewayConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            api_bind: "127.0.0.1:0".parse().unwrap(),
            public_endpoint_host: public_addr.ip().to_string(),
            public_endpoint_port: public_addr.port(),
            metrics_bind: None,
            region: "us-east-1".into(),
            cluster: "default".into(),
            pod_id: Some("pod-b".into()),
            tls: KvTlsSettings {
                mode: KvTlsMode::EdgeMtls,
                cert_path: None,
                key_path: None,
            },
            bootstrap: Some(BootstrapSettings {
                agent_addr: Some(rpc_addr.to_string()),
                tls_dir: Some(gw_tls_dir.clone()),
                ..Default::default()
            }),
            pubsub_poll_interval_ms: 20,
            ..Default::default()
        };
        cfg_b.auth.allow_insecure_loopback = true;
        tune(&mut cfg_b);
        let pod_b = KvGatewayNode::start(cfg_b).await.unwrap();
        let public_resp = PublicRespEndpoint::start(public_listener, pod_a.resp_addr());

        let stack = Self {
            _dir: dir,
            oidc,
            agent,
            pod_a,
            pod_b,
            public_resp,
            id_pool,
            gw_pool,
            id_authority,
            ca_pem,
            edge_cert_pem,
            edge_key_pem,
            wrong_role_cert_pem,
            wrong_role_key_pem,
            gw_tls_dir,
            server_cert_path,
            server_key_path,
        };
        stack.sync_all_pods_authz();
        stack
    }

    pub fn sync_all_pods_authz(&self) {
        for pod in [&self.pod_a, &self.pod_b] {
            if let Some(auth) = pod.authority() {
                let _ = auth.sync_authz_epoch();
                auth.authorizer().invalidate_cache();
                auth.authorizer().record_security_sync();
            }
        }
    }

    pub fn catalog(&self) -> kvstore::KvstoreControlStore {
        let pt = self.gw_pool.platform_tables();
        let table_id = pt
            .ensure_table(&contracts::table::platform_specs::kvstore_clusters_spec())
            .unwrap();
        kvstore::KvstoreControlStore::new(
            table_id,
            Arc::clone(pt.tables()),
            Arc::new(model::time::SystemClock),
            kvstore::ClusterEndpoint::new("localhost", 6379).unwrap(),
        )
    }
    pub fn create_cluster(&self, namespace: &str, id: &str) {
        self.catalog()
            .create_cluster(kvstore::CreateClusterInput {
                namespace: namespace.into(),
                cluster_id: id.into(),
                engine: None,
                tls_enabled: true,
                tags: Default::default(),
            })
            .unwrap();
    }

    pub fn kvstore_data_table(&self) -> (PlatformTableClient, TableId) {
        let pt = self.gw_pool.platform_tables();
        let tid = pt.ensure_table(&kvstore_data_spec()).unwrap();
        (pt, tid)
    }

    /// Count residual index and data rows and verify each deleted key retains its fence.
    pub fn count_keyspace_rows(
        &self,
        namespace: &str,
        cluster: &str,
        db: u8,
        keys: &[&str],
    ) -> usize {
        let (pt, table_id) = self.kvstore_data_table();
        let ks = Keyspace {
            namespace: namespace.to_owned(),
            cluster: cluster.to_owned(),
            db,
        };
        let stripes = (0..KEYSPACE_STRIPES).map(|stripe| (stripe_pk(&ks, stripe).unwrap(), false));
        let data = keys
            .iter()
            .map(|key| (data_pk(&ks, key.as_bytes()).unwrap(), true));
        let mut total = 0usize;
        for (pk, is_data) in stripes.chain(data) {
            let mut fences = 0;
            let mut cursor = None;
            loop {
                let resp = pt
                    .tables()
                    .query(&QueryReq {
                        table_id,
                        index_name: None,
                        key_condition: KeyCondition {
                            expression: "pk = :pk".to_owned(),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::from([(
                                ":pk".to_owned(),
                                AttributeValue::S(pk.clone()),
                            )]),
                        },
                        filter: None,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        consistent_read: true,
                        scan_index_forward: true,
                        limit: 256,
                        exclusive_start_key: cursor,
                    })
                    .unwrap();
                for item in &resp.items {
                    if is_data && is_generation_watermark(item) {
                        fences += 1;
                    } else {
                        total += 1;
                    }
                }
                cursor = resp.last_evaluated_key;
                if cursor.is_none() {
                    break;
                }
            }
            assert_eq!(
                fences,
                usize::from(is_data),
                "unexpected fence count for {pk}"
            );
        }
        total
    }

    pub fn public_resp_addr(&self) -> SocketAddr {
        self.public_resp.addr
    }

    pub async fn connect_pod_a_tls(
        &self,
    ) -> RespTestClient<tokio_rustls::client::TlsStream<TcpStream>> {
        RespTestClient::connect_server_tls(self.pod_a.resp_addr(), &self.ca_pem).await
    }

    pub async fn connect_pod_b_edge_mtls(
        &self,
    ) -> RespTestClient<tokio_rustls::client::TlsStream<TcpStream>> {
        RespTestClient::connect_edge_mtls(
            self.pod_b.resp_addr(),
            &self.ca_pem,
            &self.edge_cert_pem,
            &self.edge_key_pem,
        )
        .await
    }

    pub async fn shutdown(self) {
        self.id_authority
            .quiesce(Duration::from_secs(2))
            .await
            .unwrap();
        drop(self.public_resp);
        self.pod_a.shutdown().await.unwrap();
        self.pod_b.shutdown().await.unwrap();
        drop(self.id_pool);
        self.agent.shutdown().unwrap();
    }
}

/// Pure-Rust RESP2/RESP3 streaming client for live TLS integration tests.
pub struct RespTestClient<S> {
    stream: S,
    read_buf: BytesMut,
    decoder: RespDecoder,
}

impl RespTestClient<tokio_rustls::client::TlsStream<TcpStream>> {
    pub async fn connect_server_tls(addr: SocketAddr, ca_pem: &[u8]) -> Self {
        let roots = root_store(ca_pem);
        let cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(server_name, tcp)
            .await
            .unwrap();
        Self::new(tls)
    }

    pub async fn connect_edge_mtls(
        addr: SocketAddr,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Self {
        let roots = root_store(ca_pem);
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
        let cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(server_name, tcp)
            .await
            .unwrap();
        Self::new(tls)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RespTestClient<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_buf: BytesMut::with_capacity(8192),
            decoder: RespDecoder::new(),
        }
    }

    pub async fn cmd(&mut self, args: &[&str]) -> RespValue {
        self.write_cmd(args).await;
        self.read_frame().await.expect("expected RESP reply frame")
    }

    pub async fn write_cmd(&mut self, args: &[&str]) {
        let frame = RespValue::Array(
            args.iter()
                .map(|s| RespValue::bulk((*s).to_owned()))
                .collect(),
        );
        let mut out = BytesMut::new();
        encode_frame(&frame, RespVersion::Resp2, &mut out);
        self.stream.write_all(&out).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    pub async fn write_pipeline(&mut self, cmds: &[Vec<&str>]) {
        let mut out = BytesMut::new();
        for args in cmds {
            let frame = RespValue::Array(
                args.iter()
                    .map(|s| RespValue::bulk((*s).to_owned()))
                    .collect(),
            );
            encode_frame(&frame, RespVersion::Resp2, &mut out);
        }
        self.stream.write_all(&out).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    /// Write raw protocol bytes (for malformed/mixed pipelines and partial frames).
    pub async fn write_raw(&mut self, raw: &[u8]) {
        self.stream.write_all(raw).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    pub async fn read_wire(&mut self, len: usize) -> Vec<u8> {
        let mut wire = self
            .read_buf
            .split_to(len.min(self.read_buf.len()))
            .to_vec();
        let buffered = wire.len();
        wire.resize(len, 0);
        self.stream.read_exact(&mut wire[buffered..]).await.unwrap();
        wire
    }

    pub async fn read_frame(&mut self) -> Option<RespValue> {
        loop {
            if let Some(frame) = self.decoder.decode(&mut self.read_buf).unwrap() {
                return Some(frame);
            }
            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    pub async fn read_frame_timeout(&mut self, dur: Duration) -> Option<RespValue> {
        tokio::time::timeout(dur, self.read_frame())
            .await
            .ok()
            .flatten()
    }

    pub async fn wait_eof(&mut self, dur: Duration) -> bool {
        tokio::time::timeout(dur, async {
            loop {
                match self.read_frame().await {
                    Some(_) => continue,
                    None => return true,
                }
            }
        })
        .await
        .unwrap_or(false)
    }
}

fn root_store(ca_pem: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.unwrap()).unwrap();
    }
    roots
}

fn sign_leaf(
    ca: &CaAuthority,
    now: u64,
    serial: u64,
    role: PeerRole,
    node_id: &str,
    ip: &str,
) -> (Vec<u8>, Vec<u8>) {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let ip_addr: std::net::IpAddr = ip.parse().unwrap();
    let leaf = ca
        .sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &["localhost".into()],
            ip_addrs: &[ip_addr],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    (leaf.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
}

pub fn ensure_namespace(authority: &Authority, namespace: &str) {
    let _ = authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: namespace.to_owned(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    );
}

pub async fn mint_akia_key_in_ns(
    authority: &Authority,
    namespace: &str,
    name: &str,
    policy_json: &str,
) -> (String, String) {
    ensure_namespace(authority, namespace);
    let role_name = format!("{name}-role");
    let role_arn = format!("arn:gamja:iam::{namespace}:role/{role_name}");
    let policy_name = format!("{name}-pol");
    let _ = authority
        .authz_store()
        .upsert_policy(
            &ActorAuthority::root(),
            UpsertPolicyInput {
                namespace: namespace.into(),
                name: policy_name.clone(),
                description: None,
                policy_json: policy_json.into(),
            },
        )
        .unwrap();
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#;
    let _ = authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: namespace.into(),
                name: role_name,
                description: None,
                trust_policy_json: trust.into(),
                attached_policies: vec![policy_name],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.authorizer().invalidate_cache();
    let created = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: name.into(),
            description: "kvstore e2e key".into(),
            namespace: Some(namespace.into()),
            role_arn: Some(role_arn),
            policy_json: None,
            expires_at: None,
        })
        .await
        .unwrap();
    (
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

pub async fn mint_asia_sts_creds_in_ns(
    authority: &Authority,
    namespace: &str,
    role_name: &str,
    policy_json: &str,
) -> (String, String, String) {
    ensure_namespace(authority, namespace);
    let role_arn = format!("arn:gamja:iam::{namespace}:role/{role_name}");
    let policy_name = format!("{role_name}-pol");
    let _ = authority
        .authz_store()
        .upsert_policy(
            &ActorAuthority::root(),
            UpsertPolicyInput {
                namespace: namespace.into(),
                name: policy_name.clone(),
                description: None,
                policy_json: policy_json.into(),
            },
        )
        .unwrap();
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#;
    let _ = authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: namespace.into(),
                name: role_name.into(),
                description: None,
                trust_policy_json: trust.into(),
                attached_policies: vec![policy_name],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.authorizer().invalidate_cache();

    let caller_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"{role_arn}"}}]}}"#
    );
    let (caller_ak, _) = mint_akia_key_in_ns(
        authority,
        namespace,
        &format!("{role_name}-caller"),
        &caller_policy,
    )
    .await;
    let caller_session = authority
        .signing_session(&caller_ak)
        .await
        .unwrap()
        .unwrap();
    let assumed = authority
        .assume_role_with_session(
            &caller_ak,
            &caller_session,
            AssumeRoleRequest {
                role_arn: &role_arn,
                role_session_name: "kv-e2e-session",
                duration_seconds: Some(900),
                policy_json: None,
                external_id: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            },
        )
        .await
        .unwrap();
    (
        assumed.credentials.access_key_id,
        assumed
            .credentials
            .secret_access_key
            .expose_secret()
            .to_owned(),
        assumed.credentials.session_token,
    )
}

pub fn create_oidc_role_in_ns(
    authority: &Authority,
    namespace: &str,
    role_name: &str,
    expected_sub: &str,
    policy_json: &str,
) -> String {
    ensure_namespace(authority, namespace);
    let trust = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{{"StringEquals":{{"gamja:sub":["{expected_sub}"]}}}}}}]}}"#
    );
    let _ = authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: namespace.into(),
                name: role_name.into(),
                description: None,
                trust_policy_json: trust,
                attached_policies: vec![],
                inline_policy_json: Some(policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.authorizer().invalidate_cache();
    format!("arn:gamja:iam::{namespace}:role/{role_name}")
}

/// Generate a presigned SigV4 `Action=connect` KVStore/ElastiCache auth token.
pub struct PresignTokenParams<'a> {
    pub host_port: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub user: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub session_token: Option<&'a str>,
    pub epoch_secs: u64,
    pub expires_secs: u64,
}

pub fn generate_kvstore_auth_token(p: &PresignTokenParams<'_>) -> String {
    let amz_date = format_amz_date(p.epoch_secs);
    let date_stamp = &amz_date[..8];
    let scope = format!("{date_stamp}/{}/{}/aws4_request", p.region, p.service);
    let cred = format!("{}/{scope}", p.access_key);

    let mut params: Vec<(String, String)> = vec![
        ("Action".into(), "connect".into()),
        ("User".into(), p.user.into()),
        ("X-Amz-Algorithm".into(), SIGV4_ALGORITHM.into()),
        ("X-Amz-Credential".into(), cred),
        ("X-Amz-Date".into(), amz_date.clone()),
        ("X-Amz-Expires".into(), p.expires_secs.to_string()),
        ("X-Amz-SignedHeaders".into(), "host".into()),
    ];
    if let Some(tok) = p.session_token {
        params.push(("X-Amz-Security-Token".into(), tok.into()));
    }
    let mut encoded: Vec<(String, String)> = params
        .into_iter()
        .map(|(k, v)| (uri_encode(k.as_bytes()), uri_encode(v.as_bytes())))
        .collect();
    encoded.sort();
    let canonical_query = encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let host = p.host_port;
    let canonical_req = format!("GET\n/\n{canonical_query}\nhost:{host}\n\nhost\n{EMPTY_SHA256}");
    let req_hash = model::hex::encode(&Sha256::digest(canonical_req.as_bytes()));
    let string_to_sign = format!("{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{req_hash}");
    let signing_key = derive_signing_key(p.secret_key, date_stamp, p.region, p.service);
    let mut mac = HmacSha256::new_from_slice(signing_key.as_slice()).unwrap();
    mac.update(string_to_sign.as_bytes());
    let sig = model::hex::encode(&mac.finalize().into_bytes());
    format!("https://{host}/?{canonical_query}&X-Amz-Signature={sig}")
}
