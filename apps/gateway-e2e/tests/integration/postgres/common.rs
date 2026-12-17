//! Shared live E2E harness spinning up a real `gamja-agent` + `gamja-gw-rdb` over `:7000` mTLS,
//! plus pure-Rust PostgreSQL v3 (`pgwire`) and AWS `RDSDataService` SigV4 test clients.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use auth::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::{SIGV4_ALGORITHM, derive_signing_key, sha256_hex},
    static_key::CreateStaticKeyRequest,
    sts::assume::AssumeRoleRequest,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::{BufMut, BytesMut};
use contracts::{controller::PeerRole, sqs::SqsPort};
use gamja_agent::{AgentConfig, AgentNode};
use gamja_gateway::rdb::{PgTlsMode, PgTlsSettings, RdbGatewayConfig, RdbGatewayNode};
use gateway_kit::http::test_support::ClusterTestPki;
use hmac::{Hmac, KeyInit, Mac};
use model::{encoding::uri_encode, time::format_amz_date};
use pki::now_secs;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, BootstrapSettings, bootstrap::write_pki_files_atomic,
};
use volume::Limits;

type HmacSha256 = Hmac<Sha256>;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub struct LiveRdbStack {
    pub _dir: TempDir,
    pub agent: AgentNode,
    pub gw: RdbGatewayNode,
    pub console_pool: AgentPool,
    pub sqs_pool: AgentPool,
    pub id_pool: AgentPool,
    pub id_authority: Arc<Authority>,
    pub ca_pem: Vec<u8>,
    pub edge_cert_pem: Vec<u8>,
    pub edge_key_pem: Vec<u8>,
    /// `PeerRole::IdVault` leaf (SAN `localhost`) for a test id-vault the gateway dials.
    pub id_vault_cert_pem: Vec<u8>,
    pub id_vault_key_pem: Vec<u8>,
    gw_tls_dir: PathBuf,
    id_vault_url: Option<String>,
    vault: Option<FixtureVault>,
    pg_iam_ak: String,
    pg_iam_sk: String,
}

struct FixtureVault {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<model::Result<()>>,
}

impl LiveRdbStack {
    pub async fn data_api(shards: usize, arn: &'static str) -> Self {
        Self::data_api_with_tuning(shards, arn, None, None).await
    }

    pub async fn data_api_with_tuning(
        shards: usize,
        arn: &'static str,
        memory: Option<usize>,
        gc: Option<u64>,
    ) -> Self {
        let stack = Self::with_secrets(
            shards,
            memory,
            gc,
            vec![(arn, "postgres", "fixture-password")],
        )
        .await;
        let mut admin = stack.connect_postgres_iam("postgres").await;
        let result = admin
            .simple_query("ALTER ROLE postgres PASSWORD 'fixture-password'")
            .await;
        assert!(result.error_sqlstate.is_none(), "{result:?}");
        stack
    }

    pub async fn with_secrets(
        shards: usize,
        memory: Option<usize>,
        gc: Option<u64>,
        secrets: Vec<(&'static str, &'static str, &'static str)>,
    ) -> Self {
        let secrets = Arc::new(secrets);
        // Mock id-vault Secrets Manager (`X-Amz-Target: secretsmanager.GetSecretValue`) on the
        // cluster mTLS listener gw-rdb dials as `PeerRole::GatewayRdb`.
        let sm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sm_port = sm_listener.local_addr().unwrap().port();
        let mut stack = Self::start_with_shards_and_tuning(
            Some(format!("https://localhost:{sm_port}")),
            shards,
            memory,
            gc,
        )
        .await;
        let sm_slot = gateway_kit::http::ClusterTlsReloader::new()
            .install_material(
                &stack.id_vault_cert_pem,
                &stack.id_vault_key_pem,
                &stack.ca_pem,
            )
            .unwrap();
        let handler = move |req: http::Request<hyper::body::Incoming>, _| {
            let secrets = secrets.clone();
            async move {
                use http_body_util::BodyExt;
                use serde_json::json;
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let parsed: JsonValue = serde_json::from_slice(&body).unwrap();
                let (status, resp_body) = if let Some((arn, username, password)) = secrets
                    .iter()
                    .find(|(arn, _, _)| parsed["SecretId"] == *arn)
                {
                    let inner = json!({ "username": username, "password": password }).to_string();
                    (
                        http::StatusCode::OK,
                        json!({"ARN":arn,"SecretString":inner}).to_string(),
                    )
                } else {
                    (
                        http::StatusCode::NOT_FOUND,
                        json!({"message": "secret not found"}).to_string(),
                    )
                };
                let mut resp =
                    http::Response::new(http_body_util::Full::new(bytes::Bytes::from(resp_body)));
                *resp.status_mut() = status;
                resp
            }
        };
        let (sm_stop, sm_stopping) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(gateway_kit::http::serve_api_http(
            sm_listener,
            Some(sm_slot),
            gateway_kit::http::HttpServerConfig::api(
                8,
                std::time::Duration::from_secs(5),
                std::time::Duration::from_millis(200),
            )
            .with_allowed_roles([gateway_kit::http::PeerRole::GatewayRdb]),
            sm_stopping,
            handler,
        ));

        stack.vault = Some(FixtureVault {
            stop: sm_stop,
            task,
        });
        stack
    }

    pub async fn start() -> Self {
        Self::start_with_id_vault(None).await
    }

    pub async fn start_with_id_vault(id_vault_url: Option<String>) -> Self {
        Self::start_with_shards(id_vault_url, 1).await
    }

    pub async fn start_with_shards(id_vault_url: Option<String>, shard_count: usize) -> Self {
        Self::start_with_shards_and_tuning(id_vault_url, shard_count, None, None).await
    }

    pub async fn start_with_shards_and_tuning(
        id_vault_url: Option<String>,
        shard_count: usize,
        memory_bytes: Option<usize>,
        gc_interval_secs: Option<u64>,
    ) -> Self {
        Self::start_with_clock(
            id_vault_url,
            shard_count,
            memory_bytes,
            gc_interval_secs,
            Arc::new(model::time::SystemClock),
        )
        .await
    }

    pub async fn start_with_clock(
        id_vault_url: Option<String>,
        shard_count: usize,
        memory_bytes: Option<usize>,
        gc_interval_secs: Option<u64>,
        clock: Arc<dyn model::time::Clock>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let img = if shard_count == 1 {
            let img = dir.path().join("agent-rdb-e2e.img");
            drop(pool::Pool::create_image(&img, 64 << 20, Limits::default()).unwrap());
            img
        } else {
            dir.path().join("agent-rdb-shards")
        };

        let ca = ClusterTestPki::new();
        let ca_pem = ca.ca_pem().as_bytes().to_vec();

        let (ac, ak) = ca.leaf_bytes(PeerRole::Agent, "agent-rdb-e2e");
        let agent_tls_dir = dir.path().join("agent-pki");
        write_pki_files_atomic(&agent_tls_dir, &ca_pem, &ac, &ak).unwrap();

        let agent_cfg = AgentConfig::from_env_with(|k| match k {
            "GAMJA_NODE_ID" => Some("agent-rdb-e2e".into()),
            "GAMJA_DEVICES" => Some(img.to_str().unwrap().into()),
            "GAMJA_AGENT_BIND" => Some("127.0.0.1:0".into()),
            "GAMJA_METRICS_BIND" => Some("off".into()),
            "GAMJA_TLS_DIR" => Some(agent_tls_dir.to_str().unwrap().into()),
            "GAMJA_MEDIA_CLASS" if shard_count > 1 => Some("nvme".into()),
            "GAMJA_NVME_SHARDS_PER_DISK" if shard_count > 1 => Some(shard_count.to_string()),
            "GAMJA_MEMORY_BYTES" => memory_bytes
                .or((shard_count > 1).then_some(64 * 1024 * 1024))
                .map(|b| b.to_string()),
            "GAMJA_GC_INTERVAL_SECS" => gc_interval_secs.map(|s| s.to_string()),
            _ => None,
        })
        .unwrap();
        let agent = AgentNode::start_with_clock(agent_cfg, clock).unwrap();
        assert_eq!(agent.microstore_router().shards().len(), shard_count);
        let rpc_addr = agent.rpc_addr();

        let (gc, gk) = ca.leaf_bytes(PeerRole::GatewayRdb, "gw-rdb-e2e");
        let gw_tls_dir = dir.path().join("gw-rdb-pki");
        write_pki_files_atomic(&gw_tls_dir, &ca_pem, &gc, &gk).unwrap();

        let (cc, ck) = ca.leaf_bytes(PeerRole::Console, "console-rdb-e2e");
        write_pki_files_atomic(&dir.path().join("console-pki"), &ca_pem, &cc, &ck).unwrap();

        let (edge_cert_pem, edge_key_pem) = ca.leaf_bytes(PeerRole::Edge, "gamja-edge-e2e");
        let mut gw_cfg = RdbGatewayConfig {
            data_api_bind: "127.0.0.1:0".parse().unwrap(),
            region: "us-east-1".into(),
            cluster: "default".into(),
            id_vault_url: id_vault_url.clone(),
            pg_tls: PgTlsSettings {
                mode: PgTlsMode::EdgeMtls,
            },
            ..Default::default()
        };
        gw_cfg.base.bind = "127.0.0.1:0".parse().unwrap();
        gw_cfg.base.metrics_bind = None;
        gw_cfg.base.bootstrap = Some(BootstrapSettings {
            agent_addr: Some(rpc_addr.to_string()),
            tls_dir: Some(gw_tls_dir.clone()),
            ..Default::default()
        });
        gw_cfg.auth.allow_insecure_loopback = true;
        let (sc, sk) = ca.leaf_bytes(PeerRole::GatewaySqs, "gw-sqs-e2e");
        let sqs_pool = AgentPool::direct(
            AgentEndpoint::direct(rpc_addr),
            AgentPoolConfig::mtls(&ca_pem, &sc, &sk).unwrap(),
        )
        .unwrap();

        let (ic, ik) = ca.leaf_bytes(PeerRole::IdVault, "id-vault-e2e");
        let id_pool = AgentPool::direct(
            AgentEndpoint::direct(rpc_addr),
            AgentPoolConfig::mtls(&ca_pem, &ic, &ik).unwrap(),
        )
        .unwrap();
        let id_auth_cfg = auth::OriginAuthFileSettings {
            allow_insecure_loopback: true,
            ..Default::default()
        }
        .to_auth_config()
        .unwrap();
        let (id_authority, _) =
            gateway_kit::open_gateway_authority(&id_pool, 120, |tables| async move {
                Authority::new(tables, id_auth_cfg).await
            })
            .await
            .unwrap();
        // The gateway opens its `Authority` read-only, so the credential authority (id-vault)
        // must have initialized the auth state first.
        let gw = RdbGatewayNode::start(gw_cfg).await.unwrap();
        let _ = id_authority.authz_store().upsert_namespace(
            &ActorAuthority::root(),
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        );

        let pg_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"rds-db:connect","Resource":"arn:aws:rds-db:us-east-1:root:dbuser:default/postgres"}]}"#;
        let (pg_iam_ak, pg_iam_sk) =
            mint_akia_key(&id_authority, "postgres-superuser-iam", pg_policy).await;

        let stack = Self {
            _dir: dir,
            agent,
            gw,
            console_pool: AgentPool::direct(
                AgentEndpoint::direct(rpc_addr),
                AgentPoolConfig::mtls(&ca_pem, &cc, &ck).unwrap(),
            )
            .unwrap(),
            sqs_pool,
            id_pool,
            id_authority,
            ca_pem,
            edge_cert_pem,
            edge_key_pem,
            id_vault_cert_pem: ic,
            id_vault_key_pem: ik,
            gw_tls_dir,
            id_vault_url,
            vault: None,
            pg_iam_ak,
            pg_iam_sk,
        };
        stack.sync_gw_authz();
        stack
    }

    /// Connect to `:5432` as `postgres` using a real AWS `rds-db:connect` IAM SigV4 token over TLS.
    pub async fn start_console(
        &self,
        issuer: &str,
        endpoint: String,
    ) -> gamja_console::ConsoleUserNode {
        let mut cfg = gamja_console::ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bootstrap: Some(BootstrapSettings {
                    agent_addr: Some(self.agent.rpc_addr().to_string()),
                    tls_dir: Some(self._dir.path().join("console-pki")),
                    ..Default::default()
                }),
                ..gateway_kit::BaseConfig::with_bind("127.0.0.1:0".parse().unwrap())
            },
            public_origin: "http://localhost:8080".into(),
            allow_insecure_loopback: true,
            rdb_endpoint: Some(endpoint),
            ..Default::default()
        };
        cfg.auth.oidc = Some(
            serde_json::from_value(serde_json::json!({
                "issuer":issuer,"client_id":"console","allowed_algorithms":["EdDSA"]
            }))
            .unwrap(),
        );
        gamja_console::ConsoleUserNode::start(cfg).await.unwrap()
    }

    pub async fn connect_postgres_iam(
        &self,
        database: &str,
    ) -> PgTestClient<tokio_rustls::client::TlsStream<TcpStream>> {
        let pg_addr = self.gw.pg_addr();
        let host_port = format!("127.0.0.1:{}", pg_addr.port());
        let token = generate_rds_auth_token(
            &host_port,
            "us-east-1",
            "postgres",
            &self.pg_iam_ak,
            &self.pg_iam_sk,
            None,
            now_secs(),
            900,
        );
        PgTestClient::connect_tls(
            pg_addr,
            &self.ca_pem,
            &self.edge_cert_pem,
            &self.edge_key_pem,
            "postgres",
            database,
            Some(&token),
        )
        .await
        .expect("authenticated IAM postgres superuser connection")
    }

    /// Start a second independent stateless `gamja-gw-rdb` replica sharing the same backend.
    pub async fn start_replica_gw(&self) -> RdbGatewayNode {
        let mut gw_cfg = RdbGatewayConfig {
            data_api_bind: "127.0.0.1:0".parse().unwrap(),
            region: "us-east-1".into(),
            cluster: "default".into(),
            id_vault_url: self.id_vault_url.clone(),
            pg_tls: PgTlsSettings {
                mode: PgTlsMode::EdgeMtls,
            },
            ..Default::default()
        };
        gw_cfg.base.bind = "127.0.0.1:0".parse().unwrap();
        gw_cfg.base.metrics_bind = None;
        gw_cfg.base.bootstrap = Some(BootstrapSettings {
            agent_addr: Some(self.agent.rpc_addr().to_string()),
            tls_dir: Some(self.gw_tls_dir.clone()),
            ..Default::default()
        });
        gw_cfg.auth.allow_insecure_loopback = true;
        RdbGatewayNode::start(gw_cfg).await.unwrap()
    }

    pub fn wrong_role_client_pems(&self) -> (Vec<u8>, Vec<u8>) {
        (
            model::fs::read_bounded(&self.gw_tls_dir.join("tls.crt"), 256 * 1024).unwrap(),
            model::fs::read_bounded(&self.gw_tls_dir.join("tls.key"), 256 * 1024).unwrap(),
        )
    }

    pub fn superuser_iam_token(&self, port: u16) -> String {
        generate_rds_auth_token(
            &format!("127.0.0.1:{port}"),
            "us-east-1",
            "postgres",
            &self.pg_iam_ak,
            &self.pg_iam_sk,
            None,
            now_secs(),
            900,
        )
    }

    pub fn authority(&self) -> Arc<Authority> {
        Arc::clone(&self.id_authority)
    }

    pub fn sync_gw_authz(&self) {
        let gw_auth = self.gw.authority().unwrap();
        let _ = gw_auth.sync_authz_epoch();
        gw_auth.authorizer().invalidate_cache();
        gw_auth.authorizer().record_security_sync();
    }

    pub fn sqs_client(&self) -> Arc<dyn SqsPort> {
        Arc::new(self.sqs_pool.sqs_client().unwrap())
    }

    pub async fn shutdown(self) {
        self.id_authority
            .quiesce(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        self.gw.shutdown().await.unwrap();
        if let Some(vault) = self.vault {
            vault.stop.send(true).unwrap();
            vault.task.await.unwrap().unwrap();
        }
        drop(self.console_pool);
        drop(self.id_pool);
        drop(self.sqs_pool);
        self.agent.shutdown().unwrap();
    }
}

/// Mint an `AKIA...` static IAM key with a custom inline policy JSON.
pub async fn mint_akia_key(
    authority: &Authority,
    name: &str,
    policy_json: &str,
) -> (String, String) {
    let created = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: name.into(),
            description: "e2e test key".into(),
            namespace: Some("root".into()),
            role_arn: None,
            policy_json: Some(policy_json.into()),
            expires_at: None,
        })
        .await
        .unwrap();
    (
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

/// Create an IAM role with `policy_json` and assume it via STS to mint real `ASIA...` credentials.
pub async fn mint_asia_sts_creds(
    authority: &Authority,
    role_name: &str,
    policy_json: &str,
) -> (String, String, String) {
    let role_arn = format!("arn:gamja:iam::root:role/{role_name}");
    let policy_name = format!("{role_name}-pol");
    let _ = authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    );
    let _ = authority
        .authz_store()
        .upsert_policy(
            &ActorAuthority::root(),
            UpsertPolicyInput {
                namespace: "root".into(),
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
                namespace: "root".into(),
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
    let (caller_ak, _) =
        mint_akia_key(authority, &format!("{role_name}-caller"), &caller_policy).await;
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
                role_session_name: "rdb-e2e-session",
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
    assert!(assumed.credentials.access_key_id.starts_with("ASIA"));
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

/// Generate an official AWS `aws rds generate-db-auth-token` presigned SigV4 token (`rds-db:connect`).
#[allow(clippy::too_many_arguments)]
pub fn generate_rds_auth_token(
    host_port: &str,
    region: &str,
    db_user: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    epoch_secs: u64,
    expires_secs: u64,
) -> String {
    let amz_date = format_amz_date(epoch_secs);
    let short_date = &amz_date[..8];
    let scope = format!("{short_date}/{region}/rds-db/aws4_request");
    let credential = format!("{access_key}/{scope}");
    let expires_s = expires_secs.to_string();

    let mut pairs = vec![
        (uri_encode(b"Action"), uri_encode(b"connect")),
        (uri_encode(b"DBUser"), uri_encode(db_user.as_bytes())),
        (
            uri_encode(b"X-Amz-Algorithm"),
            uri_encode(SIGV4_ALGORITHM.as_bytes()),
        ),
        (
            uri_encode(b"X-Amz-Credential"),
            uri_encode(credential.as_bytes()),
        ),
        (uri_encode(b"X-Amz-Date"), uri_encode(amz_date.as_bytes())),
        (
            uri_encode(b"X-Amz-Expires"),
            uri_encode(expires_s.as_bytes()),
        ),
        (uri_encode(b"X-Amz-SignedHeaders"), uri_encode(b"host")),
    ];
    if let Some(tok) = session_token {
        pairs.push((
            uri_encode(b"X-Amz-Security-Token"),
            uri_encode(tok.as_bytes()),
        ));
    }
    pairs.sort();
    let canonical_qs = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_req = format!(
        "GET\n/\n{canonical_qs}\nhost:{}\n\nhost\n{EMPTY_SHA256}",
        host_port.to_ascii_lowercase()
    );
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_req.as_bytes())
    );
    let k_signing = derive_signing_key(secret_key, short_date, region, "rds-db");
    let sig = model::hex::encode(&hmac256(&*k_signing, string_to_sign.as_bytes()));
    format!("{host_port}/?{canonical_qs}&X-Amz-Signature={sig}")
}

fn hmac256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac256(password, &msg);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac256(password, &u);
        for (a, b) in out.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    out
}

/// Pure-Rust PostgreSQL v3 (`pgwire`) test client over plain TCP or TLS.
pub struct PgTestClient<S> {
    stream: S,
}

#[derive(Clone, Debug)]
pub struct PgQueryResp {
    pub columns: Vec<(String, u32)>,
    pub rows: Vec<Vec<Option<String>>>,
    pub tags: Vec<String>,
    pub error_sqlstate: Option<String>,
    pub error_message: Option<String>,
    pub tx_status: u8,
}

impl PgTestClient<TcpStream> {
    pub async fn connect_plain(
        addr: SocketAddr,
        user: &str,
        database: &str,
        password: Option<&str>,
    ) -> Result<Self, (String, String)> {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut client = Self { stream };
        client.handshake(user, database, password, &[]).await?;
        Ok(client)
    }
}

impl PgTestClient<tokio_rustls::client::TlsStream<TcpStream>> {
    pub async fn try_ssl_upgrade(
        addr: SocketAddr,
        ca_pem: &[u8],
        client_auth: Option<(&[u8], &[u8])>,
    ) -> std::io::Result<()> {
        let mut tls = Self::ssl_upgrade(addr, ca_pem, client_auth).await?;
        // A valid StartupMessage must reach database auth only for an Edge TLS peer.
        let mut startup = BytesMut::new();
        startup.put_i32(0);
        startup.put_i32(196_608);
        startup.extend_from_slice(b"user\0postgres\0database\0postgres\0\0");
        let len = i32::try_from(startup.len()).unwrap();
        startup[..4].copy_from_slice(&len.to_be_bytes());
        tls.write_all(&startup).await?;
        tls.flush().await?;
        let mut byte = [0u8; 1];
        let n = tls.read(&mut byte).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "server closed TLS stream",
            ));
        }
        Ok(())
    }

    async fn ssl_upgrade(
        addr: SocketAddr,
        ca_pem: &[u8],
        client_auth: Option<(&[u8], &[u8])>,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut tcp = TcpStream::connect(addr).await?;
        let mut req = BytesMut::with_capacity(8);
        req.put_i32(8);
        req.put_i32(80_877_103);
        tcp.write_all(&req).await?;
        let mut reply = [0u8; 1];
        tcp.read_exact(&mut reply).await?;
        assert_eq!(reply[0], b'S', "expected server to accept SSLRequest");

        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            roots.add(cert.unwrap()).unwrap();
        }
        let builder = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let cfg = match client_auth {
            Some((cert_pem, key_pem)) => {
                let client_certs = pki::tls::parse_cert_chain(cert_pem).unwrap();
                let client_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem).unwrap();
                builder
                    .with_client_auth_cert(client_certs, client_key)
                    .unwrap()
            }
            None => builder.with_no_client_auth(),
        };
        let connector = TlsConnector::from(Arc::new(cfg));
        connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }

    pub async fn connect_tls(
        addr: SocketAddr,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        user: &str,
        database: &str,
        password: Option<&str>,
    ) -> Result<Self, (String, String)> {
        let tls = Self::ssl_upgrade(addr, ca_pem, Some((client_cert_pem, client_key_pem)))
            .await
            .unwrap();
        let mut client = Self { stream: tls };
        client.handshake(user, database, password, &[]).await?;
        Ok(client)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> PgTestClient<S> {
    async fn handshake(
        &mut self,
        user: &str,
        database: &str,
        password: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<(), (String, String)> {
        let mut buf = BytesMut::new();
        buf.put_i32(0);
        buf.put_i32(196_608);
        for (k, v) in [("user", user), ("database", database)]
            .into_iter()
            .chain(extra.iter().copied())
        {
            buf.put_slice(k.as_bytes());
            buf.put_u8(0);
            buf.put_slice(v.as_bytes());
            buf.put_u8(0);
        }
        buf.put_u8(0);
        let len = buf.len() as i32;
        buf[0..4].copy_from_slice(&len.to_be_bytes());
        self.stream.write_all(&buf).await.unwrap();
        self.stream.flush().await.unwrap();

        loop {
            let (tag, body) = self.read_frame().await;
            match tag {
                b'R' => {
                    let kind = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    match kind {
                        0 => {} // AuthOk
                        3 => {
                            let pw = password.unwrap_or("");
                            let mut payload = pw.as_bytes().to_vec();
                            payload.push(0);
                            self.write_frame(b'p', &payload).await;
                        }
                        10 => {
                            let pw = password.unwrap_or("");
                            self.run_scram_client(user, pw).await?;
                        }
                        other => panic!("unexpected auth kind {other}"),
                    }
                }
                b'S' | b'K' => {}
                b'Z' => return Ok(()),
                b'E' => return Err(parse_error_fields(&body)),
                other => panic!("unexpected startup backend tag 0x{other:02x}"),
            }
        }
    }

    async fn run_scram_client(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<(), (String, String)> {
        let client_nonce = "e2eClientNonce123456";
        let client_first_bare = format!("n={user},r={client_nonce}");
        let client_first = format!("n,,{client_first_bare}");
        let mut init_payload = BytesMut::new();
        init_payload.put_slice(b"SCRAM-SHA-256\0");
        init_payload.put_i32(client_first.len() as i32);
        init_payload.put_slice(client_first.as_bytes());
        self.write_frame(b'p', &init_payload).await;

        let (tag, body) = self.read_frame().await;
        if tag == b'E' {
            return Err(parse_error_fields(&body));
        }
        assert_eq!(tag, b'R');
        let kind = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        assert_eq!(kind, 11);
        let server_first = std::str::from_utf8(&body[4..]).unwrap();
        let mut combined_nonce = "";
        let mut salt_b64 = "";
        let mut iters = 4096u32;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                combined_nonce = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iters = v.parse().unwrap();
            }
        }
        let salt = B64.decode(salt_b64).unwrap();
        let salted = pbkdf2(password.as_bytes(), &salt, iters);
        let client_key = hmac256(&salted, b"Client Key");
        let stored_key: [u8; 32] = Sha256::digest(client_key).into();
        let server_key = hmac256(&salted, b"Server Key");
        let without_proof = format!("c={},r={combined_nonce}", B64.encode(b"n,,"));
        let auth_msg = format!("{client_first_bare},{server_first},{without_proof}");
        let client_sig = hmac256(&stored_key, auth_msg.as_bytes());
        let mut proof = [0u8; 32];
        for i in 0..32 {
            proof[i] = client_key[i] ^ client_sig[i];
        }
        let client_final = format!("{without_proof},p={}", B64.encode(proof));
        self.write_frame(b'p', client_final.as_bytes()).await;

        let (tag2, body2) = self.read_frame().await;
        if tag2 == b'E' {
            return Err(parse_error_fields(&body2));
        }
        assert_eq!(tag2, b'R');
        let kind2 = i32::from_be_bytes([body2[0], body2[1], body2[2], body2[3]]);
        assert_eq!(kind2, 12);
        let server_final = std::str::from_utf8(&body2[4..]).unwrap();
        let expected_sig = B64.encode(hmac256(&server_key, auth_msg.as_bytes()));
        assert_eq!(server_final, format!("v={expected_sig}"));
        Ok(())
    }

    pub async fn simple_query(&mut self, sql: &str) -> PgQueryResp {
        let mut payload = sql.as_bytes().to_vec();
        payload.push(0);
        self.write_frame(b'Q', &payload).await;
        self.collect_until_ready().await
    }

    pub async fn query_ok(&mut self, sql: &str) -> PgQueryResp {
        let resp = self.simple_query(sql).await;
        assert!(resp.error_sqlstate.is_none(), "{sql}: {resp:?}");
        resp
    }

    pub async fn extended_query(
        &mut self,
        sql: &str,
        param_oids: &[u32],
        params: &[Option<&[u8]>],
        param_formats: &[i16],
        result_formats: &[i16],
    ) -> PgQueryResp {
        // Parse
        let mut p = BytesMut::new();
        p.put_slice(b"stmt1\0");
        p.put_slice(sql.as_bytes());
        p.put_u8(0);
        p.put_i16(param_oids.len() as i16);
        for &oid in param_oids {
            p.put_i32(oid as i32);
        }
        self.write_frame(b'P', &p).await;

        // Bind
        let mut b = BytesMut::new();
        b.put_slice(b"portal1\0stmt1\0");
        b.put_i16(param_formats.len() as i16);
        for &f in param_formats {
            b.put_i16(f);
        }
        b.put_i16(params.len() as i16);
        for param in params {
            match param {
                None => b.put_i32(-1),
                Some(bytes) => {
                    b.put_i32(bytes.len() as i32);
                    b.put_slice(bytes);
                }
            }
        }
        b.put_i16(result_formats.len() as i16);
        for &f in result_formats {
            b.put_i16(f);
        }
        self.write_frame(b'B', &b).await;

        // Describe Portal
        let mut d = BytesMut::new();
        d.put_u8(b'P');
        d.put_slice(b"portal1\0");
        self.write_frame(b'D', &d).await;

        // Execute
        let mut e = BytesMut::new();
        e.put_slice(b"portal1\0");
        e.put_i32(0);
        self.write_frame(b'E', &e).await;

        // Close statement
        let mut c = BytesMut::new();
        c.put_u8(b'S');
        c.put_slice(b"stmt1\0");
        self.write_frame(b'C', &c).await;

        // Sync
        self.write_frame(b'S', &[]).await;
        self.collect_until_ready().await
    }

    /// Pipeline a parameterless statement Describe with Bind and Execute.
    /// If Describe errors, the server must discard the remaining frames until Sync.
    pub async fn describe_statement_pipeline(&mut self, sql: &str) -> PgQueryResp {
        let mut p = BytesMut::new();
        p.put_slice(b"describe_stmt\0");
        p.put_slice(sql.as_bytes());
        p.put_u8(0);
        p.put_i16(0);
        self.write_frame(b'P', &p).await;
        self.write_frame(b'D', b"Sdescribe_stmt\0").await;
        let mut b = BytesMut::new();
        b.put_slice(b"describe_portal\0describe_stmt\0");
        b.put_i16(0);
        b.put_i16(0);
        b.put_i16(0);
        self.write_frame(b'B', &b).await;
        let mut e = BytesMut::new();
        e.put_slice(b"describe_portal\0");
        e.put_i32(0);
        self.write_frame(b'E', &e).await;
        self.write_frame(b'S', &[]).await;
        self.collect_until_ready().await
    }

    pub async fn copy_in(&mut self, sql: &str, payload_data: &[u8]) -> PgQueryResp {
        let mut payload = sql.as_bytes().to_vec();
        payload.push(0);
        self.write_frame(b'Q', &payload).await;
        let (tag, _) = self.read_frame().await;
        assert_eq!(tag, b'G', "expected CopyInResponse");
        self.write_frame(b'd', payload_data).await;
        self.write_frame(b'c', &[]).await;
        self.collect_until_ready().await
    }

    pub async fn copy_out(&mut self, sql: &str) -> (Vec<u8>, PgQueryResp) {
        let mut payload = sql.as_bytes().to_vec();
        payload.push(0);
        self.write_frame(b'Q', &payload).await;
        let mut out_bytes = Vec::new();
        let mut resp = PgQueryResp {
            columns: Vec::new(),
            rows: Vec::new(),
            tags: Vec::new(),
            error_sqlstate: None,
            error_message: None,
            tx_status: b'I',
        };
        loop {
            let (tag, body) = self.read_frame().await;
            match tag {
                b'H' | b'c' => {}
                b'd' => out_bytes.extend_from_slice(&body),
                b'C' => {
                    let s = std::str::from_utf8(&body[..body.len() - 1]).unwrap();
                    resp.tags.push(s.to_owned());
                }
                b'E' => {
                    let (c, m) = parse_error_fields(&body);
                    resp.error_sqlstate = Some(c);
                    resp.error_message = Some(m);
                }
                b'Z' => {
                    resp.tx_status = body[0];
                    return (out_bytes, resp);
                }
                _ => {}
            }
        }
    }

    async fn collect_until_ready(&mut self) -> PgQueryResp {
        let mut resp = PgQueryResp {
            columns: Vec::new(),
            rows: Vec::new(),
            tags: Vec::new(),
            error_sqlstate: None,
            error_message: None,
            tx_status: b'I',
        };
        loop {
            let (tag, body) = self.read_frame().await;
            match tag {
                b'T' => {
                    let ncols = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    for _ in 0..ncols {
                        let nul = body[pos..].iter().position(|&b| b == 0).unwrap();
                        let name = std::str::from_utf8(&body[pos..pos + nul])
                            .unwrap()
                            .to_owned();
                        pos += nul + 1;
                        let _table_oid = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4;
                        let _attr = i16::from_be_bytes(body[pos..pos + 2].try_into().unwrap());
                        pos += 2;
                        let type_oid = u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4 + 2 + 4 + 2;
                        resp.columns.push((name, type_oid));
                    }
                }
                b'D' => {
                    let ncols = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    let mut row = Vec::with_capacity(ncols);
                    for _ in 0..ncols {
                        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4;
                        if len < 0 {
                            row.push(None);
                        } else {
                            let end = pos + len as usize;
                            row.push(Some(String::from_utf8_lossy(&body[pos..end]).into_owned()));
                            pos = end;
                        }
                    }
                    resp.rows.push(row);
                }
                b'C' => {
                    let s = std::str::from_utf8(&body[..body.len() - 1]).unwrap();
                    resp.tags.push(s.to_owned());
                }
                b'E' => {
                    let (c, m) = parse_error_fields(&body);
                    resp.error_sqlstate = Some(c);
                    resp.error_message = Some(m);
                }
                b'Z' => {
                    resp.tx_status = body[0];
                    return resp;
                }
                b'1' | b'2' | b'3' | b'n' | b't' | b'I' | b's' => {}
                other => panic!("unexpected backend frame 0x{other:02x}"),
            }
        }
    }

    async fn write_frame(&mut self, tag: u8, payload: &[u8]) {
        let mut frame = BytesMut::with_capacity(5 + payload.len());
        frame.put_u8(tag);
        frame.put_i32((4 + payload.len()) as i32);
        frame.put_slice(payload);
        self.stream.write_all(&frame).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    async fn read_frame(&mut self) -> (u8, Vec<u8>) {
        let tag = self.stream.read_u8().await.unwrap();
        let len = self.stream.read_i32().await.unwrap() as usize;
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() {
            self.stream.read_exact(&mut body).await.unwrap();
        }
        (tag, body)
    }
}

fn parse_error_fields(body: &[u8]) -> (String, String) {
    let mut pos = 0;
    let mut code = String::new();
    let mut msg = String::new();
    while pos < body.len() && body[pos] != 0 {
        let kind = body[pos];
        pos += 1;
        let nul = body[pos..].iter().position(|&b| b == 0).unwrap();
        let val = std::str::from_utf8(&body[pos..pos + nul]).unwrap();
        pos += nul + 1;
        if kind == b'C' {
            code = val.to_owned();
        } else if kind == b'M' {
            msg = val.to_owned();
        }
    }
    (code, msg)
}

/// Signed HTTP/1.1 client for `:8086` AWS RDS Data API (`rds-data`).
/// Send one SigV4-signed Data API request to a gw-rdb `:8086` listener over cluster
/// mTLS as the stack's `PeerRole::Edge` leaf (the listener admits only edge peers). `addr` is
/// the stack's own gateway or a replica gateway sharing its cluster CA.
pub async fn send_rds_data_request(
    stack: &LiveRdbStack,
    addr: SocketAddr,
    path: &str,
    body_json: &JsonValue,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
) -> (u16, Option<String>, JsonValue) {
    let (status, headers, body) = live_data_request(
        stack,
        addr,
        path,
        body_json,
        (access_key, secret_key, session_token),
        &[],
    )
    .await;
    let error = headers
        .into_iter()
        .find(|(k, _)| k == "x-amzn-errortype")
        .map(|(_, v)| v);
    (status, error, serde_json::from_slice(&body).unwrap())
}

pub use gateway_kit::http::test_support::data_request;
pub async fn live_data_request(
    stack: &LiveRdbStack,
    addr: SocketAddr,
    path: &str,
    body_json: &JsonValue,
    (ak, sk, token): (&str, &str, Option<&str>),
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let body = serde_json::to_vec(body_json).unwrap();
    let session = token.map(|value| ("x-amz-security-token", value));
    let signed = data_request(
        path,
        &body,
        &addr.to_string(),
        ak,
        sk,
        session.as_slice(),
        now_secs(),
    )
    .body(())
    .unwrap();
    let mut req = format!("POST {path} HTTP/1.1\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in signed.headers() {
        req.push_str(&format!("{k}: {}\r\n", v.to_str().unwrap()));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    let material = pki::tls::ClusterPeerMaterial::from_pem(
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        &stack.ca_pem,
    )
    .unwrap();
    let mut cfg = (*material.client_config().unwrap()).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let resp_headers = head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status, resp_headers, raw[split + 4..].to_vec())
}

/// Shared SigV4 Data API client eliminating repeated resourceArn/secretArn/database request builders.
pub struct DataApiClient<'a> {
    pub stack: &'a LiveRdbStack,
    pub addr: SocketAddr,
    pub resource_arn: &'a str,
    pub secret_arn: &'a str,
    pub database: &'a str,
    pub ak: &'a str,
    pub sk: &'a str,
    pub session_token: Option<&'a str>,
}

impl<'a> DataApiClient<'a> {
    pub fn new(
        stack: &'a LiveRdbStack,
        resource_arn: &'a str,
        secret_arn: &'a str,
        ak: &'a str,
        sk: &'a str,
        session_token: Option<&'a str>,
    ) -> Self {
        Self {
            stack,
            addr: stack.gw.data_api_addr(),
            resource_arn,
            secret_arn,
            database: "postgres",
            ak,
            sk,
            session_token,
        }
    }

    pub async fn call(&self, path: &str, body: &JsonValue) -> (u16, Option<String>, JsonValue) {
        send_rds_data_request(
            self.stack,
            self.addr,
            path,
            body,
            self.ak,
            self.sk,
            self.session_token,
        )
        .await
    }

    pub async fn execute(&self, sql: &str, extra: JsonValue) -> (u16, Option<String>, JsonValue) {
        let mut body = serde_json::json!({
            "resourceArn": self.resource_arn,
            "secretArn": self.secret_arn,
            "database": self.database,
            "sql": sql,
        });
        if let (Some(dst), Some(src)) = (body.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        self.call("/Execute", &body).await
    }

    pub async fn exec_ok(&self, sql: &str) -> JsonValue {
        let (st, _, body) = self.execute(sql, serde_json::json!({})).await;
        assert_eq!(st, 200, "SQL failed: {sql}\nresponse: {body}");
        body
    }

    pub async fn begin_tx(&self) -> (u16, Option<String>, JsonValue) {
        self.call(
            "/BeginTransaction",
            &serde_json::json!({
                "resourceArn": self.resource_arn,
                "secretArn": self.secret_arn,
                "database": self.database,
            }),
        )
        .await
    }

    pub async fn finish_tx(&self, path: &str, tx_id: &str) -> (u16, Option<String>, JsonValue) {
        self.call(
            path,
            &serde_json::json!({
                "resourceArn": self.resource_arn,
                "secretArn": self.secret_arn,
                "transactionId": tx_id,
            }),
        )
        .await
    }
}
