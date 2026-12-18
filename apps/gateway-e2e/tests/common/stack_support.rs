//! Shared signed-stack gateway fixture primitives reused across `data_gateways` and `stack_triggers`.
#![allow(dead_code)]

use super::cluster::LeafIssuer;
use auth::authz::{ActorAuthority, UpsertRoleInput};
use contracts::{
    controller::PeerRole,
    table::{
        PlatformTableClient,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    },
};
use model::time::Clock;
use serde_json::json;
use stack::{
    engine::ResourceGraph,
    lower::{MainTarget, lower},
    spec::{parse_toml, validate},
};
use stack_client::StackRegistryClient;
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    http_client::{Bytes, HttpClient, HttpClientConfig},
    public_client::{
        PublicApiError, PublicClient, RequestSigner,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
};

pub struct StaticCreds(pub Credentials);

#[async_trait::async_trait]
impl CredentialProvider for StaticCreds {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

/// Deterministic clock rebased on `AcquireLease` so cold debug operations stay inside the
/// 1-second signed authorization evidence window.
pub struct FixtureClock(pub AtomicU64);

impl FixtureClock {
    pub fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }

    pub fn advance_to(&self, ms: u64) {
        self.0.fetch_max(ms, SeqCst);
    }

    pub fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, SeqCst);
    }
}

impl Clock for FixtureClock {
    fn now_ms(&self) -> u64 {
        self.0.load(SeqCst)
    }
}

pub struct RegistrySigner {
    pub clocks: Vec<Arc<FixtureClock>>,
}

impl RequestSigner for RegistrySigner {
    fn sign(
        &self,
        req: &mut http::Request<Bytes>,
        creds: &Credentials,
        region: &str,
        service: &str,
        seconds: u64,
    ) -> Result<(), PublicApiError> {
        use contracts::stack_rpc::{Call, Operation::AcquireLease};
        let call: Call<stack::registry::Registry> =
            contracts::stack_rpc::decode(req.body()).unwrap();
        if matches!(call.op, AcquireLease { .. }) {
            let now = seconds * 1000;
            for clock in &self.clocks {
                clock.advance_to(now);
            }
        }
        auth::sigv4::SigV4Signer.sign(req, creds, region, service, seconds)
    }
}

pub fn lower_root_graph(toml: &str, region: &str) -> ResourceGraph {
    lower(
        &validate(&parse_toml(toml).unwrap()).unwrap(),
        &MainTarget {
            region,
            account: "root",
        },
    )
    .unwrap()
}

pub fn ensure_auth_tables(platform: &PlatformTableClient) -> model::Result<()> {
    platform.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        auth_sessions_spec(),
        shield_quarantine_spec(),
    ])?;
    Ok(())
}

/// Create a static key + IAM role with `inline_policy_json` and return assumed-role STS credentials.
pub async fn mint_sts_with_policy(
    authority: &auth::Authority,
    admin_cookie: &str,
    admin_csrf: &str,
    name: &str,
    description: &str,
    inline_policy_json: String,
) -> model::Result<Credentials> {
    let key = authority
        .create_static_key(
            admin_cookie,
            admin_csrf,
            auth::static_key::CreateStaticKeyRequest {
                name: name.into(),
                description: description.into(),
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
    let role_arn = contracts::authz::Arn::iam_role("root", name).to_gamja_arn();
    authority.authz_store().upsert_role(
        &ActorAuthority::root(),
        UpsertRoleInput {
            namespace: "root".into(),
            name: name.into(),
            description: None,
            trust_policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": contracts::iam_actions::sts::ASSUME_ROLE
                }]
            })
            .to_string(),
            inline_policy_json: Some(inline_policy_json),
            attached_policies: vec![],
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    let session = authority.signing_session(&key.access_key).await?.unwrap();
    let sts = authority
        .assume_role_with_session(
            &key.access_key,
            &session,
            auth::sts::assume::AssumeRoleRequest {
                role_arn: &role_arn,
                role_session_name: name,
                duration_seconds: Some(900),
                ..Default::default()
            },
        )
        .await?
        .credentials;
    Ok(Credentials {
        access_key_id: sts.access_key_id,
        secret_access_key: sts.secret_access_key,
        session_token: Some(sts.session_token.into()),
        expires_at: Some(sts.expiration),
    })
}

/// Create a static key + IAM role with `actions` and return assumed-role STS credentials.
pub async fn mint_operator_sts(
    authority: &auth::Authority,
    admin: &auth::ConsoleSession,
    name: &str,
    actions: &str,
) -> model::Result<Credentials> {
    mint_sts_with_policy(
        authority,
        &admin.cookie,
        &admin.csrf_token,
        name,
        "stack e2e",
        json!({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]
        })
        .to_string(),
    )
    .await
}

/// Running loopback `IdVaultService` + `StackRegistryClient` for signed stack lease & registry calls.
pub struct StackRegistryServer {
    pub client: StackRegistryClient,
    pub public_client: Arc<PublicClient>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<model::Result<()>>>,
}

impl StackRegistryServer {
    pub async fn start(
        agent_addr: SocketAddr,
        pki: &LeafIssuer<'_>,
        authority: Arc<auth::Authority>,
        region: &str,
        creds: Arc<StaticCreds>,
        clocks: Vec<Arc<FixtureClock>>,
        spec_bytes: &[u8],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (cert, key) = pki.material(PeerRole::IdVault, "stack-vault-1")?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent_addr),
            AgentPoolConfig::mtls(pki.ca_bytes(), &cert, &key)?,
        )?;
        let tables = Arc::new(pool.pooled_platform_table());
        let ids = id_vault::tables::ensure_vault_tables(tables.as_ref(), tables.as_ref())?;
        let vault = id_vault::IdVaultService::new(
            id_vault::tables::VaultStore::new(tables, ids),
            authority,
            Arc::new(id_vault::crypto::StaticAutoUnseal::from_bytes([42; 32])),
            Default::default(),
            None,
        )
        .with_stack_pool(pool);
        vault.bootstrap_auto_unseal()?;
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let addr = listener.local_addr()?;
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(gateway_kit::http::serve_api_http(
            listener,
            None,
            gateway_kit::http::HttpServerConfig::api(
                8,
                Duration::from_secs(5),
                Duration::from_millis(200),
            ),
            rx,
            move |request, peer| {
                id_vault::http::handle_hyper_request(
                    vault.clone(),
                    request,
                    peer.map(|a| a.ip()),
                    None,
                )
            },
        ));
        let registry = Arc::new(PublicClient::new(
            &format!("http://{addr}"),
            region,
            creds,
            Arc::new(RegistrySigner { clocks }),
            HttpClient::new(HttpClientConfig::default())?,
        )?);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(spec_bytes)?;
        let client = StackRegistryClient::public(registry.clone(), gz.finish()?);
        Ok(Self {
            client,
            public_client: registry,
            stop,
            task: Some(task),
        })
    }

    pub async fn shutdown(mut self) -> Result<(), Box<dyn std::error::Error>> {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.await??;
        }
        Ok(())
    }
}

impl Drop for StackRegistryServer {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
