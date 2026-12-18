use super::*;
use crate::crypto::StaticAutoUnseal;
use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput},
    sigv4::SigV4Signer,
    static_key::CreateStaticKeyRequest,
};
use contracts::table::platform_specs::stack_registry_spec;
use gateway_kit::http::{HttpServerConfig, serve_api_http, test_support::ClusterTestPki};
use pki::PeerRole;
use stack_client::{StackRegistryClient, conformance};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig,
    ext_rpc::stack::{Extension, Handler},
    http_client::{HttpClient, HttpClientConfig},
    public_client::{
        PublicClient,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
    start_multiplex_tls,
};

const REGION: &str = "us-east-1";

#[derive(Clone)]
struct Key(Credentials);
#[async_trait::async_trait]
impl CredentialProvider for Key {
    async fn credentials(&self) -> std::result::Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

impl Key {
    async fn new(
        svc: &IdVaultService,
        ns: &str,
        name: &str,
        statements: serde_json::Value,
    ) -> Result<Self> {
        let key = svc
            .authority
            .create_static_key_as_root(CreateStaticKeyRequest {
                name: name.into(),
                namespace: Some(ns.into()),
                role_arn: Some(Arn::iam_role(ns, "StackRole").to_gamja_arn()),
                policy_json: Some(
                    serde_json::json!({"Version":"2012-10-17","Statement":statements}).to_string(),
                ),
                ..Default::default()
            })
            .await?;
        Ok(Self(Credentials {
            access_key_id: key.access_key,
            secret_access_key: key.secret_access_key,
            session_token: None,
            expires_at: None,
        }))
    }
    fn client(&self, endpoint: &str) -> StackRegistryClient {
        let http = PublicClient::new(
            endpoint,
            REGION,
            Arc::new(self.clone()),
            Arc::new(SigV4Signer),
            HttpClient::new(HttpClientConfig::default()).unwrap(),
        )
        .unwrap();
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast())
            .finish()
            .unwrap();
        StackRegistryClient::public(Arc::new(http), gz)
    }
}

fn allow(action: &str, resource: &str) -> serde_json::Value {
    serde_json::json!({"Effect":"Allow","Action":action,"Resource":resource})
}

fn namespace(svc: &IdVaultService, name: &str) -> Result<()> {
    svc.authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: name.into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    svc.authority.authz_store().upsert_role(
        &ActorAuthority::root(),
        auth::authz::UpsertRoleInput {
            namespace: name.into(),
            name: "StackRole".into(),
            description: None,
            trust_policy_json: serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"https://id.gamja.test"},"Action":"sts:AssumeRoleWithWebIdentity"}]}).to_string(),
            attached_policies: vec![],
            inline_policy_json: Some(serde_json::json!({"Version":"2012-10-17","Statement":[allow(actions::ALL,"*")]}).to_string()),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    svc.authority.sync_authz_epoch()?;
    Ok(())
}

mod scale {
    use super::*;
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    // Small fixed per-wave concurrency across 4 independent 25-graph waves
    // (24 concurrent graphs total) so graphs overlap disk-sync waits and avoid
    // serializing all 100 graphs on one vault idp_tokens write lock or wave
    // straggler barriers, without starving the heavy profile's other soak tests.
    const WORKERS_PER_WAVE: usize = 6;
    const WAVE_GRAPHS: usize = 25;

    // Sparse image capacity for one 25-graph wave's replay tokens and tables.
    const SCALE_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

    struct ScaleRouted {
        engine: Arc<table::engine::TableEngine>,
        tables: parking_lot::RwLock<HashMap<String, contracts::table::TableId>>,
    }

    impl Handler for ScaleRouted {
        type Api = Registry;
        fn handle(&self, req: Call<Registry>) -> Reply<Registry> {
            let id = *self
                .tables
                .read()
                .get(&req.target.account)
                .unwrap_or_else(|| panic!("missing scale registry for {}", req.target.account));
            gamja_agent::TestRegistry(
                Arc::clone(&self.engine) as Arc<dyn contracts::table::TablePort>,
                id,
            )
            .handle(req)
        }
    }

    struct ScalePki {
        ca: Vec<u8>,
        agent_cert: Vec<u8>,
        agent_key: Vec<u8>,
        vault_cert: Vec<u8>,
        vault_key: Vec<u8>,
    }

    impl ScalePki {
        fn new() -> Self {
            let pki = ClusterTestPki::new();
            let (agent_cert, agent_key) = pki.leaf_bytes(PeerRole::Agent, "agent");
            let (vault_cert, vault_key) = pki.leaf_bytes(PeerRole::IdVault, "client");
            Self {
                ca: pki.ca_pem().as_bytes().to_vec(),
                agent_cert,
                agent_key,
                vault_cert,
                vault_key,
            }
        }

        fn vault_pool(&self, addr: std::net::SocketAddr) -> Result<AgentPool> {
            AgentPool::direct(
                AgentEndpoint::direct(addr),
                AgentPoolConfig::mtls(&self.ca, &self.vault_cert, &self.vault_key)?,
            )
        }
    }

    fn open_scale_engine(
        name: &str,
    ) -> Result<(tempfile::TempDir, Arc<table::engine::TableEngine>)> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join(name);
        let group = volume::device::Group::create_image(&img, SCALE_IMAGE_BYTES)?;
        let vol = Arc::new(volume::Store::new(
            group,
            volume::Limits::for_memory_budget(64 * 1024 * 1024)?,
        )?);
        let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
            vol.block_container(),
            Some(Arc::clone(&vol)),
        )?);
        Ok((dir, Arc::new(table::engine::TableEngine::new(vol, slab))))
    }

    async fn run_wave(seeds: std::ops::Range<usize>, pki: &Arc<ScalePki>) -> Result<()> {
        let (vault_dir, vault_engine) =
            tokio::task::spawn_blocking(|| open_scale_engine("vault.img"))
                .await
                .unwrap()?;
        let h = crate::tests::test_vault_on_engine(
            Some(vault_dir),
            vault_engine,
            Arc::new(StaticAutoUnseal::from_bytes([45; 32])),
            None,
            |_| {},
        )
        .await?;
        let spec = stack_registry_spec();
        let base_id = h.platform_tables.ensure_table(&spec)?;
        let svc_setup = Arc::clone(&h.svc);
        let pki_setup = Arc::clone(pki);
        let (_registry_dir, routed, server, vault) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                svc_setup.bootstrap_auto_unseal()?;
                let (registry_dir, engine) = open_scale_engine("registry.img")?;
                let routed = Arc::new(ScaleRouted {
                    engine,
                    tables: parking_lot::RwLock::new(HashMap::new()),
                });
                let ext = Extension(Arc::clone(&routed));
                let services = MultiplexServices::builder().with_extension(&ext)?.build();
                let mut server_cfg = ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into());
                server_cfg.max_workers = WORKERS_PER_WAVE.max(8);
                let server = start_multiplex_tls(
                    server_cfg,
                    services,
                    &pki_setup.agent_cert,
                    &pki_setup.agent_key,
                    &pki_setup.ca,
                )?;
                let vault = pki_setup.vault_pool(server.address())?;
                Ok((registry_dir, routed, server, vault))
            })
            .await
            .unwrap()?;

        let svc = h.svc.clone().with_stack_pool(vault);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let http_svc = svc.clone();
        let http = tokio::spawn(serve_api_http(
            listener,
            None,
            HttpServerConfig::api(
                WORKERS_PER_WAVE * 2,
                Duration::from_secs(5),
                Duration::from_millis(200),
            ),
            stopping,
            move |request, peer| {
                crate::http::handle_hyper_request(
                    http_svc.clone(),
                    request,
                    peer.map(|addr| addr.ip()),
                    None,
                )
            },
        ));

        let next_seed = Arc::new(AtomicUsize::new(seeds.start));
        let end_seed = seeds.end;
        let ns_lock = Arc::new(tokio::sync::Mutex::new(()));
        let workers = WORKERS_PER_WAVE.min(seeds.len().max(1));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..workers {
            let svc = Arc::clone(&svc);
            let routed = Arc::clone(&routed);
            let endpoint = endpoint.clone();
            let spec = spec.clone();
            let next_seed = Arc::clone(&next_seed);
            let ns_lock = Arc::clone(&ns_lock);
            tasks.spawn(async move {
                loop {
                    let seed = next_seed.fetch_add(1, Ordering::Relaxed);
                    if seed >= end_seed {
                        break;
                    }
                    let ns = format!("prop-{seed}");
                    let table_id =
                        contracts::table::TableId(base_id.0 + (seed - seeds.start) as u64);
                    let engine = Arc::clone(&routed.engine);
                    let spec_clone = spec.clone();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let mut schema =
                            spec_clone.to_table_schema(table_id, model::time::now_ms())?;
                        schema.name = format!("{}-{seed}", schema.name);
                        engine.create_table(&schema)
                    })
                    .await
                    .unwrap()?;
                    routed.tables.write().insert(ns.clone(), table_id);

                    let graph_res = async {
                        {
                            let _guard = ns_lock.lock().await;
                            let svc_ns = Arc::clone(&svc);
                            let ns_name = ns.clone();
                            tokio::task::spawn_blocking(move || namespace(&svc_ns, &ns_name))
                                .await
                                .unwrap()?;
                        }
                        let full = Key::new(
                            &svc,
                            &ns,
                            "all",
                            serde_json::json!([allow(actions::ALL, "*")]),
                        )
                        .await?;
                        let graph = full.client(&endpoint);
                        conformance::property::run_range(|| graph.clone(), seed..seed + 1)
                            .await
                            .unwrap_or_else(|e| panic!("HTTP graph {seed}: {e:?}"));
                        Ok::<(), Error>(())
                    }
                    .await;
                    routed.tables.write().remove(&ns);
                    graph_res?;
                }
                Ok::<(), Error>(())
            });
        }

        let mut first_err: Option<Error> = None;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => std::panic::resume_unwind(e.into_panic()),
            }
        }
        stop.send(true).expect("stop HTTP listener");
        http.await.unwrap()?;
        server.shutdown()?;
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    async fn check_graphs(count: usize) -> Result<()> {
        // Share immutable PKI across all graphs and run independent 25-graph
        // waves concurrently with bounded worker concurrency, giving every
        // graph its own fresh, empty registry table, namespace, and static key.
        let pki = Arc::new(ScalePki::new());
        let mut waves = tokio::task::JoinSet::new();
        let mut start = 0;
        while start < count {
            let end = (start + WAVE_GRAPHS).min(count);
            let pki = Arc::clone(&pki);
            waves.spawn(async move { run_wave(start..end, &pki).await });
            start = end;
        }
        let mut first_err: Option<Error> = None;
        while let Some(joined) = waves.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => std::panic::resume_unwind(e.into_panic()),
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn convergence() -> Result<()> {
        check_graphs(5).await
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "heavy: 100 independent transport graphs"]
    async fn convergence_100_graphs() -> Result<()> {
        check_graphs(100).await
    }
}
