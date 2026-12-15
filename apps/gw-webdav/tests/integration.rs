#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use auth::user::storage::{PropertyChange, PropertyStorage, Storage};
use contracts::{
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{FileProperty, FilesPort},
    table::{
        Item, PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, ScanReq,
        TablePort, TableScanPort,
        platform_specs::{auth_sessions_spec, shield_quarantine_spec},
    },
    test_support::{MemFiles, MemTable},
};
use gamja_gw_webdav::{
    RemoteFilesStorage, WebdavGatewayConfig, WebdavGatewayNode, config::BootstrapSettings,
};
use model::{DatasetId, Error, Result};
use std::{
    io::{Cursor, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, CatalogServices, FilesServices, MultiplexServices,
    ServerConfig, TableServices, bootstrap::write_pki_files_atomic, start_multiplex_tls,
};

/// Every `_gamja.auth.sessions` row (sessions, DAV credentials, static keys, counters).
fn auth_session_rows(platform: &PlatformTableClient, mem: &MemTable) -> Vec<Item> {
    let table_id = platform.ensure_table(&auth_sessions_spec()).unwrap();
    let mut rows = Vec::new();
    let mut start = None;
    loop {
        let page = mem
            .scan(&ScanReq {
                table_id,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: Default::default(),
                consistent_read: true,
                segment: 0,
                total_segments: 1,
                limit: 256,
                exclusive_start_key: start,
            })
            .unwrap();
        rows.extend(page.items);
        match page.last_evaluated_key {
            Some(key) => start = Some(key),
            None => return rows,
        }
    }
}

struct TestMtls {
    _dir: tempfile::TempDir,
    ca: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    cli_cert: Vec<u8>,
    cli_key: Vec<u8>,
    edge_cert: Vec<u8>,
    edge_key: Vec<u8>,
    vault_tls: gateway_kit::http::ClusterTlsSlot,
    client_tls_dir: std::path::PathBuf,
}

impl TestMtls {
    /// `PeerRole::Edge` client for the gateway's cluster mTLS `:8081` listener.
    fn edge_client(&self) -> transport::http_client::HttpClient {
        gateway_kit::http::test_support::cluster_peer_http_client(
            &self.edge_cert,
            &self.edge_key,
            &self.ca,
        )
    }
}

fn test_mtls() -> Result<TestMtls> {
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let now = pki::now_secs();
    let (mat, ca_auth) = pki::CaAuthority::generate("gw-webdav-int-test", now)?;
    let ca = mat.cert_pem.into_bytes();
    let dns = ["localhost".to_owned()];
    let ips = [std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let issue = |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let signed = ca_auth.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };
    let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1")?;
    let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayWebdav, "gw-webdav-1")?;
    let (edge_cert, edge_key) = issue(12, pki::PeerRole::Edge, "edge-1")?;
    let (cert, key) = issue(13, pki::PeerRole::IdVault, "vault-1")?;
    let vault_tls =
        gateway_kit::http::ClusterTlsReloader::new().install_material(&cert, &key, &ca)?;
    let client_tls_dir = dir.path().join("client-tls");
    write_pki_files_atomic(&client_tls_dir, &ca, &cli_cert, &cli_key)?;
    Ok(TestMtls {
        _dir: dir,
        ca,
        srv_cert,
        srv_key,
        cli_cert,
        cli_key,
        edge_cert,
        edge_key,
        vault_tls,
        client_tls_dir,
    })
}

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}

fn mount_tables(mem: &Arc<MemTable>) -> TableServices {
    let mut svc = TableServices::new(Arc::clone(mem) as Arc<dyn TablePort>);
    svc.directory = Some(Arc::clone(mem) as Arc<dyn PartitionDirectoryPort>);
    svc.platform_ensure = Some(Arc::clone(mem) as Arc<dyn PlatformTableEnsurePort>);
    svc
}

struct MemCatalog(Vec<Container>);
impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == kind).cloned().collect())
    }
    stubs! {
        fn create(Create) -> Result<Container> = Err(Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> Result<()> = Err(Error::Unauthorized);
        fn enter(DatasetId) -> Result<Box<dyn Send + Sync>> = Ok(Box::new(()));
    }
}

/// The credential authority (`gamja-id` in production) initializes `_gamja.auth.*`; gw-webdav
/// only opens it read-only.
async fn seed_credential_authority(mem: &Arc<MemTable>) -> Result<()> {
    let platform = PlatformTableClient::from_unified(Arc::clone(mem));
    let mut cfg = auth::Config::new("http://127.0.0.1:8081")?;
    cfg.network.allow_insecure_loopback = true;
    let seed = auth::Authority::new(platform, cfg).await?;
    seed.quiesce(Duration::from_secs(2)).await
}

#[tokio::test]
async fn webdav_remote_storage_and_gateway_serve_over_remote_agent() -> Result<()> {
    let share = Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 30,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let files = Arc::new(
        MemFiles::new(30)
            .with_export_id([0x33; 16])
            .with_write_batch_limit(None),
    );
    let mem_tables = Arc::new(MemTable::new());
    seed_credential_authority(&mem_tables).await?;
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(30), files))
        .with_table(mount_tables(&mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;

    let pool = AgentPool::direct(
        AgentEndpoint::direct(agent.address()),
        AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
    )?;
    let pf = pool.clone();
    let remote = RemoteFilesStorage::new(
        Arc::new(pool.pooled_catalog()),
        Arc::new(move |ds| Arc::new(pf.pooled_files(Some(ds))) as Arc<dyn FilesPort>),
        "localhost".into(),
        2049,
        false,
    );
    assert_eq!(remote.shares()?.len(), 1);
    remote.mkdir("docs", "notes")?;
    let up = remote.upload_typed(
        "docs",
        "notes/a.txt",
        &mut Cursor::new(b"webdav-hello".to_vec()),
        "text/plain",
    )?;
    assert_eq!(up.size, 12);
    let mut dl = Vec::new();
    remote.download("docs", "notes/a.txt", &up.version, &mut dl)?;
    assert_eq!(dl, b"webdav-hello");
    let p = FileProperty {
        namespace: "urn:test".into(),
        name: "author".into(),
        value: "gamja".into(),
    };
    let patched = remote.patch_properties(
        "docs",
        "notes/a.txt",
        &up.version,
        &[PropertyChange {
            set: true,
            property: p,
        }],
    )?;
    assert_eq!(remote.properties("docs", "notes/a.txt")?.len(), 1);
    remote.delete("docs", "notes/a.txt", &patched.version)?;

    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let gw = WebdavGatewayNode::start(WebdavGatewayConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(lo),
            bootstrap: Some(BootstrapSettings {
                controller_seeds: vec![],
                join_token: None,
                pki_dir: None,
                node_id: None,
                agent_addr: Some(agent.address().to_string()),
                tls_dir: Some(mtls.client_tls_dir.clone()),
                cert_dns: Vec::new(),
                cert_ips: Vec::new(),
            }),
            ..gateway_kit::BaseConfig::with_bind(lo)
        },
        public_origin: "http://127.0.0.1:8081".into(),
        allow_insecure_loopback: true,
        ..WebdavGatewayConfig::default()
    })
    .await?;

    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().unwrap(), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = mtls.edge_client();
    let req = transport::http_client::HttpRequest::new(
        transport::http_client::Method::from_bytes(b"PROPFIND").unwrap(),
        format!("https://{}/dav/docs/", gw.webdav_addr()),
    )
    .header("x-forwarded-proto", "https")
    .unwrap();
    let res = client.send(req).await.unwrap();
    assert!(res.status == 401 && res.headers.contains_key("www-authenticate"));

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn webdav_gateway_role_first_jwt_isolates_tenant_shares_via_principal_tag() -> Result<()> {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let key = SigningKey::from_bytes(&[7u8; 32]);
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "k1",
            "alg": "EdDSA",
            "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        }]
    })
    .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let iss_c = issuer.clone();
    let jwks_c = jwks;
    let oidc_task = tokio::spawn(async move {
        loop {
            let (mut s, _) = streaming::net::accept_resilient(&listener).await;
            let (iss, jwks) = (iss_c.clone(), jwks_c.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (st, body) = match path {
                    "/.well-known/openid-configuration" => (
                        "200 OK",
                        serde_json::json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/auth"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks"),
                            "code_challenge_methods_supported": ["S256"],
                        })
                        .to_string(),
                    ),
                    "/jwks" => ("200 OK", jwks),
                    _ => ("404 Not Found", "{}".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let acme_share = Container {
        kind: ContainerKind::Share,
        name: "acme".into(),
        id: "acme".into(),
        dataset: 40,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let beta_share = Container {
        kind: ContainerKind::Share,
        name: "beta".into(),
        id: "beta".into(),
        dataset: 41,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let mem_tables = Arc::new(MemTable::new());
    let svcs = MultiplexServices::default()
        .with_files(
            FilesServices::new()
                .with_dataset(
                    DatasetId(40),
                    Arc::new(MemFiles::new(40).with_export_id([0x51; 16])),
                )
                .with_dataset(
                    DatasetId(41),
                    Arc::new(MemFiles::new(41).with_export_id([0x52; 16])),
                ),
        )
        .with_table(mount_tables(&mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![
            acme_share, beta_share,
        ]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;

    use gateway_kit::{
        PlaneClass,
        http::test_support::{assert_stream_metrics, single_slot_planes},
    };
    let mut cfg = WebdavGatewayConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            plane_isolation: Some(single_slot_planes()),
            bootstrap: Some(BootstrapSettings {
                controller_seeds: vec![],
                join_token: None,
                pki_dir: None,
                node_id: None,
                agent_addr: Some(agent.address().to_string()),
                tls_dir: Some(mtls.client_tls_dir.clone()),
                cert_dns: Vec::new(),
                cert_ips: Vec::new(),
            }),
            ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        },
        public_origin: "http://127.0.0.1:8081".into(),
        allow_insecure_loopback: true,
        ..Default::default()
    };
    cfg.auth.oidc = Some(gamja_gw_webdav::config::OidcSettings {
        issuer: issuer.clone(),
        client_id: "gamja-webdav".into(),
        allowed_algorithms: vec!["EdDSA".into()],
        approved_endpoint_origins: vec![],
    });
    let authority = auth::Authority::new(
        PlatformTableClient::from_unified(mem_tables.clone()),
        cfg.build_auth_config()?,
    )
    .await?;
    let vault = gateway_kit::http::test_support::web_identity::MockIdVault::spawn(
        authority,
        mtls.vault_tls.clone(),
    )
    .await;
    cfg.id_vault_url = vault.url();
    let gw = WebdavGatewayNode::start(cfg).await?;

    let auth = gw.authority().unwrap();
    let seed_store = auth::authz::AuthzStore::new(
        PlatformTableClient::from_unified(Arc::clone(&mem_tables)),
        Default::default(),
    )?;
    let root = auth::authz::ActorAuthority::root();
    seed_store.upsert_namespace(
        &root,
        auth::authz::UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    seed_store.upsert_policy(
        &root,
        auth::authz::UpsertPolicyInput {
            namespace: "root".into(),
            name: "tenant-dav-pol".into(),
            description: None,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["webdav:Read","webdav:List","webdav:Write","webdav:Delete","webdav:Lock"],"Resource":["arn:gamja:webdav:::share/${aws:PrincipalTag/tenant_id}","arn:gamja:webdav:::share/${aws:PrincipalTag/tenant_id}/*"]}]}"#.into(),
        },
    )?;
    seed_store.upsert_role(
        &root,
        auth::authz::UpsertRoleInput {
            namespace: "root".into(),
            name: "tenant-dav".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
            attached_policies: vec!["tenant-dav-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.sync_authz_epoch()?;

    let now = model::time::now_secs();
    let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"k1"}"#);
    let pay = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "iss": issuer,
            "sub": "tenant-dav-user",
            "aud": "gamja-webdav",
            "iat": now,
            "exp": now + 600,
            "role": "tenant-dav",
            "https://aws.amazon.com/tags": { "principal_tags": { "tenant_id": "acme" } }
        })
        .to_string(),
    );
    let msg = format!("{hdr}.{pay}");
    let sig = URL_SAFE_NO_PAD.encode(key.sign(msg.as_bytes()).to_bytes());
    let jwt = format!("{msg}.{sig}");
    let basic = format!("Basic {}", STANDARD.encode(format!("tenant-dav:{jwt}")));
    let bearer = format!("Bearer {jwt}");

    // The verified Edge hop must explicitly describe the HTTPS client transport.
    let client = mtls.edge_client();
    let base = format!("https://{}", gw.webdav_addr());
    vault
        .offline
        .store(true, std::sync::atomic::Ordering::Release);
    let unavailable = client
        .send(
            transport::http_client::HttpRequest::new(
                transport::http_client::Method::HEAD,
                format!("{base}/dav/acme/"),
            )
            .header("x-forwarded-proto", "https")
            .unwrap()
            .header("authorization", &bearer)
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unavailable.status, 503);
    vault
        .offline
        .store(false, std::sync::atomic::Ordering::Release);
    for (idx, auth_hdr) in [&basic, &bearer].into_iter().enumerate() {
        let dir_path = format!("/dav/acme/folder-{idx}");
        let mk = client
            .send(
                transport::http_client::HttpRequest::new(
                    transport::http_client::Method::from_bytes(b"MKCOL").unwrap(),
                    format!("{base}{dir_path}"),
                )
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", auth_hdr)
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mk.status, 201);

        let deny = client
            .send(
                transport::http_client::HttpRequest::new(
                    transport::http_client::Method::from_bytes(b"MKCOL").unwrap(),
                    format!("{base}/dav/beta/denied-{idx}"),
                )
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", auth_hdr)
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny.status, 403);
    }

    let plane = gw.plane();
    let call = |method: &str| {
        let req = transport::http_client::HttpRequest::new(
            method.parse().unwrap(),
            format!("{base}/dav/acme/"),
        )
        .header("x-forwarded-proto", "https")
        .unwrap()
        .header("depth", "0")
        .unwrap()
        .header("authorization", &bearer)
        .unwrap();
        client.send(req)
    };
    let pre = plane.try_acquire_preauth().unwrap();
    let busy = call("PROPFIND").await.unwrap();
    assert_eq!(busy.status, 429);
    assert_eq!(busy.headers["retry-after"], "3");
    assert_eq!(busy.headers["cache-control"], "no-store");
    drop(pre);
    let dp = plane.try_acquire_post_auth(PlaneClass::Data).unwrap();
    assert_eq!(call("HEAD").await.unwrap().status, 429);
    assert_eq!(call("PROPFIND").await.unwrap().status, 207);
    drop(dp);
    let cp = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();
    assert_eq!(call("PROPFIND").await.unwrap().status, 429);
    let data = plane.snapshot().data.admitted_total;
    assert_ne!(call("HEAD").await.unwrap().status, 429);
    assert_eq!(plane.snapshot().data.admitted_total, data + 1);
    drop(cp);
    let tid = PlatformTableClient::from_unified(mem_tables.clone())
        .ensure_table(&shield_quarantine_spec())?;
    let record = contracts::security_shield::QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: "tenant-dav-user".into(),
            reason: "blocked".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-live".into(),
        quarantined_at_ms: model::time::now_ms(),
        quarantined_by: "controller".into(),
    };
    mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
        tid, &record, None,
    )?)?;
    let before = plane.snapshot().control.admitted_total;
    assert_eq!(call("MKCOL").await.unwrap().status, 403);
    assert_eq!(plane.snapshot().control.admitted_total, before);
    assert_stream_metrics(gw.metrics_addr().unwrap(), plane).await;
    oidc_task.abort();
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn webdav_gateway_syncs_quarantine_from_agent_and_rejects_writes_with_403() -> Result<()> {
    use contracts::{
        QUARANTINED_MSG,
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
    };

    let share = Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 31,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let files = Arc::new(
        MemFiles::new(31)
            .with_export_id([0x44; 16])
            .with_write_batch_limit(None),
    );
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&mem_tables));
    let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;

    // Pre-seed local admin credentials in the shared `_gamja.auth.sessions` table.
    let origin = "http://127.0.0.1:8081";
    let mut seed_cfg = auth::Config::new(origin)?;
    seed_cfg.network.allow_insecure_loopback = true;
    seed_cfg.providers.bootstrap_admin_password = Some("Webdav-Admin-Pass-1234!".to_owned().into());
    let seed_auth = auth::Authority::new(platform.clone(), seed_cfg).await?;
    // The credential authority (`gamja-id` in production) owns login; gw-webdav only verifies.
    let login = seed_auth
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            "Webdav-Admin-Pass-1234!".to_owned().into(),
        )
        .await?;
    let cookie = format!("gamja_session={}", login.cookie);
    let csrf = login.csrf_token;
    seed_auth.quiesce(Duration::from_secs(2)).await?;

    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(31), files))
        .with_table(mount_tables(&mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;

    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let gw = WebdavGatewayNode::start(WebdavGatewayConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: None,
            bootstrap: Some(BootstrapSettings {
                controller_seeds: vec![],
                join_token: None,
                pki_dir: None,
                node_id: None,
                agent_addr: Some(agent.address().to_string()),
                tls_dir: Some(mtls.client_tls_dir.clone()),
                cert_dns: Vec::new(),
                cert_ips: Vec::new(),
            }),
            ..gateway_kit::BaseConfig::with_bind(lo)
        },
        public_origin: origin.into(),
        allow_insecure_loopback: true,
        ..WebdavGatewayConfig::default()
    })
    .await?;

    // The verified Edge hop must explicitly describe the HTTPS client transport.
    let client = mtls.edge_client();
    let base = format!("https://{}", gw.webdav_addr());

    // gw-webdav is not an auth HTTP front door: every former `/auth/*` route fails closed with
    // `404` on the Edge hop (gamja-edge routes those public paths to gamja-id) and never reaches
    // the credential authority, so no gateway front-door path writes `_gamja.auth.sessions`.
    let sessions_before = auth_session_rows(&platform, &mem_tables);
    for (method, path) in [
        (b"POST".as_slice(), "/auth/local/login"),
        (b"POST", "/auth/dav/credentials"),
        (b"GET", "/auth/v1/static-keys"),
        (b"POST", "/auth/v1/static-keys"),
        (b"DELETE", "/auth/v1/static-keys/AKIAEXAMPLE"),
        (b"GET", "/auth/session"),
        (b"POST", "/auth/logout"),
        (b"POST", "/auth/revoke"),
        (b"GET", "/auth/oidc/start"),
        (b"GET", "/auth/saml/metadata"),
        (b"GET", "/auth/v1/authz/capabilities"),
        (b"GET", "/"),
    ] {
        let resp = client
            .send(
                transport::http_client::HttpRequest::new(
                    transport::http_client::Method::from_bytes(method).unwrap(),
                    format!("{base}{path}"),
                )
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("cookie", &cookie)
                .unwrap()
                .header("origin", origin)
                .unwrap()
                .header("x-csrf-token", &csrf)
                .unwrap()
                .header("content-type", "application/json")
                .unwrap()
                .body(
                    serde_json::json!({"username": "admin", "password": "Webdav-Admin-Pass-1234!"})
                        .to_string()
                        .into_bytes(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 404, "{path} must not be served by gw-webdav");
        assert!(resp.headers.get("set-cookie").is_none(), "{path}");
    }
    assert_eq!(auth_session_rows(&platform, &mem_tables), sessions_before);

    let mkcol = |path: &str| {
        transport::http_client::HttpRequest::new(
            transport::http_client::Method::from_bytes(b"MKCOL").unwrap(),
            format!("{base}{path}"),
        )
        .header("x-forwarded-proto", "https")
        .unwrap()
        .header("cookie", &cookie)
        .unwrap()
        .header("origin", origin)
        .unwrap()
        .header("x-csrf-token", &csrf)
        .unwrap()
    };

    // 1. Before quarantine: WebDAV MKCOL succeeds with 201 Created.
    assert_eq!(
        client.send(mkcol("/dav/docs/before")).await.unwrap().status,
        201
    );

    // 2. Agent publishes `admin` in `_gamja.shield.quarantine` -> gw-webdav syncs & rejects!
    let q = QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "admin".into(),
            reason: "ransomware suspected".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-dav-1".into(),
        quarantined_at_ms: model::time::now_ms(),
        quarantined_by: "controller".into(),
    };
    mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
        quarantine_tid,
        &q,
        None,
    )?)?;
    gw.sync_quarantine_now()?;
    assert!(gw.authority().unwrap().is_quarantined("admin"));

    let blocked = client.send(mkcol("/dav/docs/blocked")).await.unwrap();
    assert_eq!(blocked.status, 403);
    assert_eq!(blocked.text().unwrap(), QUARANTINED_MSG);

    // 3. Clearing quarantine list restores WebDAV writes cleanly.
    mem_tables.transact_write(&contracts::shield::delete_quarantine_record_transact(
        quarantine_tid,
        "admin",
    ))?;
    gw.sync_quarantine_now()?;
    assert!(!gw.authority().unwrap().is_quarantined("admin"));
    assert_eq!(
        client.send(mkcol("/dav/docs/after")).await.unwrap().status,
        201
    );

    // 4. Live periodic background security sync propagates cross-gateway revocation epoch bumps.
    let target_epoch = seed_auth.bump_revocation_epoch()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < deadline
        && gw.authority().unwrap().local_revocation_epoch() < target_epoch
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        gw.authority().unwrap().local_revocation_epoch(),
        target_epoch
    );

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
