#![cfg(feature = "webdav")]
#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use auth::user::storage::{PropertyChange, PropertyStorage, Storage};
use contracts::{
    containers::{Container, Kind as ContainerKind},
    files::{FileProperty, FilesPort},
    table::{
        Item, PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, ScanReq,
        TablePort, TableScanPort,
        platform_specs::{auth_sessions_spec, shield_quarantine_spec},
    },
};
use contracts_test_support::{MemCatalog, MemFiles, MemTable};
use gamja_gateway::webdav::{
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

fn test_mtls() -> Result<(
    tempfile::TempDir,
    pki::test_support::TestMtls,
    std::path::PathBuf,
)> {
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let mtls = pki::test_support::TestMtls::new(
        "gw-webdav-int-test",
        pki::PeerRole::GatewayWebdav,
        "gw-webdav-1",
    )?;
    let client_tls_dir = dir.path().join("client-tls");
    write_pki_files_atomic(&client_tls_dir, &mtls.ca, &mtls.cli_cert, &mtls.cli_key)?;
    Ok((dir, mtls, client_tls_dir))
}

fn mount_tables(mem: &Arc<MemTable>) -> TableServices {
    let mut svc = TableServices::new(Arc::clone(mem) as Arc<dyn TablePort>);
    svc.directory = Some(Arc::clone(mem) as Arc<dyn PartitionDirectoryPort>);
    svc.platform_ensure = Some(Arc::clone(mem) as Arc<dyn PlatformTableEnsurePort>);
    svc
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

fn share_container(name: &str, dataset: u64) -> Container {
    Container {
        kind: ContainerKind::Share,
        name: name.into(),
        id: name.into(),
        dataset,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    }
}

fn spawn_agent(
    shares: Vec<(u64, &str, [u8; 16])>,
    mem_tables: &Arc<MemTable>,
) -> Result<(
    tempfile::TempDir,
    pki::test_support::TestMtls,
    std::path::PathBuf,
    transport::ServerHandle,
)> {
    let mut files = FilesServices::new();
    let mut cats = Vec::with_capacity(shares.len());
    for (ds, name, exp_id) in shares {
        files = files.with_dataset(
            DatasetId(ds),
            Arc::new(
                MemFiles::new(ds)
                    .with_export_id(exp_id)
                    .with_write_batch_limit(None),
            ),
        );
        cats.push(share_container(name, ds));
    }
    let svcs = MultiplexServices::default()
        .with_files(files)
        .with_table(mount_tables(mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog::read_only(cats))));
    let (mtls_dir, mtls, client_tls_dir) = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    Ok((mtls_dir, mtls, client_tls_dir, agent))
}

fn webdav_cfg(
    agent_addr: SocketAddr,
    client_tls_dir: &std::path::Path,
    metrics: bool,
) -> WebdavGatewayConfig {
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    WebdavGatewayConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: metrics.then_some(lo),
            bootstrap: Some(BootstrapSettings {
                controller_seeds: vec![],
                join_token: None,
                pki_dir: None,
                node_id: None,
                agent_addr: Some(agent_addr.to_string()),
                tls_dir: Some(client_tls_dir.to_path_buf()),
                cert_dns: Vec::new(),
                cert_ips: Vec::new(),
            }),
            ..gateway_kit::BaseConfig::with_bind(lo)
        },
        public_origin: "http://127.0.0.1:8081".into(),
        allow_insecure_loopback: true,
        ..Default::default()
    }
}

fn edge_client(mtls: &pki::test_support::TestMtls) -> transport::http_client::HttpClient {
    gateway_kit::http::test_support::peer_http_client(mtls.pki(), pki::PeerRole::Edge, "edge-1")
}

#[tokio::test]
async fn webdav_remote_storage_and_gateway_serve_over_remote_agent() -> Result<()> {
    let mem_tables = Arc::new(MemTable::new());
    seed_credential_authority(&mem_tables).await?;
    let (_mtls_dir, mtls, client_tls_dir, agent) =
        spawn_agent(vec![(30, "docs", [0x33; 16])], &mem_tables)?;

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

    let gw = WebdavGatewayNode::start(webdav_cfg(agent.address(), &client_tls_dir, true)).await?;

    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().unwrap(), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = edge_client(&mtls);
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
    use auth::test_support::MockOidcIdp;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let idp = MockOidcIdp::builder()
        .audience("gamja-webdav")
        .start()
        .await;
    let issuer = idp.issuer.clone();

    let mem_tables = Arc::new(MemTable::new());
    let (_mtls_dir, mtls, client_tls_dir, agent) = spawn_agent(
        vec![(40, "acme", [0x51; 16]), (41, "beta", [0x52; 16])],
        &mem_tables,
    )?;

    use gateway_kit::{
        PlaneClass,
        http::test_support::{assert_stream_metrics, single_slot_planes},
    };
    let mut cfg = webdav_cfg(agent.address(), &client_tls_dir, true);
    cfg.base.plane_isolation = Some(single_slot_planes());
    cfg.auth.oidc = Some(gamja_gateway::webdav::config::OidcSettings {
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
    let ext = authority.active_external_auth();
    authority.publish_registration(0, &ext).await?;
    let vault = gateway_kit::http::test_support::id_vault::MockIdVault::spawn(
        authority,
        gateway_kit::http::test_support::peer_tls_slot(
            mtls.pki(),
            pki::PeerRole::IdVault,
            "vault-1",
        ),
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

    let now = idp.now_secs();
    let jwt = idp.sign_claims(&serde_json::json!({
        "iss": issuer,
        "sub": "tenant-dav-user",
        "aud": "gamja-webdav",
        "iat": now,
        "exp": now + 600,
        "role": "tenant-dav",
        "https://aws.amazon.com/tags": { "principal_tags": { "tenant_id": "acme" } }
    }));
    let basic = format!("Basic {}", STANDARD.encode(format!("tenant-dav:{jwt}")));
    let bearer = format!("Bearer {jwt}");

    // The verified Edge hop must explicitly describe the HTTPS client transport.
    let client = edge_client(&mtls);
    let base = format!("https://{}", gw.webdav_addr());
    vault.set_offline(true);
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
    vault.set_offline(false);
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

    let url = format!("{base}/dav/acme/folder-0/locked.txt");
    let xml = br#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    let dav = |m: &str, h: Option<(&str, &str)>, b: &[u8]| {
        let r = transport::http_client::HttpRequest::new(m.parse().unwrap(), url.clone());
        let r = r.header("x-forwarded-proto", "https").unwrap();
        let r = r.header("authorization", &bearer).unwrap();
        let r = h.into_iter().fold(r, |r, (k, v)| r.header(k, v).unwrap());
        client.send(r.body(b.to_vec()))
    };
    assert_eq!(dav("PUT", None, b"v1").await.unwrap().status, 201);
    let r = dav("LOCK", Some(("depth", "0")), xml).await.unwrap();
    let tok = r.headers["lock-token"].to_str().unwrap().to_owned();
    let if_h = format!("({tok})");
    let bad = "<urn:uuid:00000000-0000-0000-0000-000000000000>";
    let pf = dav("PROPFIND", Some(("depth", "0")), b"").await.unwrap();
    let body = String::from_utf8_lossy(&pf.body);
    assert!(r.status == 200 && pf.status == 207 && body.contains(tok.trim_matches(['<', '>'])));
    for (m, h, b, want) in [
        ("LOCK", Some(("depth", "0")), &xml[..], 423),
        ("LOCK", Some(("if", if_h.as_str())), &b""[..], 200),
        ("DELETE", None, &b""[..], 423),
        ("UNLOCK", Some(("lock-token", bad)), &b""[..], 409),
        ("UNLOCK", Some(("lock-token", tok.as_str())), &b""[..], 204),
    ] {
        assert_eq!(dav(m, h, b).await.unwrap().status, want, "{m}");
    }
    let r2 = dav("LOCK", Some(("depth", "0")), xml).await.unwrap();
    let if2 = format!("({})", r2.headers["lock-token"].to_str().unwrap());
    assert!(dav("DELETE", Some(("if", &if2)), b"").await.unwrap().status == 204);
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
    gw.shutdown().await?;
    vault.shutdown().await;
    idp.shutdown().await;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn webdav_gateway_syncs_quarantine_from_agent_and_rejects_writes_with_403() -> Result<()> {
    use contracts::{
        QUARANTINED_MSG,
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
    };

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

    let (_mtls_dir, mtls, client_tls_dir, agent) =
        spawn_agent(vec![(31, "docs", [0x44; 16])], &mem_tables)?;
    let gw = WebdavGatewayNode::start(webdav_cfg(agent.address(), &client_tls_dir, false)).await?;
    let client = edge_client(&mtls);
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
