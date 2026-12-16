#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use auth::sigv4::sha256_hex;
use contracts::{
    ObjectService,
    table::{
        PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, ScanReq, TablePort,
        TableScanPort,
        platform_specs::{registry_uploads_spec, shield_quarantine_spec},
    },
    test_support::MemTable,
};
use gamja_gw_registry::{RegistryGatewayConfig, RegistryGatewayNode, config::BootstrapSettings};
use http::HeaderMap;
use model::{Error, Result};
use registry::{Action, Authorizer};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};
#[path = "integration/ecr.rs"]
mod ecr;
#[path = "integration/h2_multiplex.rs"]
mod h2_multiplex;

use transport::{
    MultiplexServices, ObjectServices, ServerConfig, TableServices,
    bootstrap::write_pki_files_atomic, start_multiplex_tls,
};

struct TestMtls {
    _dir: tempfile::TempDir,
    ca: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    edge_cert: Vec<u8>,
    edge_key: Vec<u8>,
    vault_tls: gateway_kit::http::ClusterTlsSlot,
    client_tls_dir: std::path::PathBuf,
}

impl TestMtls {
    /// `PeerRole::Edge` client for the gateway's cluster mTLS `:5000` listener.
    fn edge_client(&self) -> transport::http_client::HttpClient {
        gateway_kit::http::test_support::cluster_peer_http_client(
            &self.edge_cert,
            &self.edge_key,
            &self.ca,
        )
    }

    /// `PeerRole::Edge` cluster TLS slot for raw HTTP/2 connections to the listener.
    fn edge_slot(&self) -> gateway_kit::http::ClusterTlsSlot {
        gateway_kit::http::ClusterTlsReloader::new()
            .install_material(&self.edge_cert, &self.edge_key, &self.ca)
            .unwrap()
    }
}

fn test_mtls() -> Result<TestMtls> {
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let now = pki::now_secs();
    let (mat, ca_auth) = pki::CaAuthority::generate("gw-registry-int-test", now)?;
    let ca = mat.cert_pem.into_bytes();
    let dns = ["localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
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
    let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayRegistry, "gw-registry-1")?;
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
        edge_cert,
        edge_key,
        vault_tls,
        client_tls_dir,
    })
}

fn registry_objects() -> Arc<contracts::test_support::MemObjects> {
    Arc::new(
        contracts::test_support::MemObjects::new()
            .with_export_id([2; 16])
            .with_cloning(true),
    )
}

fn mount_tables(mem: &Arc<MemTable>) -> TableServices {
    let mut svc = TableServices::new(Arc::clone(mem) as Arc<dyn TablePort>);
    svc.directory = Some(Arc::clone(mem) as Arc<dyn PartitionDirectoryPort>);
    svc.platform_ensure = Some(Arc::clone(mem) as Arc<dyn PlatformTableEnsurePort>);
    svc
}

/// Boot the credential authority (the id-vault/Console writer role) over the shared platform
/// tables so `_gamja.auth.sessions` holds the auth master before a gateway starts: the gateway
/// only opens its `Authority` read-only and fails closed until that state exists.
async fn seed_credential_authority(mem: &Arc<MemTable>) -> Result<Arc<auth::Authority>> {
    let cfg = auth::OriginAuthFileSettings {
        allow_insecure_loopback: true,
        ..Default::default()
    }
    .to_auth_config()?;
    auth::Authority::new(PlatformTableClient::from_unified(Arc::clone(mem)), cfg).await
}

struct AllowAll;

#[async_trait::async_trait]
impl Authorizer for AllowAll {
    async fn authorize(
        &self,
        _: &registry::ClientPeer,
        _: &HeaderMap,
        _: Option<&str>,
        _: Action,
    ) -> Result<Option<String>> {
        Ok(Some("test-registry-user".into()))
    }
    fn challenge(&self, _: Option<&str>, _: Action) -> String {
        "Basic realm=\"test\"".into()
    }
}

#[tokio::test]
async fn registry_gateway_readyz_v2_single_pass_object_storage_and_range_lazy_pull() -> Result<()> {
    let objs = registry_objects();
    let mem_tables = Arc::new(MemTable::new());
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("protocol:registry", objs.clone()))
        .with_table(mount_tables(&mem_tables));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        services,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    seed_credential_authority(&mem_tables).await?;
    let make_cfg = || {
        let mut cfg = RegistryGatewayConfig::default();
        cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        cfg.base.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        cfg.origin.public_origin = "http://127.0.0.1:5000".into();
        cfg.origin.allow_insecure_loopback = true;
        cfg.base.bootstrap = Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(mtls.client_tls_dir.clone()),
            cert_dns: Vec::new(),
            cert_ips: Vec::new(),
        });
        cfg
    };
    let gw =
        RegistryGatewayNode::start_with_authorizer(make_cfg(), Some(Arc::new(AllowAll))).await?;
    let gw_b =
        RegistryGatewayNode::start_with_authorizer(make_cfg(), Some(Arc::new(AllowAll))).await?;

    // 1. /readyz + /v2/ discovery + monolithic empty blob upload.
    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().expect("metrics"), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = mtls.edge_client();
    let base = format!("https://{}/v2", gw.registry_addr());
    let base_b = format!("https://{}/v2", gw_b.registry_addr());
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::get(format!("{base}/")))
            .await
            .unwrap()
            .status,
        200
    );
    h2_multiplex::assert_concurrent_h2_streams(&mtls, gw.registry_addr()).await;
    let empty = format!("sha256:{}", sha256_hex(b""));
    assert_eq!(
        client
            .send(
                transport::http_client::HttpRequest::post(format!(
                    "{base}/team/app/blobs/uploads/?digest={empty}"
                ))
                .header("content-length", "0")
                .unwrap(),
            )
            .await
            .unwrap()
            .status,
        201
    );
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::head(format!(
                "{base}/team/app/blobs/{empty}"
            )))
            .await
            .unwrap()
            .status,
        200
    );

    // 2. FastCDC chunked upload across two stateless replicas + cross-repo dedup + 206/416 lazy pull.
    let mut seed = 0x1234_5678_9abc_def0u64;
    let layer: Vec<u8> = (0..320 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect();
    let d = format!("sha256:{}", sha256_hex(&layer));
    let init = client
        .send(transport::http_client::HttpRequest::post(format!(
            "{base}/models/safetensors/blobs/uploads/"
        )))
        .await
        .unwrap();
    assert_eq!(init.status, 202);
    let loc = init.headers["location"].to_str().unwrap().to_owned();
    let p = loc.strip_prefix("http://127.0.0.1:5000/v2").unwrap_or(&loc);
    // Stream the 320 KiB chunk to replica B, then finalize on replica A!
    let patch = client
        .send(
            transport::http_client::HttpRequest::patch(format!("{base_b}{p}"))
                .header("content-type", "application/octet-stream")
                .unwrap()
                .header("content-range", &format!("0-{}", layer.len() - 1))
                .unwrap()
                .body(layer.clone()),
        )
        .await
        .unwrap();
    assert_eq!(patch.status, 202);
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::put(format!(
                "{base}{p}?digest={d}"
            )))
            .await
            .unwrap()
            .status,
        201
    );

    let hex = d.strip_prefix("sha256:").unwrap();
    let repo_key = |repo: &str| {
        format!(
            "private/blobs/{}/{hex}/",
            model::hex::encode(repo.as_bytes())
        )
    };
    assert_eq!(
        objs.list_objects(model::DatasetId::SYSTEM, "cdc/chunks/", None, 1000)?
            .objects
            .len(),
        0
    );
    assert!(
        !objs
            .list_objects(
                model::DatasetId::SYSTEM,
                &repo_key("models/safetensors"),
                None,
                16,
            )?
            .objects
            .is_empty()
    );
    let u2 = format!("{base}/models/safetensors-v2/blobs/uploads/?digest={d}");
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::post(u2).body(layer.clone()))
            .await
            .unwrap()
            .status,
        201
    );
    assert!(
        !objs
            .list_objects(
                model::DatasetId::SYSTEM,
                &repo_key("models/safetensors-v2"),
                None,
                16,
            )?
            .objects
            .is_empty()
    );

    let url = format!("{base_b}/models/safetensors/blobs/{d}");
    let part = client
        .send(
            transport::http_client::HttpRequest::get(&url)
                .header("range", "bytes=100000-104095")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(part.status, 206);
    assert_eq!(part.headers["accept-ranges"], "bytes");
    assert_eq!(
        part.headers["content-range"],
        format!("bytes 100000-104095/{}", layer.len()).as_str()
    );
    assert_eq!(&part.body[..], &layer[100_000..104_096]);

    let hd = client
        .send(
            transport::http_client::HttpRequest::head(&url)
                .header("range", "bytes=0-63")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hd.status, 206);
    assert_eq!(hd.headers["accept-ranges"], "bytes");
    assert_eq!(hd.headers["content-length"], "64");
    assert_eq!(
        hd.headers["content-range"],
        format!("bytes 0-63/{}", layer.len()).as_str()
    );
    assert_eq!(
        client
            .send(
                transport::http_client::HttpRequest::get(&url)
                    .header("range", "bytes=9999999-")
                    .unwrap(),
            )
            .await
            .unwrap()
            .status,
        416
    );

    let uploads_tid = PlatformTableClient::from_unified(Arc::clone(&mem_tables))
        .ensure_table(&registry_uploads_spec())?;
    let leaked_intents: Vec<_> = mem_tables
        .scan(&ScanReq {
            table_id: uploads_tid,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            limit: 128,
            segment: 0,
            total_segments: 1,
            exclusive_start_key: None,
        })?
        .items
        .into_iter()
        .filter(|it| {
            matches!(
                it.get("record_kind"),
                Some(contracts::table::AttributeValue::S(k)) if k == "intent"
            )
        })
        .collect();
    assert!(
        leaked_intents.is_empty(),
        "no leaked upload intents: {leaked_intents:?}"
    );
    gw_b.shutdown().await?;
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn registry_gateway_syncs_quarantine_from_agent_and_rejects_pushes_with_403() -> Result<()> {
    use auth::test_support::MockOidcIdp;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use contracts::security_shield::{QuarantineTarget, QuarantinedPrincipal};
    use serde_json::json;

    let idp = MockOidcIdp::builder()
        .rs256("k1")
        .audience("gamja-registry")
        .start()
        .await;
    let issuer = idp.issuer.clone();

    let objs = registry_objects();
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&mem_tables));
    let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("protocol:registry", objs))
        .with_table(mount_tables(&mem_tables));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        services,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;

    let mut cfg = RegistryGatewayConfig::default();
    cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.base.metrics_bind = None;
    cfg.origin.public_origin = "http://127.0.0.1:5000".into();
    cfg.origin.allow_insecure_loopback = true;
    cfg.auth.oidc = Some(gamja_gw_registry::config::OidcSettings {
        issuer: issuer.clone(),
        client_id: "gamja-registry".into(),
        allowed_algorithms: vec!["RS256".into()],
        approved_endpoint_origins: vec![],
    });
    cfg.base.bootstrap = Some(BootstrapSettings {
        controller_seeds: vec![],
        join_token: None,
        pki_dir: None,
        node_id: None,
        agent_addr: Some(agent.address().to_string()),
        tls_dir: Some(mtls.client_tls_dir.clone()),
        cert_dns: Vec::new(),
        cert_ips: Vec::new(),
    });

    let authority = auth::Authority::new(
        PlatformTableClient::from_unified(mem_tables.clone()),
        cfg.build_auth_config()?,
    )
    .await?;
    let vault = gateway_kit::http::test_support::id_vault::MockIdVault::spawn(
        authority,
        mtls.vault_tls.clone(),
    )
    .await;
    cfg.id_vault_url = vault.url();
    let gw = RegistryGatewayNode::start(cfg).await?;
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
            name: "builder-pol".into(),
            description: None,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["registry:*"],"Resource":"*"}]}"#.into(),
        },
    )?;
    seed_store.upsert_role(
        &root,
        auth::authz::UpsertRoleInput {
            namespace: "root".into(),
            name: "builder".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"mallory"}}}]}"#.into(),
            attached_policies: vec!["builder-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.sync_authz_epoch()?;
    let now = idp.now_secs();
    let jwt = idp.sign_claims(&json!({
        "iss": issuer,
        "sub": "mallory",
        "aud": "gamja-registry",
        "iat": now,
        "exp": now + 600,
    }));
    let basic = format!("Basic {}", STANDARD.encode(format!("builder:{jwt}")));
    // Model the HTTPS ingress on the verified Edge mTLS hop for every credential request.
    let client = mtls.edge_client();
    let base = format!("https://{}/v2", gw.registry_addr());
    let empty = format!("sha256:{}", sha256_hex(b""));

    let push = || {
        client.send(
            transport::http_client::HttpRequest::post(format!(
                "{base}/team/app/blobs/uploads/?digest={empty}"
            ))
            .header("host", "127.0.0.1:5000")
            .unwrap()
            .header("x-forwarded-proto", "https")
            .unwrap()
            .header("authorization", &basic)
            .unwrap()
            .header("content-length", "0")
            .unwrap(),
        )
    };
    vault.set_offline(true);
    assert_eq!(push().await.unwrap().status, 503);
    vault.set_offline(false);
    assert_eq!(push().await.unwrap().status, 201);

    // 2. Quarantine `mallory` in `_gamja.shield.quarantine` -> sync into gw-registry!
    let q = QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "mallory".into(),
            reason: "ransomware suspected".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-reg-1".into(),
        quarantined_at_ms: now * 1000,
        quarantined_by: "controller".into(),
    };
    mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
        quarantine_tid,
        &q,
        None,
    )?)?;
    gw.sync_quarantine_now()?;
    assert!(gw.authority().unwrap().is_quarantined("mallory"));

    // Quarantined push is rejected with 403 DENIED; pull remains allowed until block_reads=true.
    let blocked_push = push().await.unwrap();
    assert_eq!(blocked_push.status, 403);

    let allowed_pull = client
        .send(
            transport::http_client::HttpRequest::head(format!("{base}/team/app/blobs/{empty}"))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", &basic)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_pull.status, 200);

    gw.authority().unwrap().set_quarantine_block_reads(true);
    let blocked_pull = client
        .send(
            transport::http_client::HttpRequest::head(format!("{base}/team/app/blobs/{empty}"))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", &basic)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_pull.status, 403);

    // 3. Clearing quarantine restores pushes cleanly.
    mem_tables.transact_write(&contracts::shield::delete_quarantine_record_transact(
        quarantine_tid,
        "mallory",
    ))?;
    gw.sync_quarantine_now()?;
    assert!(!gw.authority().unwrap().is_quarantined("mallory"));
    let restored_push = client
        .send(
            transport::http_client::HttpRequest::post(format!(
                "{base}/team/app/blobs/uploads/?digest={empty}"
            ))
            .header("host", "127.0.0.1:5000")
            .unwrap()
            .header("x-forwarded-proto", "https")
            .unwrap()
            .header("authorization", &basic)
            .unwrap()
            .header("content-length", "0")
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restored_push.status, 201);

    // 4. Role-First JWT assume (Basic role:jwt & Bearer jwt via role_claim) with PrincipalTag/tenant_id isolation.
    seed_store.upsert_policy(
        &root,
        auth::authz::UpsertPolicyInput {
            namespace: "root".into(),
            name: "tenant-repo-pol".into(),
            description: None,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["registry:Discover","registry:Pull","registry:Push"],"Resource":["arn:gamja:registry:us-east-1:root:catalog","arn:gamja:registry:us-east-1:root:repository/${aws:PrincipalTag/tenant_id}/*"]}]}"#.into(),
        },
    )?;
    seed_store.upsert_role(
        &root,
        auth::authz::UpsertRoleInput {
            namespace: "root".into(),
            name: "tenant-pusher".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
            attached_policies: vec!["tenant-repo-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.sync_authz_epoch()?;

    let tenant_jwt = idp.sign_claims(&json!({
        "iss": issuer,
        "sub": "tenant-ci",
        "aud": "gamja-registry",
        "iat": now,
        "exp": now + 600,
        "role": "tenant-pusher",
        "https://aws.amazon.com/tags": {
            "principal_tags": { "tenant_id": "acme" }
        }
    }));
    let tenant_basic = format!(
        "Basic {}",
        STANDARD.encode(format!("tenant-pusher:{tenant_jwt}"))
    );
    let tenant_bearer = format!("Bearer {tenant_jwt}");

    for auth_hdr in [&tenant_basic, &tenant_bearer] {
        let own_push = client
            .send(
                transport::http_client::HttpRequest::post(format!(
                    "{base}/acme/svc/blobs/uploads/?digest={empty}"
                ))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", auth_hdr)
                .unwrap()
                .header("content-length", "0")
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(own_push.status, 201);

        let foreign_push = client
            .send(
                transport::http_client::HttpRequest::post(format!(
                    "{base}/beta/svc/blobs/uploads/?digest={empty}"
                ))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", auth_hdr)
                .unwrap()
                .header("content-length", "0")
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(foreign_push.status, 403);
    }

    gw.shutdown().await?;
    vault.shutdown().await;
    idp.shutdown().await;
    agent.shutdown()?;
    Ok(())
}
