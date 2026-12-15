mod denial_latency;
mod edge;
mod forwarded;
mod shield_and_outbox;

use crate::{S3GatewayConfig, S3GatewayNode, config::BootstrapSettings};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::{
    ObjectService,
    auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp},
    containers::{Container, Create, Directory, Kind as ContainerKind},
    events::CloudEvent,
    stack_rpc::mutation::{ServiceCall, ServiceOwner, ServiceReply},
    table::{
        PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, TablePort,
        platform_specs::shield_quarantine_spec,
    },
    test_support::{MemObjects, MemTable},
};
use model::{DatasetId, Error, Result};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    AutoRagRpcExtension, AutoRagRpcHandler, CatalogServices, MultiplexServices, ObjectServices,
    ServerConfig, ServerHandle, TableServices, bootstrap::write_pki_files_atomic,
    start_multiplex_tls,
};

struct TestMtls {
    ca: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    edge_cert: Vec<u8>,
    edge_key: Vec<u8>,
    function_cert: Vec<u8>,
    function_key: Vec<u8>,
    client_tls_dir: std::path::PathBuf,
    console_cert: Vec<u8>,
    console_key: Vec<u8>,
}

impl TestMtls {
    /// `PeerRole::Edge` client for the gateway's cluster mTLS `:9000` listener.
    fn edge_client(&self) -> transport::http_client::HttpClient {
        gateway_kit::http::test_support::cluster_peer_http_client(
            &self.edge_cert,
            &self.edge_key,
            &self.ca,
        )
    }

    /// `PeerRole::Edge` cluster TLS slot a live `gamja-edge` dials the gateway with.
    fn edge_slot(&self) -> gateway_kit::http::ClusterTlsSlot {
        gateway_kit::http::ClusterTlsReloader::new()
            .install_material(&self.edge_cert, &self.edge_key, &self.ca)
            .unwrap()
    }

    /// Admitted non-Edge `PeerRole::GatewayFunction` HTTP/1.1 client (`gw-function` -> `gw-s3`).
    fn function_client(&self) -> transport::http_client::HttpClient {
        gateway_kit::http::test_support::cluster_peer_http_client(
            &self.function_cert,
            &self.function_key,
            &self.ca,
        )
    }

    /// Admitted non-Edge `PeerRole::GatewayFunction` cluster TLS slot for HTTP/2 connections.
    fn function_slot(&self) -> gateway_kit::http::ClusterTlsSlot {
        gateway_kit::http::ClusterTlsReloader::new()
            .install_material(&self.function_cert, &self.function_key, &self.ca)
            .unwrap()
    }
}

fn test_mtls_bundle(dir: &std::path::Path) -> Result<TestMtls> {
    let now = pki::now_secs();
    let (mat, ca_auth) = pki::CaAuthority::generate("gw-s3-int-test", now)?;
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
    let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayS3, "gw-s3-1")?;
    let (edge_cert, edge_key) = issue(12, pki::PeerRole::Edge, "edge-1")?;
    let (function_cert, function_key) = issue(13, pki::PeerRole::GatewayFunction, "gw-function-1")?;
    let (console_cert, console_key) = issue(14, pki::PeerRole::Console, "console-1")?;
    let client_tls_dir = dir.join("client-tls");
    write_pki_files_atomic(&client_tls_dir, &ca, &cli_cert, &cli_key)?;
    Ok(TestMtls {
        ca,
        srv_cert,
        srv_key,
        edge_cert,
        edge_key,
        function_cert,
        function_key,
        client_tls_dir,
        console_cert,
        console_key,
    })
}

async fn create_test_sa(
    authority: &auth::Authority,
    name: &str,
    policy_json: &str,
) -> (String, String) {
    let sess = authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            zeroize::Zeroizing::new("GwS3-Test-Admin-1234!".into()),
        )
        .await
        .unwrap();
    let created = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: name.into(),
                description: "gw-s3 integration test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(policy_json.to_owned()),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    (
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

#[derive(Default)]
struct MemAutoRag {
    events: Mutex<Vec<CloudEvent>>,
    emit_delay: Duration,
}

impl MemAutoRag {
    fn with_delay(emit_delay: Duration) -> Self {
        Self {
            emit_delay,
            ..Default::default()
        }
    }
    fn events(&self) -> Vec<CloudEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl AutoRagRpcHandler for MemAutoRag {
    fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        match req {
            AutoRagRpcReq::EnqueueEvent { event, .. } => {
                if !self.emit_delay.is_zero() {
                    std::thread::sleep(self.emit_delay);
                }
                self.events.lock().unwrap().push(event);
                Ok(AutoRagRpcResp::Unit)
            }
            _ => Err(Error::InvalidArgument("unsupported test autorag op".into())),
        }
    }
}

struct MemCatalog(Mutex<Vec<Container>>, std::sync::atomic::AtomicUsize);

impl MemCatalog {
    fn buckets(names: &[&str]) -> Arc<Self> {
        let list = names
            .iter()
            .enumerate()
            .map(|(i, n)| Container {
                kind: ContainerKind::Bucket,
                name: (*n).into(),
                id: (*n).into(),
                dataset: 10 + i as u64,
                revision: 1,
                slot: i as u32,
                read_only: false,
                creation_token: Some(contracts::containers::bucket_creation_token(n, 1, 1)),
            })
            .collect();
        Arc::new(Self(Mutex::new(list), Default::default()))
    }
}

impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }
    fn create(&self, r: Create) -> Result<Container> {
        let mut g = self.0.lock().unwrap();
        let c = Container {
            kind: r.kind,
            name: r.name.clone(),
            id: r.name,
            dataset: 100 + g.len() as u64,
            revision: 1,
            slot: 0,
            read_only: r.read_only,
            creation_token: r.creation_token,
        };
        g.push(c.clone());
        Ok(c)
    }
    fn delete(&self, kind: ContainerKind, name: &str, _: u64) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .retain(|c| !(c.kind == kind && c.name == name));
        Ok(())
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

fn now_secs() -> u64 {
    model::time::now_secs()
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}>");
    let start = xml.find(&open).unwrap() + open.len();
    &xml[start..start + xml[start..].find(&format!("</{tag}>")).unwrap()]
}

#[allow(clippy::too_many_arguments)]
async fn send_signed(
    client: &transport::http_client::HttpClient,
    method: &str,
    addr: SocketAddr,
    path: &str,
    query: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    (ak, sk, tok): (&str, &str, Option<&str>),
) -> transport::http_client::HttpResponse {
    let host = addr.to_string();
    let (date, hash) = (
        model::time::format_amz_date_utc(now_secs()),
        sha256_hex(body),
    );
    let mut hdrs = vec![
        ("host", host.as_str()),
        (contracts::headers::amz::CONTENT_SHA256, &hash),
        (contracts::headers::amz::DATE, &date),
    ];
    if let Some(t) = tok {
        hdrs.push((contracts::headers::amz::SECURITY_TOKEN, t));
    }
    for (k, v) in extra {
        if !k.starts_with("x-gamja-") && *k != "content-type" {
            hdrs.push((k, v));
        }
    }
    let creds = SigV4Credentials {
        access_key: ak,
        secret_key: sk,
        region: "us-east-1",
        service: "s3",
    };
    let authz = sign_v4(creds, method, path, query, &hdrs, &date, &hash);
    let url = if query.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}{path}?{query}")
    };
    let mut req = transport::http_client::HttpRequest::new(method.parse().unwrap(), url)
        .header("host", &host)
        .unwrap()
        .header(contracts::headers::amz::DATE, &date)
        .unwrap()
        .header(contracts::headers::amz::CONTENT_SHA256, &hash)
        .unwrap()
        .header("authorization", &authz)
        .unwrap()
        .body(body.to_vec());
    if let Some(t) = tok {
        req = req
            .header(contracts::headers::amz::SECURITY_TOKEN, t)
            .unwrap();
    }
    for (k, v) in extra {
        req = req.header(k, v).unwrap();
    }
    client.send(req).await.unwrap()
}

#[derive(Default)]
struct PrincipalRecordingObjects {
    inner: MemObjects,
    principals: Mutex<Vec<Option<String>>>,
}

impl PrincipalRecordingObjects {
    fn new() -> Self {
        Self {
            inner: MemObjects::default(),
            principals: Mutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<Option<String>> {
        self.principals.lock().unwrap().clone()
    }
}

impl contracts::ObjectService for PrincipalRecordingObjects {
    contracts::delegate_object_service!(self => self.inner;
        shard,
        open_read,
        cloning,
        verified_frames,
        publication_as_self,
        head_object,
        get_range,
        list_objects,
        rename_object,
        put_verified_buffered,
    );

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn std::io::Read,
        condition: model::ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.principals
            .lock()
            .unwrap()
            .push(contracts::shield::current_caller_principal());
        self.inner
            .put_object(dataset, key, input, condition, metadata)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: model::ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.principals
            .lock()
            .unwrap()
            .push(contracts::shield::current_caller_principal());
        self.inner
            .put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: model::ObjectCondition,
    ) -> Result<()> {
        self.principals
            .lock()
            .unwrap()
            .push(contracts::shield::current_caller_principal());
        self.inner.delete_object(dataset, key, condition)
    }
}

impl contracts::ObjectPublication for PrincipalRecordingObjects {
    contracts::delegate_object_publication!(
        self => self.inner, "publication service unavailable".into();
        lookup_publication,
    );

    fn put_object_once(
        &self,
        request: &model::PublicationRequest,
        input: &mut dyn std::io::Read,
    ) -> Result<model::PutOutcome> {
        self.principals
            .lock()
            .unwrap()
            .push(contracts::shield::current_caller_principal());
        self.inner.put_object_once(request, input)
    }
}

fn start_agent_with_tables(
    catalog: Arc<MemCatalog>,
    tables: Arc<MemTable>,
    outbox: Arc<MemAutoRag>,
    objects: Arc<PrincipalRecordingObjects>,
    mtls: &TestMtls,
    boundary: Arc<dyn ServiceOwner>,
) -> Result<ServerHandle> {
    let objs = ObjectServices::scoped()
        .with_scope("user", objects as Arc<dyn contracts::ObjectService>)
        .with_scope("tenant:s3-parts", Arc::new(MemObjects::default()));
    let mut table_svc = TableServices::new(Arc::clone(&tables) as Arc<dyn TablePort>);
    table_svc.directory = Some(Arc::clone(&tables) as Arc<dyn PartitionDirectoryPort>);
    table_svc.platform_ensure = Some(Arc::clone(&tables) as Arc<dyn PlatformTableEnsurePort>);
    let svc = MultiplexServices::default()
        .with_publications(boundary)
        .with_objects(objs)
        .with_table(table_svc)
        .with_extension(&AutoRagRpcExtension::new(outbox))?
        .with_catalog(CatalogServices::new(catalog));
    start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svc,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )
}

struct Harness {
    _dir: tempfile::TempDir,
    agent: ServerHandle,
    catalog: Arc<MemCatalog>,
    gw: S3GatewayNode,
    seed_auth: Arc<auth::Authority>,
    boundary: Arc<gateway_kit::http::test_support::stack::Boundary>,
    console_tables: PlatformTableClient,
    client: transport::http_client::HttpClient,
    edge_tls: gateway_kit::http::ClusterTlsSlot,
    function_client: transport::http_client::HttpClient,
    function_tls: gateway_kit::http::ClusterTlsSlot,
    outbox: Arc<MemAutoRag>,
    objects: Arc<PrincipalRecordingObjects>,
    tables: Arc<MemTable>,
    ak: String,
    sk: String,
    principal: String,
}

impl Harness {
    async fn start(
        buckets: &[&str],
        delay: Duration,
        adjust: impl FnOnce(&mut S3GatewayConfig),
    ) -> Result<Self> {
        Self::start_seeded(buckets, delay, adjust, |_| Ok(())).await
    }

    async fn start_seeded(
        buckets: &[&str],
        delay: Duration,
        adjust: impl FnOnce(&mut S3GatewayConfig),
        seed: impl FnOnce(&auth::Authority) -> Result<()>,
    ) -> Result<Self> {
        Self::start_with_clock(
            buckets,
            delay,
            adjust,
            seed,
            Arc::new(model::time::SystemClock),
            |owner| owner,
        )
        .await
    }

    async fn start_with_clock(
        buckets: &[&str],
        delay: Duration,
        adjust: impl FnOnce(&mut S3GatewayConfig),
        seed: impl FnOnce(&auth::Authority) -> Result<()>,
        clock: Arc<dyn model::time::Clock>,
        wrap: impl FnOnce(Arc<dyn ServiceOwner>) -> Arc<dyn ServiceOwner>,
    ) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let tables = Arc::new(MemTable::new());
        let platform = PlatformTableClient::from_unified(Arc::clone(&tables));
        let outbox = Arc::new(MemAutoRag::with_delay(delay));
        let objects = Arc::new(PrincipalRecordingObjects::new());
        let mut seed_cfg = auth::Config::new("http://127.0.0.1:8080")?;
        seed_cfg.network.allow_insecure_loopback = true;
        seed_cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("GwS3-Test-Admin-1234!".into()));
        let seed_auth = auth::Authority::new(platform, seed_cfg).await?;
        seed(&seed_auth)?;
        let (ak, sk) = create_test_sa(
            &seed_auth,
            "default-writer",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::*"}]}"#,
        )
        .await;
        let mtls = test_mtls_bundle(dir.path())?;
        let boundary = gateway_kit::http::test_support::stack::Boundary::new(
            seed_auth.clone(),
            PlatformTableClient::from_unified(tables.clone()),
        );
        let catalog = MemCatalog::buckets(buckets);
        let agent = start_agent_with_tables(
            catalog.clone(),
            Arc::clone(&tables),
            Arc::clone(&outbox),
            Arc::clone(&objects),
            &mtls,
            wrap(boundary.clone()),
        )?;
        let mut cfg = base_cfg(
            &dir.path().join("spool"),
            agent.address(),
            &mtls.client_tls_dir,
        );
        adjust(&mut cfg);
        let gw = S3GatewayNode::start_with_clock(cfg, clock).await?;
        let console_tables = transport::AgentPool::direct(
            transport::AgentEndpoint::direct(agent.address()),
            transport::AgentPoolConfig::mtls(&mtls.ca, &mtls.console_cert, &mtls.console_key)?,
        )?
        .platform_tables();
        let principal = format!("static:{ak}");
        Ok(Self {
            _dir: dir,
            catalog,
            agent,
            gw,
            seed_auth,
            boundary,
            console_tables,
            client: mtls.edge_client(),
            edge_tls: mtls.edge_slot(),
            function_client: mtls.function_client(),
            function_tls: mtls.function_slot(),
            outbox,
            objects,
            tables,
            ak,
            sk,
            principal,
        })
    }

    fn set_quarantine(
        &self,
        item: &contracts::security_shield::QuarantinedPrincipal,
    ) -> Result<()> {
        let tid = PlatformTableClient::from_unified(Arc::clone(&self.tables))
            .ensure_table(&shield_quarantine_spec())?;
        self.tables
            .transact_write(&contracts::shield::put_quarantine_record_transact(
                tid, item, None,
            )?)?;
        Ok(())
    }
    async fn call(
        &self,
        m: &str,
        p: &str,
        q: &str,
        b: &[u8],
        h: &[(&str, &str)],
    ) -> transport::http_client::HttpResponse {
        send_signed(
            &self.client,
            m,
            self.gw.s3_addr(),
            p,
            q,
            b,
            h,
            (&self.ak, &self.sk, None),
        )
        .await
    }
    async fn put_ok(&self, p: &str, b: &[u8]) {
        assert_eq!(self.call("PUT", p, "", b, &[]).await.status, 200);
    }
    async fn put_status(&self, p: &str, b: &[u8]) -> u16 {
        self.call("PUT", p, "", b, &[]).await.status.as_u16()
    }
    async fn del_status(&self, p: &str) -> u16 {
        self.call("DELETE", p, "", b"", &[]).await.status.as_u16()
    }
    async fn shutdown(self) -> Result<()> {
        self.gw.shutdown().await?;
        self.seed_auth.quiesce(Duration::from_secs(2)).await?;
        self.agent.shutdown()?;
        Ok(())
    }
}

fn base_cfg(
    _work_dir: &std::path::Path,
    agent_addr: SocketAddr,
    tls_dir: &std::path::Path,
) -> S3GatewayConfig {
    let mut cfg = S3GatewayConfig::default();
    cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.base.metrics_bind = None;
    cfg.base.bootstrap = Some(BootstrapSettings {
        controller_seeds: Vec::new(),
        join_token: None,
        pki_dir: None,
        node_id: None,
        agent_addr: Some(agent_addr.to_string()),
        tls_dir: Some(tls_dir.to_path_buf()),
        cert_dns: Vec::new(),
        cert_ips: Vec::new(),
    });
    cfg.access.auth.public_origin = "http://127.0.0.1:9000".into();
    cfg.access.auth.allow_insecure_loopback = true;
    cfg
}

fn probe_status(addr: SocketAddr, path: &str) -> u16 {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn s3_gateway_sigv4_probes_and_branch_isolation_rbac() -> Result<()> {
    let h = Harness::start(&["demo", "other"], Duration::ZERO, |c| {
        c.base.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    })
    .await?;
    let m = h.gw.metrics_addr().expect("metrics");
    assert_eq!(
        (probe_status(m, "/livez"), probe_status(m, "/readyz")),
        (200, 200)
    );

    let auth = &h.seed_auth;
    let (w_ak, w_sk) = create_test_sa(
        auth,
        "demo-writer",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":["arn:aws:s3:::demo","arn:aws:s3:::demo/*"]}]}"#,
    )
    .await;
    let (r_ak, r_sk) = create_test_sa(
        auth,
        "demo-reader",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::demo","arn:aws:s3:::demo/*"]}]}"#,
    )
    .await;
    let (o_ak, o_sk) = create_test_sa(
        auth,
        "other-writer",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":["arn:aws:s3:::other","arn:aws:s3:::other/*"]}]}"#,
    )
    .await;

    let addr = h.gw.s3_addr();
    let (w, r, o) = (
        (w_ak.as_str(), w_sk.as_str(), None),
        (r_ak.as_str(), r_sk.as_str(), None),
        (o_ak.as_str(), o_sk.as_str(), None),
    );
    let go = |m, b, hdrs, c| send_signed(&h.client, m, addr, "/demo/k.txt", "", b, hdrs, c);

    let bad_as_of = [
        (contracts::headers::BRANCH, "feat-a"),
        (contracts::headers::AS_OF, "not-a-timestamp"),
    ];
    let ro_as_of = [
        (contracts::headers::BRANCH, "feat-a"),
        (contracts::headers::AS_OF, "1000"),
    ];
    let feat = [(contracts::headers::BRANCH, "feat-a")];
    for (m, b, hdrs, c, want) in [
        ("PUT", b"main-v1".as_slice(), &[][..], w, 200),
        (
            "GET",
            b"",
            &[(contracts::headers::BRANCH, "bad branch")][..],
            w,
            400,
        ),
        ("GET", b"", &bad_as_of[..], w, 400),
        ("PUT", b"feat-v2", &feat[..], w, 200),
        ("PUT", b"feat-v2", &ro_as_of[..], w, 400),
        ("PUT", b"denied", &feat[..], r, 403),
        ("GET", b"", &feat[..], o, 403),
    ] {
        assert_eq!(go(m, b, hdrs, c).await.status, want);
    }
    let main_h = [
        (contracts::headers::BRANCH, "main"),
        (contracts::headers::AS_OF, "latest"),
    ];
    for (hdrs, want) in [
        (&[][..], b"main-v1".as_slice()),
        (&main_h[..], b"main-v1"),
        (&feat[..], b"feat-v2"),
    ] {
        let res = go("GET", b"", hdrs, r).await;
        assert_eq!((res.status.as_u16(), res.body.as_ref()), (200, want));
    }
    h.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stack_bucket_and_policy_recheck_each_epoch_over_mtls() -> Result<()> {
    use contracts::{
        headers::STACK_MUTATION,
        stack_rpc::mutation::{Action, Kind},
    };
    use gateway_kit::http::test_support::{
        SignedCall, h2_send, signed_h2_request,
        stack::{Change, context},
    };
    use model::time::Clock;
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    struct FixtureClock(AtomicU64);
    impl Clock for FixtureClock {
        fn now_ms(&self) -> u64 {
            self.0.load(SeqCst)
        }
    }

    struct RecoveryBoundary {
        inner: Arc<dyn ServiceOwner>,
        clock: Arc<FixtureClock>,
        expire: Arc<AtomicBool>,
    }
    impl ServiceOwner for RecoveryBoundary {
        fn execute(&self, call: ServiceCall) -> Result<ServiceReply> {
            if matches!(call.effect, contracts::stack_rpc::mutation::Effect::Recover) {
                // The real wall clock has already passed this evidence's second.
                // Sampling it anywhere on the recovery path would reject a live proof.
                let guards = &call.evaluation.guards;
                guards.check_deadline(self.clock.as_ref())?;
                assert!(matches!(
                    guards.check_deadline(&model::time::SystemClock),
                    Err(Error::Unauthorized)
                ));
                if self.expire.swap(false, SeqCst) {
                    // Cross the IAM second after authorization, before the gateway
                    // receives the reply. Check both edges against this exact proof.
                    let deadline = (self.clock.now_secs() + 1) * 1000;
                    self.clock.0.store(deadline - 1, SeqCst);
                    guards.check_deadline(self.clock.as_ref())?;
                    self.clock.0.store(deadline, SeqCst);
                    assert!(matches!(
                        guards.check_deadline(self.clock.as_ref()),
                        Err(Error::Unauthorized)
                    ));
                }
            }
            self.inner.execute(call)
        }
    }

    let clock = Arc::new(FixtureClock(AtomicU64::new((now_secs() - 10) * 1000 - 1)));
    let expire = Arc::new(AtomicBool::new(false));
    let (controlled, system) = tokio::join!(
        Harness::start_with_clock(
            &["orders"],
            Duration::ZERO,
            |cfg| {
                cfg.base.plane_isolation =
                    Some(gateway_kit::http::test_support::single_slot_planes());
            },
            |_| Ok(()),
            clock.clone(),
            |inner| Arc::new(RecoveryBoundary {
                inner,
                clock: clock.clone(),
                expire: expire.clone()
            })
        ),
        Harness::start(&["demo"], Duration::ZERO, |_| {})
    );
    let h = controlled?;
    let system = system?;
    let system_clock = system.gw.authority().authorizer().clock();
    let before = model::time::now_ms();
    let sampled = system_clock.now_ms();
    assert!((before..=model::time::now_ms()).contains(&sampled));
    assert_eq!(
        h.gw.authority().authorizer().clock().now_ms(),
        clock.now_ms()
    );
    let plane = h.gw.plane();
    let reads = || h.catalog.1.load(SeqCst);
    h.boundary.prepare()?;
    let session = h
        .seed_auth
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            zeroize::Zeroizing::new("GwS3-Test-Admin-1234!".into()),
        )
        .await?;
    let creds = h
        .seed_auth
        .issue_user_sts(auth::sts::IssueUserStsRequest {
            cookie: &session.cookie,
            csrf: &session.csrf_token,
            duration_seconds: 900,
            scope: auth::sts::UserStsScope::S3,
            role_session_name: Some("stack-test"),
        })
        .await?
        .credentials;
    let policy=serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":contracts::iam_actions::s3::GET_OBJECT,"Resource":"arn:aws:s3:::orders/*","Principal":"*"}]}).to_string();
    for (index, (kind, path, body)) in [
        (Kind::Bucket, "/orders", b"".as_slice()),
        (Kind::BucketPolicy, "/orders?policy", policy.as_bytes()),
        (
            Kind::AutoIndex,
            "/orders?gamja-auto-index",
            br#"{"bucket":"orders","enabled":true}"#,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut c = context(kind, Action::Create, body);
        c.operation_id = format!("{:064x}", index + 1);
        if kind == Kind::AutoIndex {
            c.dependencies.insert("bucketGeneration".into(), "1".into());
        }
        if matches!(kind, Kind::BucketPolicy | Kind::AutoIndex) {
            c.dependencies.insert("bucket".into(), "10:1".into());
        }
        let header = c.encode(body)?;
        let signed = SignedCall {
            method: http::Method::PUT,
            path,
            service: "s3",
            region: "us-east-1",
            headers: &[
                (STACK_MUTATION, &header),
                ("x-amz-security-token", &creds.session_token),
            ],
            body,
        };
        let sign = |call: &SignedCall<'_>| {
            signed_h2_request(
                h.gw.s3_addr().port(),
                &creds.access_key_id,
                creds.secret_access_key.expose_secret(),
                call,
            )
        };
        let send = || h2_send(&h.edge_tls, h.gw.s3_addr(), sign(&signed));
        let before = reads();
        let wrong_region = sign(&SignedCall {
            method: signed.method.clone(),
            region: "eu-west-1",
            ..signed
        });
        assert_eq!(
            h2_send(&h.edge_tls, h.gw.s3_addr(), wrong_region)
                .await
                .status(),
            http::StatusCode::FORBIDDEN
        );
        c.target.account = "other".into();
        let foreign = c.encode(body)?;
        let mut tampered = sign(&signed);
        tampered
            .headers_mut()
            .insert(STACK_MUTATION, foreign.parse().unwrap());
        assert!(
            !h2_send(&h.edge_tls, h.gw.s3_addr(), tampered)
                .await
                .status()
                .is_success()
        );
        let denied = sign(&SignedCall {
            headers: &[
                (STACK_MUTATION, &foreign),
                ("x-amz-security-token", &creds.session_token),
            ],
            method: http::Method::PUT,
            path,
            service: "s3",
            region: "us-east-1",
            body,
        });
        assert!(
            !h2_send(&h.edge_tls, h.gw.s3_addr(), denied)
                .await
                .status()
                .is_success()
        );
        assert_eq!(h.boundary.attempts.load(SeqCst), index * 3);
        assert_eq!(reads(), before);
        let held = plane
            .try_acquire_post_auth(gateway_kit::PlaneClass::Control)
            .unwrap();
        let throttled = send().await;
        assert_eq!(throttled.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(throttled.headers()["retry-after"], "3");
        assert_eq!(reads(), before);
        assert_eq!(h.boundary.attempts.load(SeqCst), index * 3);
        drop(held);
        if kind == Kind::BucketPolicy {
            // Cancel after verified admission while the resolver is suspended.
            let mut req = sign(&signed);
            let host = req.uri().authority().unwrap().as_str().parse().unwrap();
            req.headers_mut().insert(http::header::HOST, host);
            let verifier = gateway_kit::sigv4::GatewaySigV4Authorizer::new(
                signed.region,
                &["s3"],
                900,
                Some(h.seed_auth.clone()),
            );
            let admission = contracts::stream_admission::Admission::begin(
                &gateway_kit::streaming::Adapter(plane.clone()),
            )
            .unwrap();
            let (entered, wait) = tokio::sync::oneshot::channel();
            let arn = contracts::authz::Arn::s3_bucket("orders").to_gamja_arn();
            let resolving = verifier.authorize_stack(
                auth::SigV4Request {
                    method: req.method().as_str(),
                    path: req.uri().path(),
                    query: req.uri().query().unwrap_or_default(),
                    headers: req.headers(),
                    body,
                },
                auth::authz::AuthzRequest::new(c.permission()?, &arn),
                |_, _| async move {
                    admission.handoff(true).unwrap();
                    assert_eq!(plane.snapshot().control.inflight, 1);
                    entered.send(()).unwrap();
                    std::future::pending().await
                },
            );
            tokio::select! {
                _ = resolving => panic!("verification did not enter the resolver"),
                r = wait => { r.unwrap(); }
            }
            assert_eq!(plane.snapshot().control.inflight, 0);
        }
        h.boundary.arm(Change::Policy);
        let response = send().await;
        assert!(!response.status().is_success(), "{response:?}");
        assert_eq!(
            h.boundary.attempts.load(SeqCst),
            index * 3 + 1,
            "{response:?}"
        );
        assert_eq!(send().await.status(), http::StatusCode::FORBIDDEN);
        assert_eq!(h.boundary.attempts.load(SeqCst), index * 3 + 1);
        assert_eq!(plane.snapshot().control.inflight, 0);
        h.boundary.deny(false)?;
        h.boundary.arm(Change::Resource);
        let response = send().await;
        assert!(!response.status().is_success(), "{response:?}");
        assert_eq!(
            h.boundary.attempts.load(SeqCst),
            index * 3 + 2,
            "{response:?}"
        );
        assert_eq!(h.boundary.committed.load(SeqCst), index);
        let store = h.seed_auth.authz_store();
        if index == 0 {
            assert!(store.get_bucket_owner("orders")?.is_none());
        }
        assert_eq!(store.get_resource_policy("orders")?.is_some(), index == 2);
        let response = send().await;
        assert!(response.status().is_success(), "{response:?}");
        assert_eq!(h.boundary.committed.load(SeqCst), index + 1);
        assert_eq!(
            store
                .get_bucket_owner("orders")?
                .unwrap()
                .bucket_id
                .as_deref(),
            Some("10:1")
        );
        assert_eq!(store.get_resource_policy("orders")?.is_some(), index >= 1);
        c.target.account = "root".into();
        c.action = Action::Recover;
        let read_header = c.encode(b"")?;
        let read = |path: &str| {
            sign(&SignedCall {
                method: http::Method::GET,
                path,
                body: b"",
                service: "s3",
                region: "us-east-1",
                headers: &[
                    (STACK_MUTATION, &read_header),
                    ("x-amz-security-token", &creds.session_token),
                ],
            })
        };
        let path = if index == 0 { "/orders?location" } else { path };
        expire.store(true, SeqCst);
        let expired = h2_send(&h.edge_tls, h.gw.s3_addr(), read(path)).await;
        assert!(!expire.load(SeqCst));
        assert_eq!(expired.status(), http::StatusCode::FORBIDDEN);
        assert_eq!(h.boundary.committed.load(SeqCst), index + 1);
        assert_eq!(plane.snapshot().control.inflight, 0);
        // A fresh authorization in the next second succeeds.
        let before = reads();
        let response = h2_send(&h.edge_tls, h.gw.s3_addr(), read(path)).await;
        assert_eq!(reads(), before + 1);
        assert_eq!(plane.snapshot().control.inflight, 0);
        assert!(response.status().is_success(), "{response:?}");
        assert!(
            matches!(contracts::stack_rpc::decode::<contracts::stack_rpc::mutation::ServiceReply>(response.body())?,contracts::stack_rpc::mutation::ServiceReply::Recovered{incarnation,..} if incarnation=="10:1")
        );
        assert!(
            !h2_send(&h.edge_tls, h.gw.s3_addr(), read("/orders?acl"))
                .await
                .status()
                .is_success()
        );
        h.boundary.deny(true)?;
        assert!(
            !h2_send(&h.edge_tls, h.gw.s3_addr(), read(path))
                .await
                .status()
                .is_success()
        );
        h.boundary.deny(false)?;
        assert_eq!(h.boundary.committed.load(SeqCst), index + 1);
    }
    // Re-sign each combination. These must be rejected by authorization even
    // with a valid signature and a shared PUT/DELETE permission.
    let verifier = gateway_kit::sigv4::GatewaySigV4Authorizer::new(
        "us-east-1",
        &["s3"],
        900,
        Some(h.seed_auth.clone()),
    );
    let live = contracts::containers::BucketInstance {
        dataset: DatasetId(10),
        revision: 1,
        owner_generation: 1,
    };
    let arn = contracts::authz::Arn::s3_bucket("orders").to_gamja_arn();
    for (action, method, generation, revision, ok) in [
        (Action::Create, http::Method::PUT, 1, 1, true),
        (Action::Recover, http::Method::GET, 1, 1, true),
        (Action::Delete(live.id()), http::Method::DELETE, 1, 1, true),
        (Action::Delete(live.id()), http::Method::PUT, 1, 1, false),
        (Action::Update(live.id()), http::Method::DELETE, 1, 1, false),
        (Action::Create, http::Method::PUT, 2, 1, false),
        (Action::Recover, http::Method::GET, 1, 2, false),
        (Action::Create, http::Method::PUT, 0, 1, false),
    ] {
        let mut c = context(Kind::AutoIndex, action, b"");
        c.dependencies.insert("bucket".into(), live.id());
        c.dependencies.insert("bucketGeneration".into(), "1".into());
        let header = c.encode(b"")?;
        let mut req = signed_h2_request(
            h.gw.s3_addr().port(),
            &creds.access_key_id,
            creds.secret_access_key.expose_secret(),
            &SignedCall {
                method,
                path: "/orders?gamja-auto-index",
                service: "s3",
                region: "us-east-1",
                headers: &[
                    (STACK_MUTATION, &header),
                    ("x-amz-security-token", &creds.session_token),
                ],
                body: b"",
            },
        );
        let host = req.uri().authority().unwrap().as_str().parse().unwrap();
        req.headers_mut().insert(http::header::HOST, host);
        let allowed = verifier
            .authorize_stack(
                auth::SigV4Request {
                    method: req.method().as_str(),
                    path: req.uri().path(),
                    query: req.uri().query().unwrap(),
                    headers: req.headers(),
                    body: b"",
                },
                auth::authz::AuthzRequest::new(c.permission()?, &arn),
                |_, _| async move {
                    Ok(Some(contracts::containers::BucketInstance {
                        owner_generation: generation,
                        revision,
                        ..live
                    }))
                },
            )
            .await;
        if ok {
            assert_eq!(allowed?.instance(), Some(live));
        } else {
            assert!(matches!(allowed, Err(Error::Unauthorized)));
        }
    }
    // Lose the successful delete response. Only the matching receipt may be
    // replayed after retirement or recreation, never a new delete attempt.
    let delete = |id: &str, op: u8| {
        let mut c = context(Kind::Bucket, Action::Delete(id.into()), b"");
        c.operation_id = format!("{op:064x}");
        let header = c.encode(b"").unwrap();
        let req = signed_h2_request(
            h.gw.s3_addr().port(),
            &creds.access_key_id,
            creds.secret_access_key.expose_secret(),
            &SignedCall {
                method: http::Method::DELETE,
                path: "/orders",
                service: "s3",
                region: "us-east-1",
                headers: &[
                    (STACK_MUTATION, &header),
                    ("x-amz-security-token", &creds.session_token),
                ],
                body: b"",
            },
        );
        h2_send(&h.edge_tls, h.gw.s3_addr(), req)
    };
    assert_eq!(
        delete("11:1", 4).await.status(),
        http::StatusCode::FORBIDDEN
    );
    let committed = delete("10:1", 5).await;
    assert!(committed.status().is_success(), "{committed:?}");
    assert_eq!(h.boundary.committed.load(SeqCst), 4);
    h.catalog.delete(ContainerKind::Bucket, "orders", 1)?;
    for recreated in [false, true] {
        if recreated {
            let mut bucket = MemCatalog::buckets(&["orders"]).0.lock().unwrap()[0].clone();
            bucket.dataset = 11;
            h.catalog.0.lock().unwrap().push(bucket);
        }
        let replay = delete("10:1", 5).await;
        assert!(replay.status().is_success(), "{replay:?}");
        assert_eq!(replay.body(), committed.body());
        assert_eq!(
            delete("10:1", 4).await.status(),
            http::StatusCode::FORBIDDEN
        );
        assert_eq!(h.boundary.committed.load(SeqCst), 4);
    }
    assert_eq!(h.catalog.bucket("orders")?, DatasetId(11));
    system.shutdown().await?;
    h.shutdown().await
}

#[tokio::test]
async fn streaming_plane_isolation() -> Result<()> {
    use gateway_kit::{
        PlaneClass,
        http::test_support::{assert_stream_metrics, single_slot_planes},
    };
    use std::sync::atomic::Ordering;
    let h = Harness::start(&["demo"], Duration::ZERO, |cfg| {
        cfg.base.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        cfg.base.plane_isolation = Some(single_slot_planes());
    })
    .await?;
    let plane = h.gw.plane();
    let pre = plane.try_acquire_preauth().unwrap();
    let reads = h.catalog.1.load(Ordering::Relaxed);
    let denied = h.call("GET", "/demo/a", "", b"", &[]).await;
    assert_eq!(denied.status, 503);
    assert_eq!(denied.headers["retry-after"], "3");
    assert_eq!(
        xml_tag(&String::from_utf8_lossy(&denied.body), "Code"),
        "SlowDown"
    );
    assert_eq!(plane.snapshot().control.admitted_total, 0);
    drop(pre);
    let dp = plane.try_acquire_post_auth(PlaneClass::Data).unwrap();
    assert_eq!(h.put_status("/demo/a", b"x").await, 503);
    let anon = h
        .client
        .send(transport::http_client::HttpRequest::head(format!(
            "https://{}/demo",
            h.gw.s3_addr()
        )))
        .await
        .unwrap();
    assert_eq!(anon.status, 503);
    assert_eq!(plane.snapshot().control.admitted_total, 0);
    assert_eq!(h.catalog.1.load(Ordering::Relaxed), reads);
    assert_eq!(h.call("HEAD", "/demo", "", b"", &[]).await.status, 200);
    drop(dp);
    let cp = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();
    let reads = h.catalog.1.load(Ordering::Relaxed);
    assert_eq!(h.del_status("/demo").await, 503);
    assert_eq!(h.catalog.1.load(Ordering::Relaxed), reads);
    h.put_ok("/demo/a", b"x").await;
    drop(cp);
    let (ak, sk) = create_test_sa(
        &h.seed_auth,
        "denied",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#,
    )
    .await;
    let deny = send_signed(
        &h.client,
        "GET",
        h.gw.s3_addr(),
        "/absent/object",
        "",
        b"",
        &[],
        (&ak, &sk, None),
    )
    .await;
    assert_eq!(deny.status, 403);
    assert_eq!(plane.snapshot().data.inflight, 0);
    assert_eq!(
        h.call("GET", "/demo/a", "", b"", &[]).await.body.as_ref(),
        b"x"
    );
    let before = plane.snapshot().control.admitted_total;
    h.set_quarantine(&contracts::security_shield::QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: h.principal.clone(),
            reason: "blocked".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-live".into(),
        quarantined_at_ms: model::time::now_ms(),
        quarantined_by: "controller".into(),
    })?;
    assert_eq!(h.del_status("/demo").await, 403);
    assert_eq!(
        h.call("PUT", "/demo", "policy", b"{}", &[]).await.status,
        403
    );
    assert_eq!(plane.snapshot().control.admitted_total, before);
    assert_stream_metrics(h.gw.metrics_addr().unwrap(), plane).await;
    h.shutdown().await
}
