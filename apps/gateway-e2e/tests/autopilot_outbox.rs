#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Real `ControllerNode` + `EventSubscriberHandle` E2E tests for issue #2665:
//! registered `PeerRole::Autopilot` peers may repeatedly read only the latest
//! numeric outbox sequence (`newest=true, since_seq=0, limit=1`), while ongoing
//! event subscription (`After` polling) and all other controller operations
//! remain unauthorized.

use autopilot::{
    AutopilotConfig, LeaseAcquireOutcome, PlatformTableAutopilotStore, Tier2ApprovalMode, now_ms,
};
use contracts::{
    controller::{JoinTokenSpec, PeerRole},
    events::{CloudEvent, EventSeverity},
    replication::{ReplicaGroupId, ReplicaId},
    table::{
        AbortTransactReq, AttributeValue, CommitTransactReq, GetItemReq, GetItemResp,
        PlatformTableClient, PutItemReq, PutItemResp, TableId, TableMetricsSnapshot, TablePort,
        TransactWriteAction, TransactWriteReq,
    },
    test_support::{MemTable, TestTablePort},
};
use gamja_autopilot::{AutopilotService, ControllerBackend, EventSubscriberHandle, SetModeRequest};
use gamja_controller::{
    ControllerNode,
    config::{ClusterInitOutput, ControllerConfig, init_cluster},
};
use model::{Error, Result};
use pki::{JoinToken, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::ControllerClient;

/// Thin fault-injecting wrapper around [`MemTable`] to test cursor-save failure
/// and crash recovery on `_gamja.autopilot.state` (`outbox-cursor`).
struct FaultableMemTable {
    inner: Arc<MemTable>,
    fail_cursor_write: AtomicBool,
}

impl FaultableMemTable {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(MemTable::new()),
            fail_cursor_write: AtomicBool::new(false),
        })
    }

    fn client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::new(Arc::clone(self) as Arc<dyn TablePort>, self.inner.clone())
    }
}

impl TestTablePort for FaultableMemTable {
    fn unexpected_call(&self) -> Error {
        Error::NotFound
    }

    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

impl TablePort for FaultableMemTable {
    contracts::test_support::impl_table_port!();

    fn transact_write_before(&self, req: &TransactWriteReq, before: u64) -> Result<()> {
        if self.fail_cursor_write.load(Ordering::Acquire)
            && req.items.iter().any(|action| {
                matches!(
                    action.as_ref(),
                    TransactWriteAction::Put { item, .. }
                        if matches!(item.get("state_key"), Some(AttributeValue::S(k)) if k == "outbox-cursor")
                )
            })
        {
            return Err(Error::backend_message("injected cursor write failure"));
        }
        if now_ms() >= before {
            return Err(Error::Conflict("decision expired".into()));
        }
        self.inner.transact_write(req).map(|_| ())
    }
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_real_controller(
    root: &Path,
    cluster_id: &str,
) -> Result<(
    ControllerNode,
    ControllerConfig,
    ClusterInitOutput,
    Vec<String>,
)> {
    let port = free_port();
    let cfg: ControllerConfig = serde_json::from_str(&format!(
        r#"{{"cluster_id":"{cluster_id}","group_id":"{}","replica_id":"{}","node_id":"ctrl-1","bind":"127.0.0.1:{port}","advertise_addr":"https://127.0.0.1:{port}","metrics_bind":"127.0.0.1:0","state_dir":{},"peers":[],"cert_dns_names":["localhost","ctrl-1.gamja.local"],"cert_ip_addrs":["127.0.0.1"]}}"#,
        ReplicaGroupId([1; 16]).to_hex(),
        ReplicaId([1; 16]).to_hex(),
        serde_json::to_string(&root.join("ctrl-1")).unwrap(),
    ))
    .unwrap();
    let init = init_cluster(std::slice::from_ref(&cfg))?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;
    Ok((node, cfg, init, seeds))
}

fn enroll_autopilot(
    admin: &ControllerClient,
    seeds: &[String],
    node_id: &str,
) -> Result<(String, zeroize::Zeroizing<String>, ControllerClient)> {
    let tok = JoinToken::parse(
        &admin
            .issue_join_token(&JoinTokenSpec {
                role: PeerRole::Autopilot,
                node_hint: Some(node_id.into()),
                ttl_secs: 3600,
                max_uses: 1,
            })?
            .token,
    )?;
    let (enr, kp) = ControllerClient::enroll_with_token(
        seeds,
        &tok,
        node_id,
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let cli = ControllerClient::connect_mtls(
        seeds.to_vec(),
        enr.ca_cert_pem.as_bytes(),
        enr.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;
    Ok((enr.cert_pem, kp.key_pem, cli))
}

async fn raw_mtls_post(
    addr: SocketAddr,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let tls_cfg = pki::tls::client(ca_pem, cert_pem, key_pem)
        .unwrap()
        .http_config;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = pki::tls::parse_server_name("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.write_all(body).await.unwrap();
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = header
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[split + 4..].to_vec())
}

fn emit_outbox_event(admin: &ControllerClient, idx: u64) -> Result<u64> {
    let evt = CloudEvent::new(
        format!("e2e-evt-{idx}"),
        "gamja-controller/ctrl-1",
        "io.gamja.disk.io_slow",
        1_700_000_000_000 + idx,
        format!("secret-node-{idx}"),
        EventSeverity::Critical,
        json!({"secret_marker": format!("do-not-leak-{idx}")}),
    );
    Ok(admin.ingest_outbox_event(&evt)?.seq)
}

fn open_store(
    table: &Arc<FaultableMemTable>,
    holder_id: &str,
    lease_ttl_ms: u64,
) -> Arc<PlatformTableAutopilotStore> {
    Arc::new(
        PlatformTableAutopilotStore::open(table.client(), holder_id, lease_ttl_ms)
            .unwrap()
            .with_bootstrap_mode(Tier2ApprovalMode::ManualOnly),
    )
}

fn new_service(
    ctrl: ControllerClient,
    store: Arc<PlatformTableAutopilotStore>,
) -> Arc<AutopilotService> {
    let backend = Arc::new(ControllerBackend::new(ctrl));
    Arc::new(AutopilotService::new(AutopilotConfig::default(), backend, store).unwrap())
}

fn mode_req(mode: Tier2ApprovalMode) -> SetModeRequest {
    SetModeRequest {
        mode: mode.to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_controller_empty_outbox_initializes_zero_cursor_and_raw_wire_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (node, _, init, seeds) = start_real_controller(dir.path(), "ap-e2e-empty")?;
    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    let (ap_cert, ap_key, ap_cli) = enroll_autopilot(&admin, &seeds, "autopilot-empty")?;

    // Raw HTTPS/mTLS response bytes contain ONLY the numeric sequence `0`.
    let (status, body) = raw_mtls_post(
        node.address(),
        init.ca_cert_pem.as_bytes(),
        ap_cert.as_bytes(),
        ap_key.as_bytes(),
        "/v1/ctrl/events/outbox",
        br#"{"since_seq":0,"limit":1,"newest":true}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"0");

    let table = FaultableMemTable::new();
    let store = open_store(&table, "replica-empty", 15_000);
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    let service = new_service(ap_cli.clone(), Arc::clone(&store));
    // Writes start suspended before subscriber synchronization.
    assert!(matches!(
        service
            .set_mode(mode_req(Tier2ApprovalMode::Advisory))
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    let sub = EventSubscriberHandle::start(
        ap_cli.clone(),
        Arc::clone(&service),
        Duration::from_millis(50),
        Arc::clone(&store),
    )
    .await;

    assert_eq!(store.load_outbox_cursor().unwrap(), Some(0));
    let mode = service
        .set_mode(mode_req(Tier2ApprovalMode::Advisory))
        .await?;
    assert_eq!(mode.tier2_approval_mode, Tier2ApprovalMode::Advisory);

    // Repeated reads after cursor persistence remain authorized and track new events.
    assert_eq!(ap_cli.latest_outbox_seq()?, 0);
    let seq1 = emit_outbox_event(&admin, 1)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq1);
    let (status1, body1) = raw_mtls_post(
        node.address(),
        init.ca_cert_pem.as_bytes(),
        ap_cert.as_bytes(),
        ap_key.as_bytes(),
        "/v1/ctrl/events/outbox",
        br#"{"since_seq":0,"limit":1,"newest":true}"#,
    )
    .await;
    assert_eq!(status1, 200);
    assert_eq!(body1, seq1.to_string().into_bytes());

    // After polling stays unauthorized and does not advance or zero the durable cursor.
    assert!(matches!(
        ap_cli.list_outbox_events(0, 128),
        Err(Error::Unauthorized)
    ));
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(0));

    sub.shutdown().await;
    node.shutdown()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_controller_populated_advancing_crash_retry_saved_cursor_and_leadership_transition()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (node, _, init, seeds) = start_real_controller(dir.path(), "ap-e2e-lifecycle")?;
    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    let (ap_cert, ap_key, ap_cli) = enroll_autopilot(&admin, &seeds, "autopilot-lifecycle")?;

    // 1. Populated & advancing outbox with repeated reads BEFORE cursor persistence.
    let seq1 = emit_outbox_event(&admin, 1)?;
    let seq2 = emit_outbox_event(&admin, 2)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq2);
    assert_eq!(ap_cli.latest_outbox_seq()?, seq2);
    let seq3 = emit_outbox_event(&admin, 3)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq3);
    let (status3, body3) = raw_mtls_post(
        node.address(),
        init.ca_cert_pem.as_bytes(),
        ap_cert.as_bytes(),
        ap_key.as_bytes(),
        "/v1/ctrl/events/outbox",
        br#"{"since_seq":0,"limit":1,"newest":true}"#,
    )
    .await;
    assert_eq!(status3, 200);
    assert_eq!(body3, seq3.to_string().into_bytes());
    let body3_str = std::str::from_utf8(&body3).unwrap();
    assert!(!body3_str.contains("e2e-evt-3"));
    assert!(!body3_str.contains("secret-node-3"));
    assert!(!body3_str.contains("do-not-leak-3"));

    // 2. Crash retry: Replica 1 reads latest seq from real ControllerNode, fails to save cursor
    //    to `_gamja.autopilot.state`, keeps writes suspended, and crashes before persisting.
    let table = FaultableMemTable::new();
    table.fail_cursor_write.store(true, Ordering::Release);
    let store_r1 = open_store(&table, "replica-1", 15_000);
    assert!(matches!(
        store_r1.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    let svc_r1 = new_service(ap_cli.clone(), Arc::clone(&store_r1));
    let sub_r1 = EventSubscriberHandle::start(
        ap_cli.clone(),
        Arc::clone(&svc_r1),
        Duration::from_millis(200),
        Arc::clone(&store_r1),
    )
    .await;
    assert_eq!(store_r1.load_outbox_cursor().unwrap(), None);
    assert!(matches!(
        svc_r1.set_mode(mode_req(Tier2ApprovalMode::Advisory)).await,
        Err(Error::ResourceExhausted(_))
    ));
    sub_r1.shutdown().await;
    store_r1.release_lease().unwrap();

    // Advance outbox while no replica holds a saved cursor, then clear the storage fault.
    let seq4 = emit_outbox_event(&admin, 4)?;
    assert!(seq4 > seq3 && seq3 > seq2 && seq2 > seq1);
    table.fail_cursor_write.store(false, Ordering::Release);

    // Replica 2 retries after crash: repeated read against the SAME real ControllerNode succeeds
    // without any controller-side initialization tracking, persists cursor=seq4, and opens writes.
    let store_r2 = open_store(&table, "replica-2", 15_000);
    assert!(matches!(
        store_r2.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    let svc_r2 = new_service(ap_cli.clone(), Arc::clone(&store_r2));
    let sub_r2 = EventSubscriberHandle::start(
        ap_cli.clone(),
        Arc::clone(&svc_r2),
        Duration::from_millis(50),
        Arc::clone(&store_r2),
    )
    .await;
    assert_eq!(store_r2.load_outbox_cursor().unwrap(), Some(seq4));
    assert_eq!(
        svc_r2
            .set_mode(mode_req(Tier2ApprovalMode::Advisory))
            .await?
            .tier2_approval_mode,
        Tier2ApprovalMode::Advisory
    );

    // Repeated reads AFTER cursor persistence remain authorized and reflect newly committed events.
    let seq5 = emit_outbox_event(&admin, 5)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq5);
    assert_eq!(ap_cli.latest_outbox_seq()?, seq5);

    // 3. Saved cursor reuse across restart: new events advance outbox to seq6, yet restarted
    //    Replica 3 preserves saved cursor=seq4 instead of overwriting it with seq6.
    sub_r2.shutdown().await;
    store_r2.release_lease().unwrap();
    let seq6 = emit_outbox_event(&admin, 6)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq6);

    let store_r3 = open_store(&table, "replica-3", 15_000);
    assert!(matches!(
        store_r3.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    let svc_r3 = new_service(ap_cli.clone(), Arc::clone(&store_r3));
    let sub_r3 = EventSubscriberHandle::start(
        ap_cli.clone(),
        Arc::clone(&svc_r3),
        Duration::from_millis(30),
        Arc::clone(&store_r3),
    )
    .await;
    assert_eq!(store_r3.load_outbox_cursor().unwrap(), Some(seq4));
    assert_eq!(
        svc_r3
            .set_mode(mode_req(Tier2ApprovalMode::ManualOnly))
            .await?
            .tier2_approval_mode,
        Tier2ApprovalMode::ManualOnly
    );

    // 4. Autopilot replica leadership transition: Replica 4 starts as standby (writes suspended),
    //    Replica 3 steps down, and Replica 4 takes over with saved cursor=seq4 and opens writes.
    let store_r4 = open_store(&table, "replica-4", 15_000);
    assert!(matches!(
        store_r4.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Standby { .. }
    ));
    let svc_r4 = new_service(ap_cli.clone(), Arc::clone(&store_r4));
    let sub_r4 = EventSubscriberHandle::start(
        ap_cli.clone(),
        Arc::clone(&svc_r4),
        Duration::from_millis(25),
        Arc::clone(&store_r4),
    )
    .await;
    assert!(matches!(
        svc_r4.set_mode(mode_req(Tier2ApprovalMode::Advisory)).await,
        Err(Error::ResourceExhausted(_))
    ));

    let seq7 = emit_outbox_event(&admin, 7)?;
    sub_r3.shutdown().await;
    store_r3.release_lease().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if svc_r4
            .set_mode(mode_req(Tier2ApprovalMode::Advisory))
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "standby replica failed to take over leadership and open writes"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(store_r4.load_outbox_cursor().unwrap(), Some(seq4));
    assert_eq!(ap_cli.latest_outbox_seq()?, seq7);

    sub_r4.shutdown().await;
    node.shutdown()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_or_denied_synchronization_never_becomes_zero_and_keeps_writes_suspended()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (node, _, init, seeds) = start_real_controller(dir.path(), "ap-e2e-denied-sync")?;
    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    let _ = emit_outbox_event(&admin, 1)?;

    // 1. Unregistered Autopilot mTLS peer (cluster-CA-signed, never enrolled) gets 403.
    let ca_auth = node.store().get_ca_root()?.unwrap().authority()?;
    let unreg_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let unreg_leaf = ca_auth.sign_leaf(&LeafCertSpec {
        serial: 8_888,
        role: PeerRole::Autopilot,
        node_id: "unregistered-ap",
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &unreg_kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    })?;
    let unreg_cli = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        unreg_leaf.cert_pem.as_bytes(),
        unreg_kp.key_pem.as_bytes(),
    )?;

    // Denied read must return Err(Unauthorized), never 0.
    assert!(matches!(
        unreg_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));
    let (raw_status, _) = raw_mtls_post(
        node.address(),
        init.ca_cert_pem.as_bytes(),
        unreg_leaf.cert_pem.as_bytes(),
        unreg_kp.key_pem.as_bytes(),
        "/v1/ctrl/events/outbox",
        br#"{"since_seq":0,"limit":1,"newest":true}"#,
    )
    .await;
    assert_eq!(raw_status, 403);

    let table = FaultableMemTable::new();
    let store = open_store(&table, "replica-unreg", 15_000);
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    let service = new_service(unreg_cli.clone(), Arc::clone(&store));
    let sub = EventSubscriberHandle::start(
        unreg_cli,
        Arc::clone(&service),
        Duration::from_millis(100),
        Arc::clone(&store),
    )
    .await;
    assert_eq!(store.load_outbox_cursor().unwrap(), None);
    assert!(matches!(
        service
            .set_mode(mode_req(Tier2ApprovalMode::Advisory))
            .await,
        Err(Error::ResourceExhausted(_))
    ));
    sub.shutdown().await;
    store.release_lease().unwrap();

    // 2. Shut-down / unreachable ControllerNode with a registered Autopilot peer:
    //    failed read must never become 0 and writes must stay suspended.
    let (_, _, reg_cli) = enroll_autopilot(&admin, &seeds, "autopilot-down")?;
    assert_eq!(reg_cli.latest_outbox_seq()?, 1);
    node.shutdown()?;

    assert!(reg_cli.latest_outbox_seq().is_err());
    let store_down = open_store(&table, "replica-down", 15_000);
    assert!(matches!(
        store_down.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    let svc_down = new_service(reg_cli.clone(), Arc::clone(&store_down));
    let sub_down = EventSubscriberHandle::start(
        reg_cli,
        Arc::clone(&svc_down),
        Duration::from_millis(100),
        Arc::clone(&store_down),
    )
    .await;
    assert_eq!(store_down.load_outbox_cursor().unwrap(), None);
    assert!(matches!(
        svc_down
            .set_mode(mode_req(Tier2ApprovalMode::Advisory))
            .await,
        Err(Error::ResourceExhausted(_))
    ));
    sub_down.shutdown().await;
    Ok(())
}
