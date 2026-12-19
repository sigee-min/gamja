//! Real `ControllerNode` + `EventSubscriberHandle` E2E tests for issue #2665:
//! registered `PeerRole::Autopilot` peers may repeatedly read only the latest
//! numeric outbox sequence (`newest=true, since_seq=0, limit=1`), while ongoing
//! event subscription (`After` polling) and all other controller operations
//! remain unauthorized.

use crate::cluster::free_port;

use autopilot::{
    AutopilotConfig, LeaseAcquireOutcome, PlatformTableAutopilotStore, Tier2ApprovalMode, now_ms,
};
use contracts::{
    controller::{JoinTokenSpec, PeerRole},
    events::{CloudEvent, EventSeverity},
    replication::{ReplicaGroupId, ReplicaId},
    table::{AttributeValue, PlatformTableClient, TransactWriteAction},
};
use contracts_test_support::MemTable;
use gamja_autopilot::{AutopilotService, ControllerBackend, EventSubscriberHandle, SetModeRequest};
use gamja_controller::{
    ControllerNode,
    config::{ClusterInitOutput, ControllerConfig, init_cluster},
};
use model::{Error, Result};
use pki::{JoinToken, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
        let s = Arc::clone(self);
        let hooked = contracts_test_support::HookedTable::new(self.inner.clone())
            .on_transact_write_before(move |port, req, before| {
                if s.fail_cursor_write.load(Ordering::Acquire)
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
                port.transact_write_before(req, before)
            });
        PlatformTableClient::new(Arc::new(hooked), self.inner.clone())
    }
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

async fn start_replica(
    table: &Arc<FaultableMemTable>,
    holder: &str,
    cli: &ControllerClient,
    expect_leader: bool,
    poll_ms: u64,
) -> (
    Arc<PlatformTableAutopilotStore>,
    Arc<AutopilotService>,
    EventSubscriberHandle,
) {
    let store = open_store(table, holder, 15_000);
    let outcome = store.try_become_leader(now_ms()).unwrap();
    assert_eq!(
        matches!(outcome, LeaseAcquireOutcome::Leader { .. }),
        expect_leader,
        "{holder}: {outcome:?}"
    );
    let svc = new_service(cli.clone(), Arc::clone(&store));
    let sub = EventSubscriberHandle::start(
        cli.clone(),
        Arc::clone(&svc),
        Duration::from_millis(poll_ms),
        Arc::clone(&store),
    )
    .await;
    (store, svc, sub)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_controller_outbox_cursor_crash_recovery_takeover_and_denied_sync() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (node, _, init, seeds) = start_real_controller(dir.path(), "ap-e2e-lifecycle")?;
    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    let (ap_cert, ap_key, ap_cli) = enroll_autopilot(&admin, &seeds, "autopilot-lifecycle")?;
    let raw_outbox = async |cert: &str, key: &str| {
        raw_mtls_post(
            node.address(),
            init.ca_cert_pem.as_bytes(),
            cert.as_bytes(),
            key.as_bytes(),
            "/v1/ctrl/events/outbox",
            br#"{"since_seq":0,"limit":1,"newest":true}"#,
        )
        .await
    };

    // 1. Empty outbox: raw wire bytes are ONLY `0`; cursor initializes to 0 and opens writes.
    assert_eq!(raw_outbox(&ap_cert, &ap_key).await, (200, b"0".to_vec()));
    let empty_table = FaultableMemTable::new();
    let store_e = open_store(&empty_table, "replica-empty", 15_000);
    assert!(matches!(
        store_e.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    let svc_e = new_service(ap_cli.clone(), Arc::clone(&store_e));
    assert!(matches!(
        svc_e.set_mode(mode_req(Tier2ApprovalMode::Advisory)).await,
        Err(Error::ResourceExhausted(_))
    ));
    let sub_e = EventSubscriberHandle::start(
        ap_cli.clone(),
        Arc::clone(&svc_e),
        Duration::from_millis(50),
        Arc::clone(&store_e),
    )
    .await;
    assert_eq!(store_e.load_outbox_cursor().unwrap(), Some(0));
    assert_eq!(
        svc_e
            .set_mode(mode_req(Tier2ApprovalMode::Advisory))
            .await?
            .tier2_approval_mode,
        Tier2ApprovalMode::Advisory
    );
    assert_eq!(ap_cli.latest_outbox_seq()?, 0);
    let seq1 = emit_outbox_event(&admin, 1)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq1);
    assert_eq!(
        raw_outbox(&ap_cert, &ap_key).await,
        (200, seq1.to_string().into_bytes())
    );
    assert!(matches!(
        ap_cli.list_outbox_events(0, 128),
        Err(Error::Unauthorized)
    ));
    assert_eq!(store_e.load_outbox_cursor().unwrap(), Some(0));
    sub_e.shutdown().await;

    // 2. Populated & advancing outbox with repeated reads BEFORE cursor persistence.
    let seq2 = emit_outbox_event(&admin, 2)?;
    assert_eq!(
        (ap_cli.latest_outbox_seq()?, ap_cli.latest_outbox_seq()?),
        (seq2, seq2)
    );
    let seq3 = emit_outbox_event(&admin, 3)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq3);
    let (status3, body3) = raw_outbox(&ap_cert, &ap_key).await;
    assert_eq!((status3, &body3), (200, &seq3.to_string().into_bytes()));
    let body3_str = std::str::from_utf8(&body3).unwrap();
    assert!(
        !body3_str.contains("e2e-evt-3")
            && !body3_str.contains("secret-node-3")
            && !body3_str.contains("do-not-leak-3")
    );

    // 3. Crash retry: Replica 1 fails to save cursor, keeps writes suspended, crashes;
    //    Replica 2 retries after fault clears, persists cursor=seq4, and opens writes.
    let table = FaultableMemTable::new();
    table.fail_cursor_write.store(true, Ordering::Release);
    let (store_r1, svc_r1, sub_r1) = start_replica(&table, "replica-1", &ap_cli, true, 200).await;
    assert_eq!(store_r1.load_outbox_cursor().unwrap(), None);
    assert!(matches!(
        svc_r1.set_mode(mode_req(Tier2ApprovalMode::Advisory)).await,
        Err(Error::ResourceExhausted(_))
    ));
    sub_r1.shutdown().await;
    store_r1.release_lease().unwrap();

    let seq4 = emit_outbox_event(&admin, 4)?;
    assert!(seq4 > seq3 && seq3 > seq2 && seq2 > seq1);
    table.fail_cursor_write.store(false, Ordering::Release);

    let (store_r2, svc_r2, sub_r2) = start_replica(&table, "replica-2", &ap_cli, true, 50).await;
    assert_eq!(store_r2.load_outbox_cursor().unwrap(), Some(seq4));
    assert_eq!(
        svc_r2
            .set_mode(mode_req(Tier2ApprovalMode::Advisory))
            .await?
            .tier2_approval_mode,
        Tier2ApprovalMode::Advisory
    );
    let seq5 = emit_outbox_event(&admin, 5)?;
    assert_eq!(
        (ap_cli.latest_outbox_seq()?, ap_cli.latest_outbox_seq()?),
        (seq5, seq5)
    );

    // 4. Saved cursor reuse across restart & standby leadership takeover.
    sub_r2.shutdown().await;
    store_r2.release_lease().unwrap();
    let seq6 = emit_outbox_event(&admin, 6)?;
    assert_eq!(ap_cli.latest_outbox_seq()?, seq6);

    let (store_r3, svc_r3, sub_r3) = start_replica(&table, "replica-3", &ap_cli, true, 30).await;
    assert_eq!(store_r3.load_outbox_cursor().unwrap(), Some(seq4));
    assert_eq!(
        svc_r3
            .set_mode(mode_req(Tier2ApprovalMode::ManualOnly))
            .await?
            .tier2_approval_mode,
        Tier2ApprovalMode::ManualOnly
    );

    let (store_r4, svc_r4, sub_r4) = start_replica(&table, "replica-4", &ap_cli, false, 25).await;
    assert!(matches!(
        svc_r4.set_mode(mode_req(Tier2ApprovalMode::Advisory)).await,
        Err(Error::ResourceExhausted(_))
    ));
    let seq7 = emit_outbox_event(&admin, 7)?;
    sub_r3.shutdown().await;
    store_r3.release_lease().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while svc_r4
        .set_mode(mode_req(Tier2ApprovalMode::Advisory))
        .await
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "standby replica failed to take over leadership and open writes"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(store_r4.load_outbox_cursor().unwrap(), Some(seq4));
    assert_eq!(ap_cli.latest_outbox_seq()?, seq7);
    sub_r4.shutdown().await;

    // 5. Unregistered Autopilot mTLS peer gets 403 / Err(Unauthorized) and keeps writes suspended.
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
    assert!(matches!(
        unreg_cli.latest_outbox_seq(),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        raw_outbox(&unreg_leaf.cert_pem, &unreg_kp.key_pem).await.0,
        403
    );
    let denied_table = FaultableMemTable::new();
    let (store_u, svc_u, sub_u) =
        start_replica(&denied_table, "replica-unreg", &unreg_cli, true, 100).await;
    assert_eq!(store_u.load_outbox_cursor().unwrap(), None);
    assert!(matches!(
        svc_u.set_mode(mode_req(Tier2ApprovalMode::Advisory)).await,
        Err(Error::ResourceExhausted(_))
    ));
    sub_u.shutdown().await;
    store_u.release_lease().unwrap();

    // 6. Shut-down ControllerNode with a registered peer: failed read never becomes 0.
    node.shutdown()?;
    assert!(ap_cli.latest_outbox_seq().is_err());
    let (store_d, svc_d, sub_d) =
        start_replica(&denied_table, "replica-down", &ap_cli, true, 100).await;
    assert_eq!(store_d.load_outbox_cursor().unwrap(), None);
    assert!(matches!(
        svc_d.set_mode(mode_req(Tier2ApprovalMode::Advisory)).await,
        Err(Error::ResourceExhausted(_))
    ));
    sub_d.shutdown().await;
    Ok(())
}
