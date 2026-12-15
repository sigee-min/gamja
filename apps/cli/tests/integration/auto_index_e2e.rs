//! Real Multi-Process Bucket Auto-Index E2E Tests (Issue #1479 Sync 4):
//! 1. Single-node `gamja-agent` SIGKILL mid-backfill and restart resume with exact per-document
//!    embed counting at a fake embedding provider.
//! 2. Pre-swap COW branch fork queried through the real `gamja-gw-table` gateway after a
//!    dimension-changing generation swap on `main`.

use super::msa_e2e::{
    EdgePeerClient, ProcessGuard, SiblingBin, provision_e2e_sa, reserve_loopback_addrs, run_bin_ok,
    spawn_svc, wait_until,
};
use contracts::{
    ObjectService,
    auto_rag::{
        BucketAutoIndexPhase, BucketAutoIndexStatus, DEFAULT_BACKFILL_CONCURRENCY,
        DEFAULT_VECTOR_IDX, MAX_AUTO_RAG_OBJECT_BYTES, PutBucketAutoIndexReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    branch::{BranchId, BranchScope, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind},
};
use model::ObjectCondition;
use parking_lot::Mutex;
use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use transport::{
    CatalogClient, ClientConfig, DirectPeerPool, ObjectClient, bootstrap::write_pki_files_atomic,
    http_client::HttpClientConfig,
};

const TABLE_SA_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#;
const RPC_TIMEOUT: Duration = Duration::from_secs(15);

struct FakeEmbedState {
    counts: Mutex<BTreeMap<String, usize>>,
    hold_from_key: Option<String>,
    held_keys: Mutex<Option<BTreeSet<String>>>,
    stop: AtomicBool,
}

struct FakeEmbedServer {
    addr: SocketAddr,
    state: Arc<FakeEmbedState>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl FakeEmbedServer {
    fn start(hold_from_key: Option<&str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(FakeEmbedState {
            counts: Mutex::new(BTreeMap::new()),
            hold_from_key: hold_from_key.map(str::to_owned),
            held_keys: Mutex::new(hold_from_key.map(|_| BTreeSet::new())),
            stop: AtomicBool::new(false),
        });
        let st = Arc::clone(&state);
        let accept_thread = thread::spawn(move || {
            while !st.stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let req_state = Arc::clone(&st);
                        thread::spawn(move || handle_embed_conn(stream, &req_state));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            accept_thread: Some(accept_thread),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/v1/embeddings", self.addr)
    }

    fn has_full_backfill_window(&self) -> bool {
        self.state
            .held_keys
            .lock()
            .as_ref()
            .is_some_and(|keys| keys.len() == DEFAULT_BACKFILL_CONCURRENCY)
    }

    fn release_hold(&self) -> BTreeSet<String> {
        self.state
            .held_keys
            .lock()
            .take()
            .expect("provider hold enabled")
    }

    fn counts_snapshot(&self) -> BTreeMap<String, usize> {
        self.state.counts.lock().clone()
    }
}

impl Drop for FakeEmbedServer {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_embed_conn(mut stream: TcpStream, state: &FakeEmbedState) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
            Err(_) => return,
        }
    };
    let content_len: usize = String::from_utf8_lossy(&raw[..header_end])
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while raw.len() < header_end + content_len {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => return,
        }
    }
    let body: Value = match serde_json::from_slice(&raw[header_end..header_end + content_len]) {
        Ok(v) => v,
        Err(_) => return,
    };
    let dims = body["dimensions"].as_u64().unwrap_or(4) as usize;
    let inputs = body["input"].as_array().cloned().unwrap_or_default();

    let mut should_hold = false;
    {
        let mut held = state.held_keys.lock();
        let mut counts = state.counts.lock();
        for item in &inputs {
            let text = item.as_str().unwrap_or_default();
            let doc_key = text.split_whitespace().next().unwrap_or(text).to_owned();
            if let Some(threshold) = &state.hold_from_key
                && doc_key.as_str() >= threshold.as_str()
                && let Some(keys) = held.as_mut()
            {
                keys.insert(doc_key.clone());
                should_hold = true;
            }
            *counts.entry(doc_key).or_insert(0) += 1;
        }
    }

    while should_hold && state.held_keys.lock().is_some() && !state.stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(10));
    }

    let data: Vec<Value> = inputs
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let text = item.as_str().unwrap_or_default();
            let mut vec = vec![0.0f32; dims];
            if !vec.is_empty() {
                vec[0] = 0.9;
                for (i, slot) in vec.iter_mut().enumerate().skip(1) {
                    let b = text
                        .as_bytes()
                        .get(i % text.len().max(1))
                        .copied()
                        .unwrap_or(1);
                    *slot = (f32::from(b) / 255.0) * 0.25;
                }
                let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
                if norm > 0.0 {
                    for slot in &mut vec {
                        *slot /= norm;
                    }
                }
            }
            json!({ "index": idx, "embedding": vec })
        })
        .collect();
    let resp_body = serde_json::to_vec(&json!({ "data": data })).unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&resp_body);
    let _ = stream.flush();
}

struct DirectPki {
    ca: CaAuthority,
    ca_pem: Vec<u8>,
    now: u64,
    next_serial: u64,
}

impl DirectPki {
    fn new(cluster_id: &str) -> Self {
        let now = pki::now_secs();
        let (mat, ca) = CaAuthority::generate(cluster_id, now).unwrap();
        Self {
            ca,
            ca_pem: mat.cert_pem.into_bytes(),
            now,
            next_serial: 10,
        }
    }

    fn issue(
        &mut self,
        dir: &Path,
        subdir: &str,
        role: PeerRole,
        node_id: &str,
    ) -> (PathBuf, Vec<u8>, Vec<u8>) {
        let serial = self.next_serial;
        self.next_serial += 1;
        let out_dir = dir.join(subdir);
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let kp = generate_keypair_and_pop(|_| b"auto-index-e2e-pop".to_vec()).unwrap();
        let signed = self
            .ca
            .sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &dns,
                ip_addrs: &ips,
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: self.now,
                ttl_secs: 3600,
            })
            .unwrap();
        let cert_pem = signed.cert_pem.into_bytes();
        let key_pem = kp.key_pem.as_bytes().to_vec();
        write_pki_files_atomic(&out_dir, &self.ca_pem, &cert_pem, &key_pem).unwrap();
        (out_dir, cert_pem, key_pem)
    }
}

fn spawn_direct_agent(
    img: &Path,
    rpc: SocketAddr,
    metrics: SocketAddr,
    tls_dir: &Path,
    providers_file: &Path,
    logs: &Path,
) -> ProcessGuard {
    spawn_svc(
        SiblingBin::Agent,
        "direct-agent",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=auto-idx-agent-1\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={rpc}\nGAMJA_METRICS_BIND={metrics}\nGAMJA_TLS_DIR={}\nGAMJA_AGENT_AUTO_RAG_PROVIDERS_FILE={}\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true",
            img.display(),
            tls_dir.display(),
            providers_file.display(),
        ),
        metrics,
        logs,
    )
}

fn spawn_direct_gw_table(
    agent_rpc: SocketAddr,
    bind: SocketAddr,
    metrics: SocketAddr,
    tls_dir: &Path,
    logs: &Path,
) -> ProcessGuard {
    spawn_svc(
        SiblingBin::GwTable,
        "gw-table",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=auto-idx-gw-table-1\nGAMJA_TABLE_BIND={bind}\nGAMJA_METRICS_BIND={metrics}\nGAMJA_TABLE_REGION=us-east-1\nGAMJA_PUBLIC_ORIGIN=http://{bind}\nGAMJA_ALLOW_INSECURE_LOOPBACK=true\nGAMJA_AGENT={agent_rpc}\nGAMJA_TLS_DIR={}",
            tls_dir.display(),
        ),
        metrics,
        logs,
    )
}

fn populate_bucket(
    agent_rpc: SocketAddr,
    ca_pem: &[u8],
    s3_cert: &[u8],
    s3_key: &[u8],
    bucket: &str,
    count: usize,
) {
    let catalog =
        CatalogClient::with_tls(ClientConfig::mtls(agent_rpc), ca_pem, s3_cert, s3_key).unwrap();
    let pool = DirectPeerPool::new_mtls(ca_pem, s3_cert, s3_key).unwrap();
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        pool.table_client(agent_rpc, RPC_TIMEOUT)
            .unwrap()
            .with_platform(),
    ));
    let owners = auth::authz::AuthzStore::new(tables, Default::default()).unwrap();
    let reservation = owners.reserve_bucket_owner(bucket, "user", None).unwrap();
    let token = reservation.creation_token.unwrap();
    let container = catalog
        .create(Create {
            kind: Kind::Bucket,
            name: bucket.to_owned(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: Some(token.clone()),
        })
        .unwrap();
    owners
        .activate_bucket_owner(
            bucket,
            reservation.generation,
            &container.bucket_instance_id(),
            &token,
        )
        .unwrap();
    let objects = ObjectClient::with_tls(ClientConfig::mtls(agent_rpc), 1, ca_pem, s3_cert, s3_key)
        .unwrap()
        .with_scope("user")
        .unwrap();
    for i in 0..count {
        let key = format!("doc-{i:03}.txt");
        let body = format!("{key} gamja bucket auto-index document payload {i}").into_bytes();
        let mut cursor = Cursor::new(body);
        objects
            .put_object(
                model::DatasetId(container.dataset),
                &key,
                &mut cursor,
                ObjectCondition::Any,
                b"",
            )
            .unwrap();
    }
}

fn get_bucket_status(
    pool: &DirectPeerPool,
    agent_rpc: SocketAddr,
    bucket: &str,
) -> Option<BucketAutoIndexStatus> {
    let client = pool.autorag_client(agent_rpc, RPC_TIMEOUT).ok()?;
    match client
        .call(&AutoRagRpcReq::GetBucketAutoIndex {
            bucket: bucket.to_owned(),
        })
        .ok()?
    {
        AutoRagRpcResp::BucketAutoIndexStatus(st) => Some(*st),
        _ => None,
    }
}

async fn gw_table_call(
    edge: &EdgePeerClient,
    addr: SocketAddr,
    ak: &str,
    sk: &str,
    service: &str,
    target: &str,
    body: &Value,
) -> (u16, Value) {
    let raw = serde_json::to_vec(body).unwrap();
    let (status, bytes) = edge
        .sigv4(addr, service, ak, sk, "POST", "/", Some(target), &raw)
        .await;
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, parsed)
}

#[test]
fn auto_index_kill_and_resume_multi_process() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    fs::create_dir_all(&logs).unwrap();
    let addrs = reserve_loopback_addrs(2);
    let (agent_rpc, agent_metrics) = (addrs[0], addrs[1]);

    let img = dir.path().join("kill-resume.img");
    run_bin_ok(
        SiblingBin::Cli,
        &[
            "storage",
            "create-image",
            img.to_str().unwrap(),
            "134217728",
        ],
        &[],
    );

    let fake_embed = FakeEmbedServer::start(Some("doc-064.txt"));
    let providers_path = dir.path().join("providers.json");
    fs::write(
        &providers_path,
        serde_json::to_vec(&json!({
            "prov-4d": {
                "endpoint_url": fake_embed.url(),
                "model": "fake-embed-4d",
                "dimensions": 4,
                "allow_local_loopback": true
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut pki = DirectPki::new("auto-index-kill-resume");
    let (agent_tls, _, _) = pki.issue(dir.path(), "tls-agent", PeerRole::Agent, "auto-idx-agent-1");
    let (_, s3_cert, s3_key) = pki.issue(dir.path(), "tls-s3", PeerRole::GatewayS3, "s3-loader");
    let (_, cli_cert, cli_key) = pki.issue(dir.path(), "tls-cli", PeerRole::CliAdmin, "cli-admin");

    let mut agent = spawn_direct_agent(
        &img,
        agent_rpc,
        agent_metrics,
        &agent_tls,
        &providers_path,
        &logs,
    );

    const TOTAL_DOCS: usize = 140;
    const COMMITTED_BEFORE_KILL: usize = 64;
    populate_bucket(
        agent_rpc,
        &pki.ca_pem,
        &s3_cert,
        &s3_key,
        "docs",
        TOTAL_DOCS,
    );

    let peer_pool = DirectPeerPool::new_mtls(&pki.ca_pem, &cli_cert, &cli_key).unwrap();
    let put_resp = peer_pool
        .autorag_client(agent_rpc, RPC_TIMEOUT)
        .unwrap()
        .call(&AutoRagRpcReq::PutBucketAutoIndex(PutBucketAutoIndexReq {
            bucket: "docs".into(),
            enabled: true,
            target_table: None,
            provider_id: Some("prov-4d".into()),
            sparse_bm25: Some(false),
            include_prefixes: None,
            include_suffixes: None,
            max_object_bytes: Some(MAX_AUTO_RAG_OBJECT_BYTES / 4),
        }))
        .unwrap();
    assert!(matches!(put_resp, AutoRagRpcResp::BucketAutoIndexStatus(_)));

    // A provider handler can still be waiting to register its key when the agent dies.
    // Block every backfill slot before killing it so the retry set is complete.
    wait_until(30, "page 1 committed and full page 2 window held", || {
        let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
        (st.state == BucketAutoIndexPhase::Backfilling
            && st.indexed >= COMMITTED_BEFORE_KILL as u64
            && fake_embed.has_full_backfill_window())
        .then_some(())
    });

    // SIGKILL the agent mid-backfill, release the fake provider gate, and restart on the same image.
    agent.kill_and_wait();
    let held_keys = fake_embed.release_hold();
    assert_eq!(
        held_keys.len(),
        DEFAULT_BACKFILL_CONCURRENCY,
        "unexpected in-flight keys at kill: {held_keys:?}"
    );
    peer_pool.evict_endpoint(agent_rpc);

    let agent_restarted = spawn_direct_agent(
        &img,
        agent_rpc,
        agent_metrics,
        &agent_tls,
        &providers_path,
        &logs,
    );

    wait_until(60, "resumed backfill ready", || {
        let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
        (st.state == BucketAutoIndexPhase::Ready).then_some(())
    });

    let final_status = get_bucket_status(&peer_pool, agent_rpc, "docs").unwrap();
    assert_eq!(final_status.state, BucketAutoIndexPhase::Ready);
    assert_eq!(final_status.indexed, TOTAL_DOCS as u64);
    assert_eq!(final_status.failed, 0);
    assert_eq!(final_status.pending, 0);

    let counts = fake_embed.counts_snapshot();
    assert_eq!(counts.len(), TOTAL_DOCS);
    for i in 0..TOTAL_DOCS {
        let key = format!("doc-{i:03}.txt");
        let calls = counts.get(&key).copied().unwrap_or(0);
        if held_keys.contains(&key) {
            assert!(
                (1..=2).contains(&calls),
                "held document {key} got {calls} calls, expected at most one retry"
            );
        } else {
            assert_eq!(
                calls, 1,
                "document {key} was not in flight at kill (held: {held_keys:?})"
            );
        }
    }
    drop(agent_restarted);
}

#[test]
fn auto_index_pre_swap_fork_through_gw_table_multi_process() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let logs = dir.path().join("logs");
            fs::create_dir_all(&logs).unwrap();
            let addrs = reserve_loopback_addrs(6);
            let (agent_rpc, agent_metrics, gw_bind, gw_metrics, con_bind, con_metrics) =
                (addrs[0], addrs[1], addrs[2], addrs[3], addrs[4], addrs[5]);

            let img = dir.path().join("pre-swap-fork.img");
            run_bin_ok(
                SiblingBin::Cli,
                &[
                    "storage",
                    "create-image",
                    img.to_str().unwrap(),
                    "134217728",
                ],
                &[],
            );

            let fake_embed = FakeEmbedServer::start(None);
            let providers_path = dir.path().join("providers.json");
            fs::write(
                &providers_path,
                serde_json::to_vec(&json!({
                    "prov-4d": {
                        "endpoint_url": fake_embed.url(),
                        "model": "fake-embed-4d",
                        "dimensions": 4,
                        "allow_local_loopback": true
                    },
                    "prov-8d": {
                        "endpoint_url": fake_embed.url(),
                        "model": "fake-embed-8d",
                        "dimensions": 8,
                        "allow_local_loopback": true
                    }
                }))
                .unwrap(),
            )
            .unwrap();

            let mut pki = DirectPki::new("auto-index-fork-gw");
            let (agent_tls, _, _) =
                pki.issue(dir.path(), "tls-agent", PeerRole::Agent, "auto-idx-agent-1");
            let (gw_tls, gw_cert, gw_key) = pki.issue(
                dir.path(),
                "tls-gw-table",
                PeerRole::GatewayTable,
                "auto-idx-gw-table-1",
            );
            let (con_tls, _, _) = pki.issue(
                dir.path(),
                "tls-console",
                PeerRole::Console,
                "direct-console",
            );
            let (_, s3_cert, s3_key) =
                pki.issue(dir.path(), "tls-s3", PeerRole::GatewayS3, "s3-loader");
            let (_, cli_cert, cli_key) =
                pki.issue(dir.path(), "tls-cli", PeerRole::CliAdmin, "cli-admin");
            let (_, edge_cert, edge_key) =
                pki.issue(dir.path(), "tls-edge", PeerRole::Edge, "direct-edge");

            let _agent = spawn_direct_agent(
                &img,
                agent_rpc,
                agent_metrics,
                &agent_tls,
                &providers_path,
                &logs,
            );

            let edge = EdgePeerClient::from_pem(
                &edge_cert,
                &edge_key,
                &pki.ca_pem,
                HttpClientConfig {
                    pool_max_idle_per_host: 0,
                    ..Default::default()
                },
            );
            let da_con = format!(
                "GAMJA_AGENT={agent_rpc}\nGAMJA_TLS_DIR={}",
                con_tls.display()
            );
            let (ak, sk) = provision_e2e_sa(
                &edge,
                dir.path(),
                "auto-idx-gw",
                con_bind,
                con_metrics,
                &da_con,
                &logs,
                TABLE_SA_POLICY,
            )
            .await;

            let _gw_table = spawn_direct_gw_table(agent_rpc, gw_bind, gw_metrics, &gw_tls, &logs);

            const DOC_COUNT: usize = 12;
            populate_bucket(agent_rpc, &pki.ca_pem, &s3_cert, &s3_key, "docs", DOC_COUNT);

            let peer_pool = DirectPeerPool::new_mtls(&pki.ca_pem, &cli_cert, &cli_key).unwrap();
            let put0 = peer_pool
                .autorag_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&AutoRagRpcReq::PutBucketAutoIndex(PutBucketAutoIndexReq {
                    bucket: "docs".into(),
                    enabled: true,
                    target_table: None,
                    provider_id: Some("prov-4d".into()),
                    sparse_bm25: Some(false),
                    include_prefixes: None,
                    include_suffixes: None,
                    max_object_bytes: None,
                }))
                .unwrap();
            let AutoRagRpcResp::BucketAutoIndexStatus(st0) = put0 else {
                panic!("unexpected PutBucketAutoIndex reply: {put0:?}");
            };
            let target_table = st0.target_table;

            wait_until(30, "gen 0 backfill ready", || {
                let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
                (st.state == BucketAutoIndexPhase::Ready
                    && st.generation == 0
                    && st.indexed == DOC_COUNT as u64)
                    .then_some(())
            });

            // Warm gw-table on generation 0 (4 dims) and record pre-swap TableId.
            let (desc0_status, desc0) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "dynamodb",
                "DynamoDB_20120810.DescribeTable",
                &json!({ "TableName": target_table }),
            )
            .await;
            assert_eq!(desc0_status, 200, "DescribeTable gen 0 failed: {desc0}");
            let gen0_table_id = desc0["Table"]["TableId"].as_u64().unwrap();

            let (q0_status, q0) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0],
                    "TopK": 5,
                    "IncludeVector": true,
                    "IncludeItem": true
                }),
            )
            .await;
            assert_eq!(q0_status, 200, "QueryVectors gen 0 failed: {q0}");
            assert!(!q0["Hits"].as_array().unwrap().is_empty());

            // Fork a COW branch before the dimension-changing swap.
            let branch_id = BranchId::parse("pre-swap-fork").unwrap();
            let created = peer_pool
                .branch_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&BranchRpcReq::CreateBranch(CreateBranchReq {
                    branch_id: branch_id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Table(target_table.clone()),
                    as_of: None,
                    owner: None,
                }))
                .unwrap();
            assert!(matches!(created, BranchRpcResp::CreatedBranch(_)));

            // Trigger dimension-changing reindex (4 -> 8) on main and wait for atomic swap.
            let put1 = peer_pool
                .autorag_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&AutoRagRpcReq::PutBucketAutoIndex(PutBucketAutoIndexReq {
                    bucket: "docs".into(),
                    enabled: true,
                    target_table: None,
                    provider_id: Some("prov-8d".into()),
                    sparse_bm25: Some(false),
                    include_prefixes: None,
                    include_suffixes: None,
                    max_object_bytes: None,
                }))
                .unwrap();
            let AutoRagRpcResp::BucketAutoIndexStatus(st1) = put1 else {
                panic!("unexpected PutBucketAutoIndex(gen 1) reply: {put1:?}");
            };
            assert_eq!(
                st1.state,
                BucketAutoIndexPhase::Reindexing,
                "expected Reindexing after provider switch, got {st1:?}"
            );

            wait_until(30, "gen 1 swap ready", || {
                let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
                (st.state == BucketAutoIndexPhase::Ready
                    && st.generation == 1
                    && st.failed == 0
                    && st.pending == 0)
                    .then_some(())
            });

            // 1. Pre-swap branch through gw-table keeps fork-time 4-dim vectors and TableId.
            let (q_br_status, q_br) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "BranchName": "pre-swap-fork",
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0],
                    "TopK": 5,
                    "IncludeVector": true,
                    "IncludeItem": true
                }),
            )
            .await;
            assert_eq!(q_br_status, 200, "branch QueryVectors (4d) failed: {q_br}");
            let br_hits = q_br["Hits"].as_array().unwrap();
            assert!(!br_hits.is_empty());
            for hit in br_hits {
                let vec = hit["Item"]["emb"]["V"].as_array().unwrap();
                assert_eq!(
                    vec.len(),
                    4,
                    "pre-swap branch query must return fork-time 4d embeddings"
                );
            }

            let (q_br_bad_status, _) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "BranchName": "pre-swap-fork",
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                    "TopK": 5
                }),
            )
            .await;
            assert_eq!(
                q_br_bad_status, 400,
                "pre-swap branch must reject post-swap 8d vector"
            );

            // Also verify the branch's resolved TableId via BranchTableRpc matches gen0_table_id.
            let gw_peer_pool = DirectPeerPool::new_mtls(&pki.ca_pem, &gw_cert, &gw_key).unwrap();
            let branch_desc = gw_peer_pool
                .branch_table_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&contracts::table::BranchTableRpcReq::DescribeTable {
                    ctx: contracts::table::TableBranchContext {
                        branch_name: Some("pre-swap-fork".into()),
                        as_of_ms: None,
                    },
                    table_name: target_table.clone(),
                })
                .unwrap();
            let contracts::table::BranchTableRpcResp::TableSchema(br_schema) = branch_desc else {
                panic!("unexpected branch DescribeTable reply: {branch_desc:?}");
            };
            assert_eq!(
                br_schema.id.get(),
                gen0_table_id,
                "pre-swap branch must resolve fork-time TableId"
            );
            assert_eq!(br_schema.vector_indexes[0].dimension, 4);

            // 2. Main through gw-table resolves the new generation's TableId and 8-dim vectors.
            let (desc_main_status, desc_main) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "dynamodb",
                "DynamoDB_20120810.DescribeTable",
                &json!({ "TableName": target_table }),
            )
            .await;
            assert_eq!(
                desc_main_status, 200,
                "main DescribeTable post-swap failed: {desc_main}"
            );
            let gen1_table_id = desc_main["Table"]["TableId"].as_u64().unwrap();
            assert_ne!(
                gen1_table_id, gen0_table_id,
                "main must resolve new generation TableId after swap"
            );

            let (q_main_status, q_main) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                    "TopK": 5,
                    "IncludeVector": true,
                    "IncludeItem": true
                }),
            )
            .await;
            assert_eq!(
                q_main_status, 200,
                "main QueryVectors (8d) failed: {q_main}"
            );
            let main_hits = q_main["Hits"].as_array().unwrap();
            assert!(!main_hits.is_empty());
            for hit in main_hits {
                let vec = hit["Item"]["emb"]["V"].as_array().unwrap();
                assert_eq!(
                    vec.len(),
                    8,
                    "main query after swap must return new generation 8d embeddings"
                );
            }

            let (q_main_bad_status, _) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0],
                    "TopK": 5
                }),
            )
            .await;
            assert_eq!(
                q_main_bad_status, 400,
                "main must reject pre-swap 4d vector after swap"
            );
        });
}
