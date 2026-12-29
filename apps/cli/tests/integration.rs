#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
//! Slim `gamja` operator CLI & Full Multi-Process MSA E2E test binary.

#[path = "integration/msa_e2e.rs"]
mod msa_e2e;
#[path = "integration/stack_export.rs"]
mod stack_export;
#[path = "integration/table_vector_e2e.rs"]
mod table_vector_e2e;

use contracts::containers::{Create, Directory, Kind};
use parking_lot::Mutex;
use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    process::Command,
    sync::Arc,
    thread,
};
use transport::{
    CatalogClient, ClientConfig, DirectPeerPool, MultiplexServices, ServerConfig,
    bootstrap::write_pki_files_atomic, start_multiplex_tls,
};

const UNMEASURED: &str =
    "The controller does not measure I/O rates. Zeros in these fields do not mean idle.";
const TELEMETRY: &str = r#"{"captured_at_ms":1,"total_nodes":1,"healthy_nodes":1,"degraded_nodes":0,"total_capacity_bytes":0,"used_capacity_bytes":0,"total_iops":0,"total_bandwidth_bps":512,"p99_latency_us":0,"nodes":[{"node_id":"n1","captured_at_ms":1,"cpu_usage_pct":0.0,"memory_used_bytes":0,"memory_total_bytes":0,"disk_used_bytes":0,"disk_total_bytes":0,"iops_read":0,"iops_write":7,"throughput_read_bps":0,"throughput_write_bps":0,"p99_latency_us":0}]}"#;

fn cli(line: &str, env: Option<(&str, &Path)>) -> String {
    let args: Vec<&str> = line.split_whitespace().collect();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gamja"));
    if let Some((k, v)) = env {
        cmd.env(k, v);
    }
    let out = cmd.args(&args).output().unwrap();
    assert!(
        out.status.success(),
        "gamja {args:?}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn clij(line: &str, env: Option<(&str, &Path)>) -> Value {
    serde_json::from_str(&cli(line, env)).unwrap()
}

fn cli_err(line: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(line.split_whitespace())
        .output()
        .unwrap();
    assert!(!out.status.success(), "expected failure: {line}");
    String::from_utf8(out.stderr).unwrap()
}

fn mock_http<F>(n: usize, mut f: F) -> (SocketAddr, thread::JoinHandle<()>)
where
    F: FnMut(&str, &str) -> (u16, &'static str, String) + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        for _ in 0..n {
            let (mut s, _) = l.accept().unwrap();
            let (mut raw, mut buf) = (Vec::new(), [0u8; 4096]);
            let end = loop {
                let k = s.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..k]);
                if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
            };
            let clen = String::from_utf8_lossy(&raw[..end])
                .lines()
                .find_map(|ln| {
                    let (k, v) = ln.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while raw.len() < end + clen {
                let k = s.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..k]);
            }
            let (status, ct, body) = f(
                &String::from_utf8_lossy(&raw),
                &String::from_utf8_lossy(&raw[end..end + clen]),
            );
            let _ = write!(
                s,
                "HTTP/1.1 {status} Response\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (addr, h)
}

struct TestPki {
    ca_pem: Vec<u8>,
    ca: CaAuthority,
    serial: u64,
}

impl TestPki {
    fn new(name: &str) -> Self {
        let now = pki::now_secs();
        let (mat, ca) = CaAuthority::generate(name, now).unwrap();
        Self {
            ca_pem: mat.cert_pem.into_bytes(),
            ca,
            serial: 10,
        }
    }

    fn issue(&mut self, role: PeerRole, node_id: &str) -> (Vec<u8>, Vec<u8>) {
        self.serial += 1;
        let now = pki::now_secs();
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let kp = generate_keypair_and_pop(|_| b"pop".to_vec()).unwrap();
        let signed = self
            .ca
            .sign_leaf(&LeafCertSpec {
                serial: self.serial,
                role,
                node_id,
                dns_names: &dns,
                ip_addrs: &ips,
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: now,
                ttl_secs: 3600,
            })
            .unwrap();
        (signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
    }
}

fn mock_mtls_http<F>(
    n: usize,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    ca_pem: Vec<u8>,
    mut f: F,
) -> (SocketAddr, thread::JoinHandle<()>)
where
    F: FnMut(&str, &str) -> (&'static str, String) + Send + 'static,
{
    let std_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let h = thread::spawn(move || {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            let acceptor = pki::tls::server_http11_mtls(&srv_cert, &srv_key, &ca_pem).unwrap();
            for _ in 0..n {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let (mut raw, mut buf) = (Vec::new(), [0u8; 4096]);
                let end = loop {
                    let k = tls.read(&mut buf).await.unwrap();
                    assert!(k > 0);
                    raw.extend_from_slice(&buf[..k]);
                    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let clen = String::from_utf8_lossy(&raw[..end])
                    .lines()
                    .find_map(|ln| {
                        let (k, v) = ln.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < end + clen {
                    let k = tls.read(&mut buf).await.unwrap();
                    assert!(k > 0);
                    raw.extend_from_slice(&buf[..k]);
                }
                let (ct, body) = f(
                    &String::from_utf8_lossy(&raw),
                    &String::from_utf8_lossy(&raw[end..end + clen]),
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.write_all(resp.as_bytes()).await.unwrap();
                let _ = tls.shutdown().await;
            }
        });
    });
    (addr, h)
}

#[test]
fn native_subcommand_returns_standard_usage_error() {
    for line in [
        "native",
        "native serve",
        "native block serve x.toml",
        "native check-config",
        "native info",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(line.split_whitespace())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains("Usage:") && err.contains("gamja storage"));
    }
}

#[test]
fn slim_cli_storage_bootstrap_and_live_agent_admin_mtls_commands_work() {
    use contracts::{
        agent::{
            AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
            DeviceOpRequest, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters, NodeState,
            NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromoteTermReply,
            PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
            StepDownRequest, StoreActivity,
        },
        replication::{AuthorityTerm, ReconcileReport, ReplicaId, ReplicaRole, ReplicationStatus},
    };

    fn sample_status() -> AgentStatus {
        AgentStatus {
            replica_id: ReplicaId([1; 16]),
            pool_id: "01".repeat(16),
            node_id: "node-mtls-1".into(),
            rack: "rack-a".into(),
            node_state: NodeState::Active,
            role: ReplicaRole::Primary,
            group_id: None,
            last_term: AuthorityTerm(1),
            last_order: 1,
            committed_order: 1,
            applied_order: 1,
            generation: 7,
            uptime_secs: 60,
            version: "0.1.0".into(),
            disk: DiskGcStats::default(),
            memory: ElasticMemoryStats::default(),
            replication: None,
            activity: StoreActivity::default(),
            rpc_addr: "127.0.0.1:7000".into(),
            metrics_addr: None,
            in_flight_maintenance: Vec::new(),
        }
    }

    struct StubAgentAdmin {
        seen_ops: Mutex<Vec<DeviceOpRequest>>,
        seen_gc: Mutex<Vec<OnlineGcRequest>>,
    }

    impl AgentAdmin for StubAgentAdmin {
        fn status(&self) -> model::Result<AgentStatus> {
            Ok(sample_status())
        }
        fn telemetry(&self) -> model::Result<AgentTelemetry> {
            Ok(AgentTelemetry {
                io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
                status: sample_status(),
                io: IoTelemetryCounters::default(),
                devices: Vec::new(),
                table: None,
            })
        }
        fn replication_status(&self) -> model::Result<Option<ReplicationStatus>> {
            Ok(None)
        }
        fn trigger_online_gc(&self, request: OnlineGcRequest) -> model::Result<OnlineGcReport> {
            self.seen_gc.lock().push(request);
            Ok(OnlineGcReport {
                ran: true,
                generation: 42,
                free_segments: 3,
                retained_segments: 1,
                reclaimed_bytes: 8192,
                detail: "online gc complete".into(),
            })
        }
        fn trigger_reconcile(&self) -> model::Result<ReconcileReport> {
            Ok(ReconcileReport::default())
        }
        fn set_node_state(&self, request: NodeStateRequest) -> model::Result<NodeState> {
            Ok(request.state)
        }
        fn planned_step_down(&self, _: StepDownRequest) -> model::Result<StepDownReply> {
            Err(model::Error::NotFound)
        }
        fn promote_term(&self, _: PromoteTermRequest) -> model::Result<PromoteTermReply> {
            Err(model::Error::NotFound)
        }
        fn seal_segment(&self, _: SealSegmentRequest) -> model::Result<SealSegmentReport> {
            Ok(SealSegmentReport::default())
        }
        fn analyze_capacity(&self) -> model::Result<CapacityAnalysisDto> {
            Ok(CapacityAnalysisDto::default())
        }
        fn device_op(&self, request: DeviceOpRequest) -> model::Result<DeviceOpOutcome> {
            self.seen_ops.lock().push(request.clone());
            Ok(DeviceOpOutcome {
                detail: format!("applied {request:?}"),
                analysis: None,
                submitted: true,
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let (img, cfg) = (dir.path().join("p.img"), dir.path().join("s.toml"));
    let (is, cs) = (img.to_str().unwrap(), cfg.to_str().unwrap());

    // 1. Local bootstrap & header probe (zero OfflinePool).
    cli(&format!("storage create-image {is} 536870912"), None);
    std::fs::write(&cfg, format!("devices = [{is:?}]\n")).unwrap();
    let dev = clij(&format!("storage inspect-devices {cs}"), None);
    assert!(dev["pool_id"].is_string() && dev["candidates"][0]["state"] == "matching_member");

    // 2. Live storage commands fail closed when GAMJA_AGENT is unset.
    let no_agent = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["storage", "status"])
        .env_remove("GAMJA_AGENT")
        .output()
        .unwrap();
    assert!(
        !no_agent.status.success()
            && String::from_utf8_lossy(&no_agent.stderr).contains("GAMJA_AGENT")
    );

    // 3. Live :7000 mTLS AgentAdmin routing for status, inspect-stripes, gc, and device ops.
    let mut pki = TestPki::new("cli-storage-mtls");
    let (srv_cert, srv_key) = pki.issue(PeerRole::Agent, "node-mtls-1");
    let (cli_cert, cli_key) = pki.issue(PeerRole::CliAdmin, "cli-1");
    let pki_dir = dir.path().join("pki");
    write_pki_files_atomic(&pki_dir, &pki.ca_pem, &cli_cert, &cli_key).unwrap();

    let stub = Arc::new(StubAgentAdmin {
        seen_ops: Mutex::new(Vec::new()),
        seen_gc: Mutex::new(Vec::new()),
    });
    let mut services = MultiplexServices::default();
    services.control.agent_admin = Some(stub.clone());
    let handle = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        services,
        &srv_cert,
        &srv_key,
        &pki.ca_pem,
    )
    .unwrap();
    let agent_addr = handle.address().to_string();

    let run_live = |args: &[&str]| -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(args)
            .env("GAMJA_AGENT", &agent_addr)
            .env("GAMJA_PKI_DIR", &pki_dir)
            .output()
            .unwrap();
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "gamja {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    assert_eq!(run_live(&["storage", "status"])["node_id"], "node-mtls-1");
    assert_eq!(run_live(&["storage", "info"])["node_id"], "node-mtls-1");
    assert!(run_live(&["storage", "inspect-stripes"]).is_null());

    let gc = run_live(&["storage", "gc", "--dry-run", "--mark-timeout-ms", "2500"]);
    assert_eq!(gc["ran"], true);
    assert_eq!(gc["generation"], 42);

    assert_eq!(
        run_live(&["storage", "join-image", "0", "33554432"])["submitted"],
        true
    );
    assert_eq!(
        run_live(&["storage", "grow-image", "1", "67108864"])["submitted"],
        true
    );
    assert_eq!(
        run_live(&["storage", "grow-device", "1"])["submitted"],
        true
    );
    assert_eq!(
        run_live(&["storage", "replace-device", "1", "0"])["submitted"],
        true
    );
    assert_eq!(
        run_live(&["storage", "remove-device", "1"])["submitted"],
        true
    );
    assert_eq!(
        run_live(&["storage", "drain", "1", "5000"])["submitted"],
        true
    );

    assert_eq!(
        *stub.seen_gc.lock(),
        vec![OnlineGcRequest {
            mark_timeout_ms: 2500,
            dry_run: true,
        }]
    );
    assert_eq!(
        *stub.seen_ops.lock(),
        vec![
            DeviceOpRequest::Join {
                candidate: 0,
                capacity_bytes: Some(33_554_432),
            },
            DeviceOpRequest::Grow {
                device: 1,
                capacity_bytes: Some(67_108_864),
            },
            DeviceOpRequest::Grow {
                device: 1,
                capacity_bytes: None,
            },
            DeviceOpRequest::Replace {
                device: 1,
                candidate: 0,
                capacity_bytes: None,
            },
            DeviceOpRequest::Remove { device: 1 },
            DeviceOpRequest::Drain {
                device: Some(1),
                timeout_ms: Some(5000),
            },
        ]
    );

    let bundle = dir.path().join("bundle.zst").display().to_string();
    run_live(&["top", "--once", "--output", "json"]);
    run_live(&["diag", "--out", &bundle, "--output", "json"]);
    let tar = zstd::decode_all(std::fs::File::open(bundle).unwrap()).unwrap();
    let tar = String::from_utf8_lossy(&tar);
    assert!(tar.contains("direct_agent") && !tar.contains(UNMEASURED));

    handle.shutdown().unwrap();
}

#[test]
fn cli_dx_context_output_completions_diag_backup_ask_mtls_and_sse() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = dir.path().join("contexts.toml");
    let env = Some(("GAMJA_CONTEXTS_FILE", ctx.as_path()));
    let ds = dir.path().to_str().unwrap();

    let mut pki = TestPki::new("cli-dx-mtls");
    let (ap_cert, ap_key) = pki.issue(PeerRole::Autopilot, "autopilot-1");
    let (cli_cert, cli_key) = pki.issue(PeerRole::CliAdmin, "cli-1");
    let pki_dir = dir.path().join("pki");
    write_pki_files_atomic(&pki_dir, &pki.ca_pem, &cli_cert, &cli_key).unwrap();

    cli(
        &format!(
            "context set lab --controller https://127.0.0.1:7443 --pki-dir {} --token tok-secret-value-4321 --operator sre-1 --use",
            pki_dir.display()
        ),
        env,
    );
    let cj = clij("--output json context list", env);
    let cstr = cj.to_string();
    assert!(
        cj["current_context"] == "lab"
            && !cstr.contains("tok-secret-value-4321")
            && cstr.contains("****4321")
    );
    for fmt in ["yaml", "yml"] {
        let y = cli(&format!("--output {fmt} context list"), env);
        assert!(
            !y.contains("tok-secret-value-4321") && y.contains("****4321"),
            "{fmt}: {y}"
        );
        assert_eq!(serde_yaml_ng::from_str::<Value>(&y).unwrap(), cj, "{fmt}");
    }
    let tbl = cli("--output table context list", env);
    assert!(tbl.contains("current_context  lab\n\n[contexts]\n") && tbl.ends_with("  ****4321\n"));
    cli(
        &format!(
            "context set kr --controller https://127.0.0.1:7443 --pki-dir {} --operator 한글",
            pki_dir.display()
        ),
        env,
    );
    assert_eq!(
        serde_yaml_ng::from_str::<Value>(&cli("--output yaml context list", env)).unwrap(),
        clij("--output json context list", env)
    );
    let tbl = cli("--output table context list", env);
    assert!(tbl.contains("  kr    한글        -       ") && tbl.contains("  -\n"));
    for sh in ["bash", "zsh", "fish"] {
        let s = cli(&format!("completions {sh}"), env);
        assert!(s.contains("gamja") && s.contains("preflight") && !s.contains("--console"));
        assert!(s.contains("storage-profile") && s.contains("bindings") && s.contains("schedule"));
        assert!(s.contains("kvstore") && s.contains("create") && s.contains("delete"));
    }

    let bdl = dir.path().join("diag/bundle.tar.zst");
    assert!(
        clij(&format!("--output json preflight --state-dir {ds}"), env)["limits"]["worker_threads"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        clij(&format!("--output json doctor --state-dir {ds}"), env)["passed"]
            .as_u64()
            .unwrap()
            >= 1
    );
    cli(
        &format!(
            "--output json diag --state-dir {ds} --out {}",
            bdl.display()
        ),
        env,
    );
    let mut tar = Vec::new();
    zstd::stream::read::Decoder::new(std::fs::File::open(&bdl).unwrap())
        .unwrap()
        .read_to_end(&mut tar)
        .unwrap();
    assert!(
        tar.len().is_multiple_of(512)
            && &tar[257..263] == b"ustar\0"
            && !String::from_utf8_lossy(&tar).contains("tok-secret-value-4321")
    );
    let dp = dir.path();
    let (ed, nd) = (dp.join("exp"), dp.join("ringdir/telemetry.ring"));
    let (cf, bf, mf) = (dp.join("c.bin"), dp.join("b.bin"), dp.join("m.bin"));
    let (sf, ef, nf) = (
        dp.join("telemetry.ring"),
        ed.join("telemetry.ring"),
        nd.join("telemetry.ring"),
    );
    let r0 = pool::TelemetryRingBuffer::open_with_capacity(dp, 4096).unwrap();
    r0.append(1, b"s token=sec-s").unwrap();
    let r1 = pool::TelemetryRingBuffer::open_with_capacity(&ed, 4096).unwrap();
    r1.append(2, b"e1").unwrap();
    r1.append(3, b"e2 token=sec-e").unwrap();
    drop((r0, r1));
    let (sr, er) = (std::fs::read(&sf).unwrap(), std::fs::read(&ef).unwrap());
    std::fs::create_dir_all(&nd).unwrap();
    for (p, b) in [(&cf, &er[..]), (&nf, &er[..]), (&bf, b"bad")] {
        std::fs::write(p, b).unwrap();
    }
    let sd = format!("--state-dir {ds}");
    let tr = |p: &Path| format!("{sd} --telemetry-ring {}", p.display());
    let (ep, sp) = (Some("e2 token=[REDACTED]"), Some("s token=[REDACTED]"));
    for (a, st, wp, ns, pay) in [
        (tr(&cf), "ok", Some(&cf), Some(3), ep),
        (tr(&ef), "ok", Some(&ef), Some(3), ep),
        (tr(&nd), "ok", Some(&nf), Some(3), ep),
        (tr(&ed), "ok", Some(&ef), Some(3), ep),
        (tr(&mf), "not_present", Some(&mf), None, None),
        (tr(&bf), "error", Some(&bf), None, None),
        (sd, "ok", Some(&sf), Some(2), sp),
        (String::new(), "not_configured", None, None, None),
    ] {
        let cmd = format!("--output json diag {a} --out {}", bdl.display());
        cli(&cmd, env);
        let mut t = Vec::new();
        let f = std::fs::File::open(&bdl).unwrap();
        zstd::stream::read::Decoder::new(f)
            .unwrap()
            .read_to_end(&mut t)
            .unwrap();
        let mut o = 0;
        let j: Value = loop {
            assert!(o + 512 <= t.len() && t[o] != 0, "no ring entry");
            let s = &t[o + 124..o + 136];
            let sz = std::str::from_utf8(s).unwrap().trim_matches(['\0', ' ']);
            let sz = usize::from_str_radix(sz, 8).unwrap();
            if t[o..o + 100].starts_with(b"gamja-diag/telemetry-ring.json\0") {
                break serde_json::from_slice(&t[o + 512..o + 512 + sz]).unwrap();
            }
            o += 512 + sz.div_ceil(512) * 512;
        };
        let got = (
            j["status"].as_str(),
            j["path"].as_str(),
            j["next_seq"].as_u64(),
        );
        assert_eq!(got, (Some(st), wp.and_then(|p| p.to_str()), ns), "{j}");
        if let Some(w) = pay {
            let x = j["recent_records"].to_string();
            assert!(
                x.contains(w) && !x.contains("sec-e") && !x.contains("sec-s"),
                "{j}"
            );
        }
    }
    assert!(
        !mf.exists()
            && std::fs::read(&sf).unwrap() == sr
            && std::fs::read(&bf).unwrap() == b"bad"
            && [&ef, &cf, &nf]
                .iter()
                .all(|p| std::fs::read(p).unwrap() == er)
    );

    let (src, bkp, rst) = (
        dir.path().join("src"),
        dir.path().join("bkp"),
        dir.path().join("rst"),
    );
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("data.txt"), b"chaos-backup-data").unwrap();
    let (ss, ks, rs) = (
        src.to_str().unwrap(),
        bkp.to_str().unwrap(),
        rst.to_str().unwrap(),
    );
    let rvr = |id: &str, base: &str, inp: &str, out: &Path| {
        let j = clij(
            &format!(
                "--output json backup run --backup-dir {ks} --snapshot-id {id}{base} --input {inp}"
            ),
            env,
        );
        assert_eq!(
            clij(
                &format!("--output json backup verify --backup-dir {ks} {id}"),
                env
            )["valid"],
            true
        );
        cli(
            &format!(
                "backup restore --backup-dir {ks} --snapshot-id {id} --out {}",
                out.display()
            ),
            env,
        );
        j
    };
    #[cfg(unix)]
    {
        let (bs_src, bs_rst) = (dir.path().join("bs-src"), dir.path().join("bs-rst"));
        std::fs::create_dir_all(&bs_src).unwrap();
        std::fs::write(bs_src.join(r"logs\file"), b"bs-only").unwrap();
        rvr("bs1", "", bs_src.to_str().unwrap(), &bs_rst);
        assert_eq!(
            std::fs::read(bs_rst.join(r"logs\file")).unwrap(),
            b"bs-only"
        );
        assert!(!bs_rst.join("logs/file").exists());
        for d in ["logs", "nested"] {
            std::fs::create_dir_all(src.join(d)).unwrap();
        }
        for (rel, body) in [
            (r"logs\file", &b"bs"[..]),
            ("logs/file", b"nested"),
            ("nested/café-데이터.txt", b"uni"),
        ] {
            std::fs::write(src.join(rel), body).unwrap();
        }
    }
    rvr("s1", "", ss, &rst);
    assert_eq!(
        std::fs::read(rst.join("data.txt")).unwrap(),
        b"chaos-backup-data"
    );
    #[cfg(unix)]
    {
        let check = |out: &Path, bs_want: &[u8]| {
            for (rel, want) in [
                (r"logs\file", bs_want),
                ("logs/file", b"nested"),
                ("nested/café-데이터.txt", b"uni"),
            ] {
                assert_eq!(std::fs::read(out.join(rel)).unwrap(), want, "{rel}");
            }
        };
        check(&rst, b"bs");
        std::fs::write(src.join(r"logs\file"), b"bs-v2").unwrap();
        let rst2 = dir.path().join("rst2");
        assert!(
            rvr("s2", " --base s1", ss, &rst2)["inherited_chunk_count"]
                .as_u64()
                .unwrap()
                > 0
        );
        check(&rst2, b"bs-v2");
        use std::os::unix::ffi::OsStrExt;
        let bad = src.join(std::ffi::OsStr::from_bytes(b"bad-\xff.txt"));
        if std::fs::write(&bad, b"x").is_ok() {
            let err = cli_err(&format!(
                "backup run --backup-dir {ks} --snapshot-id bad1 --input {ss}"
            ));
            assert!(err.contains("UTF-8") && !bkp.join("snapshots/bad1").exists());
            std::fs::remove_file(&bad).unwrap();
            assert_eq!(
                clij(
                    &format!("--output json backup verify --backup-dir {ks} s1"),
                    env
                )["valid"],
                true
            );
        }
    }
    let h = cli("--help", env);
    assert!(h.contains("gamja backup <run|verify|restore|schedule> ..."));
    assert!(h.contains("gamja storage-profile <list|get|set|delete|bind|bindings> ..."));
    assert!(cli_err("backup").contains("[--interval-secs <n>] [--keep-last <n>]"));
    let eng = pool::IncrementalBackupEngine::open(&bkp, 4096).unwrap();
    let dup = ["a", "a"].map(|k| Ok(pool::BackupObjectInput::from_bytes(1, k, 1, b"x".to_vec())));
    assert!(eng.create_backup("dup1", None, 1, dup).is_err());
    for (id, key) in [
        ("t1", "../escape.txt"),
        ("t2", "./data.txt"),
        ("t3", "a//b"),
    ] {
        let e = [Ok(pool::BackupObjectInput::from_bytes(
            1,
            key,
            1,
            b"x".to_vec(),
        ))];
        eng.create_backup(id, None, 1, e).unwrap();
        let err = cli_err(&format!(
            "backup restore --backup-dir {ks} --snapshot-id {id} --out {rs}"
        ));
        assert!(err.contains("unsafe path") && !dir.path().join("escape.txt").exists());
    }

    // `gamja ask` strictly over :8082 HTTPS mTLS (PeerRole::CliAdmin).
    let rt_json = r#"{"nested":[[1,2],[3]],"map":{"inner":{"k":"v"}},"empty_arr":[],"empty_map":{},"colon":"a:","hex":"0xFF","sci":"1e3","yes":"yes","no":"no","bools":[true,false,null,"true","false","null","~"],"keys":{"null":"n","1":"one","true":"t","yes":"y","0xFF":"h","1e3":"s","a:":"c"}}"#;
    let (ap_addr, ap_srv) = mock_mtls_http(
        5,
        ap_cert,
        ap_key,
        pki.ca_pem.clone(),
        move |req, body| {
            assert!(req.contains("POST /v1/autopilot/ask HTTP/1.1"), "{req}");
            let payload = if body.contains("yaml-roundtrip") {
                rt_json
            } else {
                r#"{"configured":true,"mode":"enabled","model_used":"google/gemini-2.5-flash","escalated_to_deep":false,"steps_taken":1,"answer":"Direct gamja-autopilot mTLS verified.","blocked_cards":[]}"#
            };
            ("application/json", payload.into())
        },
    );
    let ap_url = format!("https://{ap_addr}");
    assert_eq!(
        clij(
            &format!(
                "--output json ask direct --autopilot-url {ap_url} --pki-dir {}",
                pki_dir.display()
            ),
            env
        )["answer"],
        "Direct gamja-autopilot mTLS verified."
    );
    cli(&format!("context set lab --autopilot-url {ap_url}"), env);
    assert_eq!(clij("--output json ask ctx", env)["mode"], "enabled");
    let rt_expected = clij("--output json ask yaml-roundtrip", env);
    for fmt in ["yaml", "yml"] {
        let y = cli(&format!("--output {fmt} ask yaml-roundtrip"), env);
        assert_eq!(
            serde_yaml_ng::from_str::<Value>(&y).unwrap(),
            rt_expected,
            "{fmt}"
        );
    }
    ap_srv.join().unwrap();

    // `gamja events watch --sse` over HTTP SSE stream.
    let (sse_addr, sse_srv) = mock_http(1, |_, _| {
        (
            200,"text/event-stream",
            "id: 99\nevent: cloudevent\ndata: {\"specversion\":\"1.0\",\"id\":\"evt-99\",\"source\":\"ctrl\",\"type\":\"io.gamja.scrub.repaired\",\"time_ms\":1700000000123,\"subject\":\"s0\",\"severity\":\"warning\",\"data\":{\"repaired\":true}}\n\n".into(),
        )
    });
    let sse = clij(
        &format!(
            "--output json events watch --sse http://{sse_addr}/v1/events/stream --severity warning --once"
        ),
        env,
    );
    assert!(sse.as_array().unwrap().len() == 1 && sse[0]["id"] == "evt-99");
    sse_srv.join().unwrap();
}

#[test]
fn cli_branch_mount_rag_authz_shield_and_hook_pure_mtls_and_console_purge() {
    for (sub, need) in [
        (
            "branch",
            "gamja branch create|--strategy fail|prefer-branch|prefer-main|--include|--at|--addr|restore-point|rollback|promote",
        ),
        (
            "mount",
            "gamja mount create|--source <s3://bucket[/prefix]|oci://repo:tag>|--mode ro|cow|--controller|--agent",
        ),
        (
            "rag",
            "gamja rag create|--chunk-tokens 512|--overlap 64|--controller|--agent",
        ),
        (
            "shield",
            "gamja shield status|gamja shield policy|gamja shield quarantine|gamja shield worm-seal|gamja shield worm-restore|--controller",
        ),
    ] {
        let h = cli(&format!("{sub} --help"), None);
        assert!(need.split('|').all(|k| h.contains(k)), "{sub}: {h}");
        assert!(
            !h.contains("--image")
                && !h.contains("--config")
                && !h.contains("--console")
                && !h.contains("--cookie")
                && !h.contains("--csrf"),
            "offline and console flags must not be advertised for {sub}: {h}"
        );
    }

    // Domain commands reject both offline direct-disk flags and purged --console / --cookie flags.
    for rejected in [
        "branch create remote-exp --scope bucket:ml --json",
        "branch list --agent 127.0.0.1:7000",
        "branch list --image /tmp/does-not-exist.img",
        "branch list --config /tmp/does-not-exist.toml",
        "branch list --console http://127.0.0.1:8080",
        "mount list --image /tmp/does-not-exist.img",
        "mount list --console http://127.0.0.1:8080",
        "rag list --image /tmp/does-not-exist.img",
        "rag list --console http://127.0.0.1:8080",
        "shield status --image /tmp/does-not-exist.img",
        "shield status --console http://127.0.0.1:8080",
        "ask hello --console http://127.0.0.1:8080",
        "ask hello --autopilot-url http://127.0.0.1:8082",
        "context set bad --console http://127.0.0.1:8080",
        "backup run --backup-dir k --snapshot-id s2 --input i --nope",
        "backup restore --backup-dir k --snapshot-id s1 --timestamp-ms 1 --out r",
    ] {
        cli_err(rejected);
    }

    let dir = tempfile::tempdir().unwrap();
    let mut pki = TestPki::new("cli-mtls-e2e");
    let (agent_cert, agent_key) = pki.issue(PeerRole::Agent, "agent-1");
    let (ctrl_cert, ctrl_key) = pki.issue(PeerRole::Controller, "ctrl-1");
    let (cli_cert, cli_key) = pki.issue(PeerRole::CliAdmin, "cli-admin-1");
    let (console_cert, console_key) = pki.issue(PeerRole::Console, "console-1");
    let (s3_cert, s3_key) = pki.issue(PeerRole::GatewayS3, "s3-1");
    let pki_dir = dir.path().join("pki");
    write_pki_files_atomic(&pki_dir, &pki.ca_pem, &cli_cert, &cli_key).unwrap();
    let agent_pki_dir = dir.path().join("agent-pki");
    write_pki_files_atomic(&agent_pki_dir, &pki.ca_pem, &agent_cert, &agent_key).unwrap();

    // 1. Start a real :7000 mTLS gamja-agent supporting Projection, Auto-RAG, and PlatformTable.
    let logs = dir.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    let addrs = msa_e2e::reserve_loopback_addrs(2);
    let (agent_rpc, agent_metrics) = (addrs[0], addrs[1]);
    let img = dir.path().join("cli-remote.img");
    msa_e2e::run_bin_ok(
        msa_e2e::SiblingBin::Cli,
        &[
            "storage",
            "create-image",
            img.to_str().unwrap(),
            "134217728",
        ],
        &[],
    );
    let agent = msa_e2e::spawn_svc(
        msa_e2e::SiblingBin::Agent,
        "cli-remote-agent",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=cli-remote-agent-1\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={agent_rpc}\nGAMJA_METRICS_BIND={agent_metrics}\nGAMJA_TLS_DIR={}\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true",
            img.display(),
            agent_pki_dir.display(),
        ),
        agent_metrics,
        &logs,
    );
    let catalog = CatalogClient::with_tls(
        ClientConfig::mtls(agent_rpc),
        &pki.ca_pem,
        &s3_cert,
        &s3_key,
    )
    .unwrap();
    let peer_pool = DirectPeerPool::new_mtls(&pki.ca_pem, &console_cert, &console_key).unwrap();
    let platform_tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        peer_pool
            .table_client(agent_rpc, std::time::Duration::from_secs(10))
            .unwrap()
            .with_platform(),
    ));
    let owners = auth::authz::AuthzStore::new(platform_tables, Default::default()).unwrap();
    owners
        .upsert_namespace(
            &auth::authz::ActorAuthority::root(),
            serde_json::from_str(r#"{"namespace":"root"}"#).unwrap(),
        )
        .unwrap();
    let reservation = owners
        .reserve_bucket_owner("bucket-a", "root", None)
        .unwrap();
    let token = reservation.creation_token.unwrap();
    let req = Create {
        kind: Kind::Bucket,
        name: "bucket-a".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: Some(token.clone()),
    };
    let bucket_container = catalog.create(req).unwrap();
    owners
        .activate_bucket_owner(
            "bucket-a",
            reservation.generation,
            &bucket_container.bucket_instance_id(),
            &token,
        )
        .unwrap();
    let aflags = format!("--agent {agent_rpc} --tls-dir {}", pki_dir.display());

    // Mount (Projection) over :7000 mTLS
    assert_eq!(
        clij(
            &format!(
                "mount create --id remote-s3 --source s3://bucket-a --export /s3/remote {aflags} --json"
            ),
            None
        )["projection_id"],
        json!("remote-s3")
    );
    assert_eq!(
        clij(&format!("mount list {aflags} --json"), None).pointer("/projections/0/projection_id"),
        Some(&json!("remote-s3"))
    );
    assert_eq!(
        clij(&format!("mount delete remote-s3 {aflags} --json"), None)["deleted"],
        json!(true)
    );

    // OCI/S3 mount source contract rows over a recording :7000 mTLS mock.
    {
        use contracts::projection_rpc::{ProjectionRpcReq as PReq, ProjectionRpcResp as PResp};
        use contracts::unified_view::{ProjectionRef, ProjectionSource as Src};
        struct MockProj(Arc<Mutex<Vec<Src>>>);
        impl transport::ProjectionRpcHandler for MockProj {
            fn handle(&self, req: PReq) -> model::Result<PResp> {
                let PReq::Create(r) = req else {
                    panic!("unexpected {req:?}")
                };
                self.0.lock().push(r.spec.source.clone());
                let s = r.spec;
                Ok(PResp::Create(ProjectionRef {
                    projection_id: s.projection_id,
                    export_path: s.export_path,
                    source: s.source,
                    mode: s.mode,
                    rbac: s.rbac,
                    file_count: 0,
                    dir_count: 0,
                    total_bytes: 0,
                    copied_bytes: 0,
                    created_at_ms: 0,
                }))
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let ext = transport::ProjectionRpcExtension::new(Arc::new(MockProj(log.clone())));
        let svc = MultiplexServices::default().with_extension(&ext).unwrap();
        let addr = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let mock = start_multiplex_tls(addr, svc, &agent_cert, &agent_key, &pki.ca_pem).unwrap();
        let mf = format!("--agent {} --tls-dir {}", mock.address(), pki_dir.display());
        let zero = TcpListener::bind("127.0.0.1:0").unwrap();
        zero.set_nonblocking(true).unwrap();
        let zf = format!(
            "--agent {} --tls-dir {}",
            zero.local_addr().unwrap(),
            pki_dir.display()
        );
        let bad = "registry.example:5000/team/image|team/image|registry.example:5000/team/image:|team/image:|registry.example:5000/team/image@|team/image@|registry.example:5000/:v1|registry.example:5000/@sha256:abcd|team/:v1|:v1|registry.example:5000/team@sha256:abcd/image|registry.example:5000/team@sha256:abcd/image:v1|registry.example:5000/team:v1/image|registry.example:5000/team:v1/image:v2|registry.example:5000/team/image:v1@sha256:abcd|team/image:v1@sha256:abcd|registry.example:5000/team/image@sha256:abcd@sha256:efgh|team/image@sha256:abcd@sha256:efgh";
        for b in bad.split('|') {
            let e = cli_err(&format!(
                "mount create --id bad --source oci://{b} --export /bad {zf} --json"
            ));
            assert!(
                e.contains("invalid argument:") && (e.contains("oci://") || e.contains("OCI")),
                "{b}: {e}"
            );
        }
        assert!(zero.accept().unwrap_err().kind() == std::io::ErrorKind::WouldBlock);
        let oci = |r: &str, f: &str| Src::OciRepositoryTag {
            repository: r.into(),
            reference: f.into(),
        };
        let ok = [
            (
                "oci://registry.example:5000/team/sub/image:v1",
                oci("registry.example:5000/team/sub/image", "v1"),
            ),
            (
                "oci://registry.example:5000/team/sub/image@sha256:abcd",
                oci("registry.example:5000/team/sub/image", "sha256:abcd"),
            ),
            ("oci://team/sub/image:v1", oci("team/sub/image", "v1")),
            (
                "oci://team/sub/image@sha256:abcd",
                oci("team/sub/image", "sha256:abcd"),
            ),
            (
                "s3://bucket-a/sub/prefix",
                Src::S3Bucket {
                    bucket: "bucket-a".into(),
                    prefix: "sub/prefix".into(),
                },
            ),
        ];
        for (src, _) in &ok {
            clij(
                &format!("mount create --id ok --source {src} --export /ok {mf} --json"),
                None,
            );
        }
        assert_eq!(
            *log.lock(),
            ok.into_iter().map(|(_, s)| s).collect::<Vec<_>>()
        );
    }

    // Auto-RAG over :7000 mTLS
    assert_eq!(
        clij(
            &format!(
                "rag create --id remote-rag --bucket bucket-a --table tbl_rag --prefix kb/ {aflags} --json"
            ),
            None
        )
        .pointer("/policy/policy_id"),
        Some(&json!("remote-rag"))
    );
    assert_eq!(
        clij(&format!("rag list {aflags} --json"), None).pointer("/policies/0/policy/policy_id"),
        Some(&json!("remote-rag"))
    );
    let rag_status = clij(&format!("rag status remote-rag {aflags} --json"), None);
    assert_eq!(
        rag_status.pointer("/policy/policy_id"),
        Some(&json!("remote-rag"))
    );
    assert_eq!(rag_status.pointer("/stats/indexed_chunks"), Some(&json!(0)));
    assert_eq!(
        clij(&format!("rag delete remote-rag {aflags} --json"), None)["deleted"],
        json!(true)
    );
    // Typed Auto-RAG CLI contract rows over a recording mTLS mock.
    {
        use contracts::auto_rag::rpc::{AutoRagRpcReq as Req, AutoRagRpcResp as Resp};
        fn j<T: serde::de::DeserializeOwned>(v: Value) -> T {
            serde_json::from_value(v).unwrap()
        }
        struct MockRag(Arc<Mutex<Vec<Req>>>, Arc<Mutex<u8>>);
        impl transport::AutoRagRpcHandler for MockRag {
            fn handle(&self, req: Req) -> model::Result<Resp> {
                self.0.lock().push(req.clone());
                let m = *self.1.lock();
                if m == 2 {
                    return Ok(Resp::Drained(0));
                }
                let pol = |id: &str, b: &str| {
                    j::<contracts::auto_rag::CreateAutoRagPolicyReq>(
                        json!({"policy_id":id,"source_bucket":b,"target_table":"tbl"}),
                    )
                    .into_policy(1)
                    .unwrap()
                };
                let bs = |b: String, en: bool| {
                    Resp::BucketAutoIndexStatus(j(
                        json!({"bucket":b,"policy_id":"bucket.a","enabled":en,"target_table":"tbl","max_object_bytes":0,"state":"ready","indexed":0,"pending":0,"failed":0,"generation":1,"provider_fingerprint":""}),
                    ))
                };
                Ok(match req {
                    Req::UpsertPolicy(_)
                    | Req::DeletePolicy { .. }
                    | Req::DeleteBucketAutoIndex { .. } => Resp::Unit,
                    Req::ListPolicies => {
                        Resp::Policies(vec![pol("p1", "bucket-a"), pol("p2", "bucket-b")])
                    }
                    Req::GetStatus { .. } if m == 1 => Resp::Status(None),
                    Req::GetStatus { policy_id } => Resp::Status(Some(j(
                        json!({"policy":pol(&policy_id,"bucket-a"),"stats":{"policy_id":policy_id,"indexed_objects":0,"indexed_chunks":0,"skipped_unchanged_chunks":0,"deleted_objects":0,"failed_events":0,"dlq_count":0,"last_sync_ms":0,"last_error":null}}),
                    ))),
                    Req::PutBucketAutoIndex(r) => bs(r.bucket, r.enabled),
                    Req::GetBucketAutoIndex { bucket } => bs(bucket, true),
                    Req::ReconcileBucketAutoIndex { bucket } => Resp::ReconcileBucketAutoIndex(j(
                        json!({"bucket":bucket,"policy_id":"bucket.a","generation":0,"enqueued_missing_or_stale":0,"deleted_orphans":0,"reconciled_at_ms":0}),
                    )),
                    r => panic!("unexpected {r:?}"),
                })
            }
        }
        let (log, mode) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(0u8)));
        let ext = transport::AutoRagRpcExtension::new(Arc::new(MockRag(log.clone(), mode.clone())));
        let svc = MultiplexServices::default().with_extension(&ext).unwrap();
        let addr = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let mock = start_multiplex_tls(addr, svc, &agent_cert, &agent_key, &pki.ca_pem).unwrap();
        let mf = format!("--agent {} --tls-dir {}", mock.address(), pki_dir.display());
        let ok = |c: &str| clij(&format!("{c} {mf} --json"), None);
        assert!(
            cli(
                &format!("--output table rag bucket status bucket-a {mf}"),
                None
            )
            .contains("FIELD")
        );
        for row in "--output table rag --json bucket --json status bucket-a|/bucket|bucket-a;rag list --bucket bucket-a|/policies/0/policy/policy_id|p1;rag status --id p1|/policy/policy_id|p1;rag delete --id p1|/deleted|true;rag bucket enable bucket-a --table tbl --provider-id off --include-prefix docs/ --include-suffix .md --max-object-bytes 4096 --no-bm25|/enabled|true;rag bucket disable bucket-a|/enabled|false;rag bucket reconcile bucket-a|/bucket|bucket-a;rag bucket delete --bucket bucket-a|/deleted|true".split(';') {
            let mut it = row.split('|');
            let (c, ptr, want) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            assert_eq!(ok(c).pointer(ptr), Some(&serde_json::from_str::<Value>(want).unwrap_or_else(|_| json!(want))), "{c}");
        }
        let g = log.lock();
        assert_eq!(g.len(), 10);
        assert!(
            matches!(&g[6], Req::PutBucketAutoIndex(r) if r.enabled && r.provider_id.as_deref() == Some("off") && r.sparse_bm25 == Some(false) && r.include_prefixes.as_deref() == Some(&["docs/".into()][..]) && r.include_suffixes.as_deref() == Some(&[".md".into()][..]) && r.max_object_bytes == Some(4096))
        );
        assert!(
            matches!(&g[7], Req::PutBucketAutoIndex(r) if !r.enabled && r.target_table.is_none() && r.provider_id.is_none() && r.include_prefixes.is_none())
        );
        drop(g);
        *mode.lock() = 1;
        assert_eq!(
            ok("rag create --id p3 --bucket bucket-a --table tbl")["policy"]["policy_id"],
            json!("p3")
        );
        assert_eq!(ok("rag list")["policies"].as_array().unwrap().len(), 2);
        cli_err(&format!("rag status p1 {mf}"));
        *mode.lock() = 2;
        for b in "status p1|delete p1|list|create --id p1 --bucket bucket-a --table tbl|bucket enable bucket-a|bucket disable bucket-a|bucket status bucket-a|bucket reconcile bucket-a|bucket delete bucket-a".split('|') { cli_err(&format!("rag {b} {mf}")); }
        for b in "status|delete|bucket|bucket status|bucket enable|list --bucket|status bad/id|bucket status BAD_BKT|provider get bad/id|provider create --spec not-json|create --id p --bucket b|status p1|provider list|create --id p --bucket b --table tbl --provider-id off".split('|') { cli_err(&format!("rag {b}")); }
        let envs = [
            ("GAMJA_CONSOLE_URL", "http://127.0.0.1:8080"),
            ("GAMJA_CONSOLE_SESSION", "s"),
            ("GAMJA_CONSOLE_CSRF", "c"),
        ];
        assert!(
            !Command::new(env!("CARGO_BIN_EXE_gamja"))
                .args(["rag", "provider", "list"])
                .envs(envs)
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    // Authz apply & explain over :7000 mTLS PlatformTableClient (AuthzStore + Authorizer)
    let manifest_path = dir.path().join("authz.yaml");
    std::fs::write(
        &manifest_path,
        r#"
namespaces:
  - namespace: app
policies:
  - namespace: app
    name: ro
    policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action: "s3:GetObject"
          Resource: "arn:aws:s3:::app/*"
roles:
  - namespace: app
    name: runner
    trust_policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal: "*"
          Action: "sts:AssumeRoleWithWebIdentity"
    attached_policies:
      - ro
"#,
    )
    .unwrap();
    let applied = clij(
        &format!(
            "authz apply -f {} --validate {aflags}",
            manifest_path.display()
        ),
        None,
    );
    assert_eq!(applied["namespaces_applied"], json!(1));
    assert_eq!(applied["policies_applied"], json!(1));
    assert_eq!(applied["roles_applied"], json!(1));
    let explained_allow = clij(
        &format!(
            "authz explain --role arn:gamja:iam::app:role/runner --action s3:GetObject --resource arn:aws:s3:::app/k {aflags}"
        ),
        None,
    );
    assert_eq!(explained_allow["decision"], json!("allow"));
    let explained_deny = clij(
        &format!(
            "authz explain --role arn:gamja:iam::app:role/runner --action s3:PutObject --resource arn:aws:s3:::app/k {aflags}"
        ),
        None,
    );
    assert_ne!(explained_deny["decision"], json!("allow"));

    drop(agent);

    // 2. Shield, Hook & StorageProfile test strictly over Controller :7443 mTLS.
    use std::sync::atomic::{AtomicU16, Ordering::SeqCst};
    let prof = r#"{"profile_id":"cold1","revision":1,"disk_class":"hdd","required_tags":{},"strict_tier":true,"tier_role":"cold","protection":{"kind":"replicated","factor":1,"write_quorum":1},"rf1_risk_ack":{"acknowledged":true,"accepted_by":"ops","accepted_at_ms":1},"min_distinct_nodes":null,"updated_at_ms":1}"#;
    let lock_json = r#"{"lock_id":"lock-1","scope":"bucket:ml","snapshot_id":"snap-1","base_generation":4,"principal_id":"user:mallory","reason":"seal","retain_until_ms":1700086400000,"sealed_at_ms":1700000000000,"sealed_by":"gamja-cli"}"#;
    let (seen, code, writes) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicU16::new(200)),
        Arc::new(Mutex::new(Vec::<(String, Value)>::new())),
    );
    let (seen_h, code_h, w_h) = (Arc::clone(&seen), Arc::clone(&code), Arc::clone(&writes));
    let handler: Arc<transport::ControllerHandler> = Arc::new(move |req| {
        let (seen_h, code_h, w_h) = (Arc::clone(&seen_h), Arc::clone(&code_h), Arc::clone(&w_h));
        Box::pin(async move {
            let body = String::from_utf8_lossy(&req.body).into_owned();
            if let Some(op) = req.path.strip_prefix("/v1/ctrl/ops/shield/") {
                seen_h.lock().push((op.to_owned(), body.clone()));
            }
            let (st, reply) = match req.path.as_str() {
                "/v1/ctrl/ops/shield/status" => (200, format!(r#"{{"policy_revision":37,"policy":{{"enabled":true,"compression_ratio_floor":0.96,"min_burst_ops":32,"min_burst_bytes":1048576,"window_secs":30,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":["svc:backup"],"exempt_buckets":["cold-archive"]}},"active_worm_locks":[{lock_json}],"quarantined_principals":[],"suspected_alerts_total":2}}"#)),
                "/v1/ctrl/ops/shield/policy" => {
                    let st = code_h.swap(200, SeqCst);
                    let u: contracts::security_shield::ShieldPolicyUpdate = serde_json::from_str(&body).unwrap();
                    assert_eq!(u.expected_policy_revision, 37);
                    (st, if st == 200 { json!({"policy_revision": 39, "policy": u.policy}) } else { json!({"error": st}) }.to_string())
                }
                "/v1/ctrl/ops/shield/quarantine" => (200, r#"{"principal_id":"user:mallory","reason":"remote","incident_id":"inc-1","quarantined_at_ms":1700000000000,"quarantined_by":"gamja-cli"}"#.into()),
                "/v1/ctrl/ops/shield/unquarantine" => (200, r#"{"unquarantined":true,"principal":{"principal_id":"user:mallory","reason":"remote","incident_id":"inc-1","quarantined_at_ms":1700000000000,"quarantined_by":"gamja-cli"}}"#.into()),
                "/v1/ctrl/ops/shield/worm/seal" => (200, lock_json.into()),
                "/v1/ctrl/ops/shield/worm/restore" => (200, format!(r#"{{"restored":true,"lock":{lock_json},"target_scope":"bucket:ml","target_generation":4,"restored_at_ms":1700000000001}}"#)),
                "/v1/ctrl/ops/telemetry" => (code_h.swap(200, SeqCst), TELEMETRY.into()),
                "/v1/ctrl/hooks/test" => (200, r#"{"delivery_id":"del-1","hook_id":"hook-1","event_id":"evt-test","event_type":"io.gamja.hook.test","status":"delivered","attempt":1,"http_status":200,"error":null,"updated_at_ms":1700000000000}"#.into()),
                "/v1/ctrl/ops/ilm/upsert" => {
                    w_h.lock().push((req.path.clone(), serde_json::from_str(&body).unwrap()));
                    (200, body)
                }
                p if p.starts_with("/v1/ctrl/ops/storage-profiles/") => {
                    if p.ends_with("/upsert") {
                        w_h.lock().push((req.path.clone(), serde_json::from_str(&body).unwrap()));
                    }
                    (200, if p.ends_with("/list") { format!("[{prof}]") } else { prof.into() })
                }
                // The rest of what `diag` probes; it records each failure and carries on.
                "/v1/ctrl/ops/preflight" | "/v1/ctrl/ops/doctor" | "/v1/ctrl/cluster/snapshot"
                | "/v1/ctrl/erasure-status" | "/v1/ctrl/hooks/list" | "/v1/ctrl/events/outbox"
                | "/v1/ctrl/ops/quotas/list" | "/v1/ctrl/ops/ilm/list" => (404, String::new()),
                other => panic!("unexpected controller mTLS request: {other}"),
            };
            transport::ControllerHttpResponse::json(st, reply.into_bytes())
        })
    });
    let ctrl_srv = transport::start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        &ctrl_cert,
        &ctrl_key,
        &pki.ca_pem,
    )
    .unwrap();
    let cflags = format!(
        "--controller https://{} --pki-dir {}",
        ctrl_srv.address(),
        pki_dir.display()
    );
    let take_ops = |want: &[&str]| -> Vec<String> {
        let got = std::mem::take(&mut *seen.lock());
        assert_eq!(
            got.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            want
        );
        got.into_iter().map(|(_, b)| b).collect()
    };
    for bad in [
        "unknown",
        "status --bad",
        "policy --enabled bogus",
        "policy --min-ops nope",
        "worm-seal",
        "worm-restore",
        "quarantine user:a --principal user:b --reason r",
        "quarantine --principal user:a user:b --reason r",
        "quarantine --principal user:a --principal user:b --reason r",
        "unquarantine user:a --principal user:b",
        "unquarantine --principal user:a user:b",
        "unquarantine --principal user:a --principal user:a",
        "worm-restore lock-a --lock-id lock-b",
        "worm-restore --lock-id lock-a lock-b",
        "worm-restore --lock-id lock-a --lock-id lock-a",
    ] {
        cli_err(&format!("shield {bad} {cflags}"));
    }
    for flag in ["--remove-exempt-principal", "--remove-exempt-bucket"] {
        for blank in ["", "   "] {
            let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
                .args(["shield", "policy", flag, blank])
                .args(cflags.split_whitespace())
                .output()
                .unwrap();
            assert!(!out.status.success(), "expected failure: {flag} {blank:?}");
            assert!(String::from_utf8_lossy(&out.stderr).contains(flag));
        }
    }
    assert!(
        !Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["shield", "status", "--json"])
            .env("GAMJA_CONSOLE", "http://127.0.0.1:8080")
            .output()
            .unwrap()
            .status
            .success()
    );
    take_ops(&[]);
    assert_eq!(
        clij(&format!("shield status {cflags} --json"), None)["suspected_alerts_total"],
        json!(2)
    );
    let st_tbl = cli(&format!("shield status {cflags}"), None);
    assert!(st_tbl.starts_with("FIELD                      VALUE\n-------------------------  "));
    assert!(st_tbl.contains("\n\n[active_worm_locks]\nLOCK_ID  SCOPE      SNAPSHOT_ID  GEN  PRINCIPAL\n-------  ---------  -----------  ---  ------------\nlock-1   bucket:ml  snap-1       4    user:mallory\n"));
    assert!(!st_tbl.contains("[quarantined_principals]"));
    let pol_tbl = cli(&format!("shield policy {cflags} --output table"), None);
    assert!(pol_tbl.contains(
        "exempt_principals          svc:backup\nexempt_buckets             cold-archive\n"
    ));
    take_ops(&["status", "status", "status"]);
    assert_eq!(
        clij(&format!("shield policy {cflags} --json"), None)["exempt_principals"],
        json!(["svc:backup"])
    );
    take_ops(&["status"]);
    assert!(
        cli_err(&format!("shield policy --ratio-floor 2.0 {cflags}"))
            .contains("compression_ratio_floor")
    );
    take_ops(&["status"]);
    let patched = clij(
        &format!(
            "shield policy --remove-exempt-principal svc:etl --add-exempt-principal svc:etl --add-exempt-principal svc:ops --exempt-principals svc:backup,svc:etl --add-exempt-bucket staging-tmp --enabled false --auto-worm false --auto-quarantine false {cflags} --json"
        ),
        None,
    );
    assert_eq!(
        [
            "exempt_principals",
            "exempt_buckets",
            "enabled",
            "auto_worm_freeze",
            "auto_quarantine_principal"
        ]
        .map(|k| &patched[k]),
        [
            &json!(["svc:backup", "svc:ops"]),
            &json!(["cold-archive", "staging-tmp"]),
            &json!(false),
            &json!(false),
            &json!(false)
        ]
    );
    take_ops(&["status", "policy"]);
    let cleared = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["shield", "policy", "--exempt-principals", "", "--json"])
        .args(cflags.split_whitespace())
        .output()
        .unwrap();
    assert!(cleared.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&cleared.stdout).unwrap()["exempt_principals"],
        json!([])
    );
    take_ops(&["status", "policy"]);
    for st in [403u16, 409u16] {
        code.store(st, SeqCst);
        cli_err(&format!("shield policy --enabled false {cflags}"));
        take_ops(&["status", "policy"]);
    }
    let chk = |c: &str, k: &str, w: Value, op: &str| {
        assert_eq!(clij(&format!("shield {c} {cflags} --json"), None)[k], w);
        take_ops(&[op]).pop().unwrap()
    };
    chk(
        "worm-list",
        "active_worm_locks",
        json!([serde_json::from_str::<Value>(lock_json).unwrap()]),
        "status",
    );
    for q in [
        "quarantine --principal user:mallory --reason remote",
        "quarantine user:mallory --reason remote",
    ] {
        let qb: Value =
            serde_json::from_str(&chk(q, "principal_id", json!("user:mallory"), "quarantine"))
                .unwrap();
        assert_eq!(
            (&qb["principal_id"], &qb["reason"]),
            (&json!("user:mallory"), &json!("remote"))
        );
    }
    for u in [
        "unquarantine user:mallory",
        "unquarantine --principal user:mallory",
    ] {
        let ub = chk(u, "unquarantined", json!(true), "unquarantine");
        assert_eq!(
            serde_json::from_str::<Value>(&ub).unwrap(),
            json!({"principal_id":"user:mallory"})
        );
    }
    chk(
        "worm-seal --lock-id lock-1 --scope bucket:ml --snapshot-id snap-1 --generation 4 --retain-secs 86400 --reason seal",
        "lock_id",
        json!("lock-1"),
        "worm/seal",
    );
    for r in [
        "worm-restore lock-1 --scope bucket:ml --generation 4 --reason recover",
        "worm-restore --lock-id lock-1 --scope bucket:ml --generation 4 --reason recover",
    ] {
        let rb = chk(r, "restored", json!(true), "worm/restore");
        assert_eq!(
            serde_json::from_str::<Value>(&rb).unwrap(),
            json!({"lock_id":"lock-1","target_scope":"bucket:ml","target_generation":4,"reason":"recover"})
        );
    }
    assert_eq!(
        clij(&format!("--output json hook test hook-1 {cflags}"), None)["status"],
        json!("delivered")
    );
    let rf = "set cold1 --class hdd --tier cold --protection rf1 --ack-rf1-risk";
    assert!(cli_err(&format!("storage-profile {rf} {cflags}")).contains("--accepted-by"));
    let sp = |a: &str| clij(&format!("--output json storage-profile {a} {cflags}"), None);
    let (lp, gp) = (sp("list"), sp("get cold1"));
    let vp = sp(&format!("{rf} --accepted-by ops"));
    assert!(lp[0]["rf1_warning"].is_string() && lp[0] == gp && gp == vp);
    assert_eq!(vp["durability_at_ack_node_losses"], 0);
    let w = writes.lock().pop().unwrap();
    assert_eq!(w.0, "/v1/ctrl/ops/storage-profiles/upsert");
    assert_eq!(
        (
            &w.1["expected_revision"],
            &w.1["profile"]["rf1_risk_ack"]["accepted_by"]
        ),
        (&json!(0), &json!("ops"))
    );
    let (ilm_f, prof_f) = (dir.path().join("ilm.json"), dir.path().join("prof.json"));
    let (ip, pp) = (ilm_f.display().to_string(), prof_f.display().to_string());
    let (r1, r2) = ("r1:a/:cold=30@cold1@2", "r2:b/:expire=7");
    let ilm_doc = r#"{"policy_id":"old","dataset":"file-ds","rules":[{"id":"f1","prefix":"p/","action":{"action":"expire","after_days":3},"enabled":true}],"updated_at_ms":9}"#;
    std::fs::write(&ilm_f, ilm_doc).unwrap();
    let mut exp_prof: Value = serde_json::from_str(prof).unwrap();
    exp_prof["revision"] = json!(8);
    std::fs::write(&prof_f, exp_prof.to_string()).unwrap();
    let dead = format!(
        "--controller https://127.0.0.1:1 --pki-dir {}",
        pki_dir.display()
    );
    for (tpl, want) in [
        (
            "ilm set p --file {I} --rule r1:a/:cold=30@cold1@2",
            "--rule",
        ),
        ("ilm set p --dataset logs", "--file"),
        ("storage-profile set cold1 --file {P} --tier hot", "--tier"),
        (
            "storage-profile set cold1 --file {P} --ack-rf1-risk",
            "--ack-rf1-risk",
        ),
        (
            "storage-profile set cold1 --file {P} --accepted-by ops",
            "--accepted-by",
        ),
        ("storage-profile set cold1 --expected-revision 2", "--file"),
        (
            "storage-profile set cold1 --class hdd --tier cold --protection rf1 --ack-rf1-risk",
            "--accepted-by",
        ),
        (
            "storage-profile set cold1 --class hdd --tier cold --protection rf1 --accepted-by ops",
            "--ack-rf1-risk",
        ),
        (
            "storage-profile set cold1 --class hdd --tier cold --protection rf1",
            "rf1_risk_ack",
        ),
    ] {
        let cmd = tpl.replace("{I}", &ip).replace("{P}", &pp);
        for f in [&cflags, &dead] {
            let e = cli_err(&format!("{cmd} {f}"));
            assert!(e.contains(want), "{cmd} ({f}): {e}");
        }
    }
    assert!(writes.lock().is_empty());
    let ilm = |a: &str| clij(&format!("--output json ilm {a} {cflags}"), None);
    ilm(&format!("set p1 --file {ip} --dataset ds-ovr"));
    ilm(&format!("set p2 --dataset logs --rule {r1} --rule {r2}"));
    sp(&format!("set p-file --file {pp} --expected-revision 7"));
    let got = std::mem::take(&mut *writes.lock());
    exp_prof["profile_id"] = json!("p-file");
    exp_prof
        .as_object_mut()
        .unwrap()
        .remove("min_distinct_nodes");
    let ilm_u = "/v1/ctrl/ops/ilm/upsert";
    let sp_u = "/v1/ctrl/ops/storage-profiles/upsert";
    assert_eq!(
        got.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        [ilm_u, ilm_u, sp_u]
    );
    assert_eq!(
        got[0].1,
        json!({"policy_id":"p1","dataset":"ds-ovr","rules":[{"id":"f1","prefix":"p/","action":{"action":"expire","after_days":3},"enabled":true}],"updated_at_ms":9})
    );
    assert_eq!(
        (&got[1].1["policy_id"], &got[1].1["dataset"]),
        (&json!("p2"), &json!("logs"))
    );
    assert_eq!(
        got[1].1["rules"],
        json!([{"id":"r1","prefix":"a/","action":{"action":"transition_cold","after_days":30,"target_profile_id":"cold1","target_profile_revision":2},"enabled":true},{"id":"r2","prefix":"b/","action":{"action":"expire","after_days":7},"enabled":true}])
    );
    assert_eq!(got[2].1, json!({"expected_revision":7,"profile":exp_prof}));

    // Heartbeat rates are unmeasured: label zeros, keep non-zero values and machine stdout.
    let top = |flags: &str, fmt: &str| {
        let line = format!("top {flags} --output {fmt} {cflags}");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gamja"));
        let out = cmd.args(line.split_whitespace()).output().unwrap();
        let text = |b| String::from_utf8(b).unwrap();
        (text(out.stdout), text(out.stderr))
    };
    let sent: contracts::ops::ClusterTelemetrySummary = serde_json::from_str(TELEMETRY).unwrap();
    let sent = serde_json::to_value(sent).unwrap();
    for (flags, polls) in [("--once", 1), ("--iterations 2 --interval-ms 100", 2)] {
        let (table, err) = top(flags, "table");
        let count = |words| table.matches(words).count();
        assert_eq!(
            (count("not measured"), count(UNMEASURED)),
            (4 * polls, polls)
        );
        assert!(table.contains(" 512\n") && table.contains(" 7 ") && err.is_empty());
        for (fmt, one) in [
            ("json", format!("{sent:#}\n")),
            ("yaml", serde_yaml_ng::to_string(&sent).unwrap()),
        ] {
            let (out, err) = top(flags, fmt);
            assert_eq!(
                (out, err.matches(UNMEASURED).count()),
                (one.repeat(polls), 1)
            );
        }
    }
    for (status, noted) in [(200, true), (409, false)] {
        code.store(status, SeqCst);
        cli(
            &format!("diag --state-dir {ip}.d --out {ip}.zst {cflags}"),
            None,
        );
        let tar = zstd::decode_all(std::fs::File::open(format!("{ip}.zst")).unwrap()).unwrap();
        assert_eq!(String::from_utf8_lossy(&tar).contains(UNMEASURED), noted);
    }
    ctrl_srv.shutdown().unwrap();
}

#[test]
fn branch_cli_signs_stack_lifecycle_without_an_admin_peer() {
    for legacy_args in [
        ["branch", "list", "--scope", "s3:ml"].as_slice(),
        ["branch", "list", "--agent", "http://127.0.0.1:1"].as_slice(),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(legacy_args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "legacy branch flag must be rejected: {legacy_args:?}"
        );
    }
    use contracts::branch_stack::{
        BranchRequest as B, MemberService, MemberSpec, StackRef, StackState,
    };
    let stack = StackRef {
        stack_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
        name: "remote-exp".into(),
        account: "demo".into(),
        region: "us-east-1".into(),
        arn: "arn:gamja:branch:us-east-1:demo:stack/remote-exp".into(),
        as_of_ms: 123,
        state: StackState::Ready,
        step: 1,
        members: vec![contracts::branch_stack::StackMember {
            service: MemberService::S3,
            resource: "ml".into(),
            shard_id: 0,
            resource_id: "id".into(),
            branch_id: contracts::branch::BranchId::parse("remote-exp-s3").unwrap(),
            base_timestamp_ms: 123,
            base_generation: 4,
        }],
        created_at_ms: 123,
        updated_at_ms: 124,
        owner_principal: "alice".into(),
        owner: Some(
            contracts::branch::BranchOwner::parse("v1 https://issuer.test demo sub alice").unwrap(),
        ),
        error: None,
    };
    let mut step = 0;
    let (addr, server) = mock_http(8, move |raw, body| {
        assert!(raw.starts_with("POST /branch/v1/"));
        assert!(raw.contains("/us-east-1/branch/aws4_request"));
        assert!(!raw.contains("CliAdmin"));
        let op: B = serde_json::from_str(body).unwrap();
        let response = match (step, op) {
            (0, B::CreateBranch(r)) => {
                assert_eq!(r.name, stack.name);
                assert_eq!(r.members, [MemberSpec::new(MemberService::S3, "ml")]);
                json!(stack)
            }
            (1, B::ListBranches(_)) => json!({"items":[stack],"next_cursor":null}),
            (2, B::GetBranch(name)) => {
                assert_eq!(name, stack.name);
                json!(stack)
            }
            (3, B::MergeBranch(scope, r)) => {
                assert_eq!(
                    scope,
                    contracts::branch_stack::StackScope::from_stack(&stack)
                );
                assert_eq!(r.strategy, contracts::branch::MergeStrategy::FailOnConflict);
                assert_eq!(r.merge_id, stack.stack_id);
                json!(stack)
            }
            (4, B::RollbackBranch { .. }) => json!({"safety_stack":"before-rollback"}),
            (5, B::GetBranch(_)) => json!(stack),
            (6, B::PromoteBranch(_)) => {
                json!(contracts::branch_stack::StackBranchError::MergeConflict {
                    service: MemberService::S3,
                    resource: "private-message".into(),
                    keys: vec![contracts::branch::DiffKey::S3 {
                        bucket: "ml".into(),
                        key: "photo\n.jpg".into(),
                        version_id: None
                    }]
                })
            }
            (7, B::DeleteBranch(req)) => {
                assert_eq!(
                    req,
                    contracts::branch_stack::DeleteStackReq::by_name(&stack.name)
                );
                Value::Null
            }
            _ => panic!("unexpected branch operation at {step}"),
        };
        step += 1;
        (
            if step == 7 { 409 } else { 200 },
            "application/json",
            response.to_string(),
        )
    });
    for args in [
        "create remote-exp --include s3:ml",
        "list",
        "merge remote-exp --strategy fail",
        "rollback s3:ml --to yesterday",
        "promote remote-exp",
        "delete remote-exp",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .env("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123456789")
            .env("AWS_SECRET_ACCESS_KEY", "example-only-secret-value")
            .env("AWS_REGION", "us-east-1")
            .args(["--output", "json", "branch"])
            .args(args.split_whitespace())
            .args(["--addr", &format!("http://{addr}")])
            .output()
            .unwrap();
        if args.starts_with("promote") {
            assert!(!out.status.success());
            let msg = String::from_utf8_lossy(&out.stderr);
            assert!(
                msg.contains("photo\\n.jpg") && !msg.contains("private-message"),
                "{msg}"
            );
            continue;
        }
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if args.starts_with("rollback") {
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stdout).unwrap()["safety_stack"],
                "before-rollback"
            );
        } else if !args.starts_with("delete") {
            let value: Value = serde_json::from_slice(&out.stdout).unwrap();
            let row = if args == "list" { &value[0] } else { &value };
            assert_eq!(row["name"], "remote-exp");
        }
    }
    server.join().unwrap();
}

#[test]
fn cli_cert_list_and_revoke_commands_round_trip_over_controller_mtls() {
    use contracts::controller::{
        IssuedCertListReply, IssuedCertListRequest, IssuedCertSummary, RevokeCertReply,
        RevokeCertRequest, RevokeCertStatus,
    };
    use transport::{
        ControllerHandler, ControllerHttpRequest, ControllerHttpResponse, start_controller_tls,
    };

    let dir = tempfile::tempdir().unwrap();
    let mut pki = TestPki::new("cli-cert-cmd-test");
    let ca_pin = pki::cert_pem_sha256_pin(&pki.ca_pem).unwrap();
    let (srv_cert, srv_key) = pki.issue(PeerRole::Controller, "ctrl-1");
    let (cli_cert, cli_key) = pki.issue(PeerRole::CliAdmin, "ops-cli-1");
    let pki_dir = dir.path().join("cli-pki");
    write_pki_files_atomic(&pki_dir, &pki.ca_pem, &cli_cert, &cli_key).unwrap();

    let revoked = Arc::new(Mutex::new(false));
    let seen_revoke = Arc::new(Mutex::new(None::<(RevokeCertRequest, Option<String>)>));
    let rev_flag = Arc::clone(&revoked);
    let seen_flag = Arc::clone(&seen_revoke);
    let fp = [0x42u8; 16];
    let pk_hash = [0x99u8; 32];

    let handler: Arc<ControllerHandler> = Arc::new(move |req: ControllerHttpRequest| {
        let rev_flag = Arc::clone(&rev_flag);
        let seen_flag = Arc::clone(&seen_flag);
        Box::pin(async move {
            let peer = req.peer_principal().expect("mTLS peer required");
            assert_eq!(peer.role, PeerRole::CliAdmin);
            match req.path.as_str() {
                "/v1/ctrl/certs/list" => {
                    let parsed: IssuedCertListRequest =
                        serde_json::from_slice(&req.body).unwrap_or_default();
                    assert_eq!(parsed.node_id.as_deref(), Some("agent-disp-1"));
                    let reply = IssuedCertListReply {
                        issuer_ca_sha256_pin: ca_pin,
                        certs: vec![IssuedCertSummary {
                            issuer_ca_sha256_pin: ca_pin,
                            serial: 7,
                            fingerprint: fp,
                            role: PeerRole::Agent,
                            node_id: "agent-disp-1".into(),
                            dns_names: vec!["localhost".into()],
                            ip_addrs: vec!["127.0.0.1".into()],
                            issued_at_ms: 1_700_000_000_000,
                            expires_at_ms: 1_702_592_000_000,
                            revoked: *rev_flag.lock(),
                            pubkey_sha256: pk_hash,
                        }],
                        has_more: false,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/certs/revoke" => {
                    let mut val: Value = serde_json::from_slice(&req.body).unwrap();
                    let rid = val
                        .as_object_mut()
                        .unwrap()
                        .remove("request_id")
                        .and_then(|v| v.as_str().map(str::to_owned));
                    let parsed: RevokeCertRequest = serde_json::from_value(val).unwrap();
                    *seen_flag.lock() = Some((parsed.clone(), rid));
                    let mut guard = rev_flag.lock();
                    let (status, audit_seq, audit_hash) = if *guard {
                        (RevokeCertStatus::AlreadyRevoked, None, None)
                    } else {
                        *guard = true;
                        (RevokeCertStatus::Revoked, Some(12), Some([0xab; 32]))
                    };
                    let reply = RevokeCertReply {
                        status,
                        cert: IssuedCertSummary {
                            issuer_ca_sha256_pin: parsed.issuer_ca_sha256_pin,
                            serial: parsed.serial,
                            fingerprint: parsed.fingerprint,
                            role: parsed.role,
                            node_id: parsed.node_id,
                            dns_names: vec!["localhost".into()],
                            ip_addrs: vec!["127.0.0.1".into()],
                            issued_at_ms: 1_700_000_000_000,
                            expires_at_ms: 1_702_592_000_000,
                            revoked: true,
                            pubkey_sha256: pk_hash,
                        },
                        audit_seq,
                        audit_hash,
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                other => panic!("unexpected path {other}"),
            }
        })
    });

    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        &srv_cert,
        &srv_key,
        &pki.ca_pem,
    )
    .unwrap();
    let ctrl_url = format!("https://{}", srv.address());

    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(args)
            .env("GAMJA_CONTROLLER", &ctrl_url)
            .env("GAMJA_PKI_DIR", &pki_dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "gamja {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let listed = run_cli(&["cert", "list", "--node-id", "agent-disp-1"]);
    let issuer_pin = listed["issuer_ca_sha256_pin"].as_str().unwrap().to_owned();
    let cert_fp = listed["certs"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(listed["certs"][0]["serial"], 7);
    assert_eq!(listed["certs"][0]["revoked"], false);

    let first = run_cli(&[
        "cert",
        "revoke",
        "--serial",
        "7",
        "--issuer-pin",
        &issuer_pin,
        "--role",
        "agent",
        "--node-id",
        "agent-disp-1",
        "--fingerprint",
        &cert_fp,
        "--reason",
        "retired disposable cert",
        "--request-id",
        "cli-rev-req-7",
    ]);
    assert_eq!(first["status"], "revoked");
    assert_eq!(first["cert"]["revoked"], true);
    assert_eq!(first["audit_seq"], 12);

    let (seen_req, seen_rid) = seen_revoke.lock().clone().unwrap();
    assert_eq!(seen_req.serial, 7);
    assert_eq!(seen_req.issuer_ca_sha256_pin, ca_pin);
    assert_eq!(seen_req.fingerprint, fp);
    assert_eq!(seen_req.reason.as_deref(), Some("retired disposable cert"));
    assert_eq!(seen_rid.as_deref(), Some("cli-rev-req-7"));

    let second = run_cli(&[
        "cert",
        "revoke",
        "--serial",
        "7",
        "--issuer-pin",
        &issuer_pin,
        "--role",
        "agent",
        "--node-id",
        "agent-disp-1",
        "--fingerprint",
        &cert_fp,
    ]);
    assert_eq!(second["status"], "already_revoked");

    let listed_after = run_cli(&["cert", "list", "--node-id", "agent-disp-1"]);
    assert_eq!(listed_after["certs"][0]["revoked"], true);

    srv.shutdown().unwrap();
}

#[test]
fn kvstore_cli_contract_and_loopback_recorder() {
    let run = |args: &[&str], envs: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_gamja"));
        for k in "GAMJA_KVSTORE_API_URL GAMJA_KVSTORE_TOKEN GAMJA_TOKEN".split(' ') {
            c.env_remove(k);
        }
        for kv in envs.split(';').filter_map(|p| p.split_once('=')) {
            c.env(kv.0, kv.1);
        }
        c.args(args).output().unwrap()
    };
    let s = |b: Vec<u8>| String::from_utf8(b).unwrap();
    let top = s(run(&["--help"], "").stdout);
    assert!(top.contains("--tls <true|false>") && top.contains("--token <tok>"));
    assert!(!top.contains("RESP uses"));
    for h in ["-h", "--help", "help"] {
        let o = s(run(&["kvstore", h], "").stdout);
        assert!(o.starts_with("Usage:\n  gamja kvstore create") && o.contains("RESP uses"));
    }
    let zero = TcpListener::bind("127.0.0.1:0").unwrap();
    zero.set_nonblocking(true).unwrap();
    let z = format!("http://{}", zero.local_addr().unwrap());
    let bad = "\nbogus\ncreate\ncreate c1 --addr\ncreate c1 --tls yes\ncreate c1 --tag noeq\n\
        create c1 --bad\ncreate c1 c2\nlist --limit x\nlist --limit 1 --limit 2\n\
        list --next-token a --next-token b\nlist extra\nget\nget a/b\ndelete a..b";
    for ln in bad.lines() {
        let mut a = vec!["kvstore"];
        a.extend(ln.split_whitespace());
        if !ln.ends_with("--addr") {
            a.extend(["--addr", &z]);
        }
        assert!(!run(&a, "").status.success(), "{ln}");
    }
    assert!(zero.accept().unwrap_err().kind() == std::io::ErrorKind::WouldBlock);
    drop(zero);
    assert!(
        !run(&["kvstore", "get", "c1", "--addr", &z], "")
            .status
            .success()
    );
    let rows = [
        "create --tag b=1 --engine kvstore --tls true --token r c1 --tag a=2 --tag b=3 --engine valkey --tls 1 --addr @///|||POST /v1/kvstore/clusters|{\"cluster_id\":\"c1\",\"engine\":\"valkey\",\"tags\":{\"a\":\"2\",\"b\":\"3\"},\"tls_enabled\":true}",
        "create c2 --tls 0|GAMJA_KVSTORE_API_URL=@;GAMJA_KVSTORE_TOKEN=bearer e;GAMJA_TOKEN=f||POST /v1/kvstore/clusters|{\"cluster_id\":\"c2\",\"tls_enabled\":false}",
        "create c3 --addr @|GAMJA_TOKEN=f||POST /v1/kvstore/clusters|{\"cluster_id\":\"c3\"}",
        "list --limit 10 --addr @|GAMJA_KVSTORE_TOKEN=e||GET /v1/kvstore/clusters?limit=10&next_token=a%2Bb%2Fc%3Dd%20e|",
        "get c1 --addr @|||GET /v1/kvstore/clusters/c1|",
        "delete c1 --addr @||not found|DELETE /v1/kvstore/clusters/c1|",
        "get c1 --addr @||http 500|GET /v1/kvstore/clusters/c1|",
    ];
    let mut step = 0usize;
    let (addr, srv) = mock_http(7, move |raw, body| {
        let p: Vec<_> = rows[step].split('|').collect();
        let auth = raw
            .lines()
            .find(|l| l.len() > 14 && l[..14].eq_ignore_ascii_case("authorization:"))
            .map(|l| l[14..].trim());
        let want = [Some("Bearer r"), Some("bearer e"), Some("Bearer f")];
        let line = raw.lines().next().unwrap().trim_end_matches(" HTTP/1.1");
        assert_eq!(
            (line, auth == want.get(step).copied().flatten(), body),
            (p[3], true, p[4])
        );
        step += 1;
        let err = r#"{"error":{"message":"m"}}"#.into();
        let (st, ct, b) = match step {
            6 => (404, "application/json", err),
            7 => (500, "text/plain", "boom".into()),
            _ => (200, "application/json", r#"{"ok":true}"#.into()),
        };
        (st, ct, b)
    });
    let u = format!("http://{addr}");
    for (i, row) in rows.iter().enumerate() {
        let p: Vec<_> = row.split('|').collect();
        let (args, envs) = (p[0].replace('@', &u), p[1].replace('@', &u));
        let mut a = vec!["kvstore"];
        a.extend(args.split_whitespace());
        if i == 3 {
            a.extend(["--next-token", "a+b/c=d e", "--token", "   "]);
        }
        let o = run(&a, &envs);
        assert_eq!(o.status.success(), p[2].is_empty(), "{args}");
        if p[2].is_empty() {
            assert_eq!(s(o.stdout).trim(), "{\n  \"ok\": true\n}");
        } else {
            assert!(s(o.stderr).to_ascii_lowercase().contains(p[2]));
        }
    }
    srv.join().unwrap();
}
