//! Local & cluster preflight, doctor diagnostics, secret redaction,
//! and pure-Rust 512-byte POSIX USTAR `.tar.zst` diagnostic bundle builder.

mod bundle;

use crate::{
    ArgCursor,
    output::{OutputFormat, print_output},
    remote::ConnectionFlags,
};
use bundle::build_diag_bundle;
use contracts::ops::{
    DoctorCheckItem, DoctorCheckStatus, DoctorReport, PreflightReport, ZeroKnobLimits,
    compute_zero_knob_limits,
};
use model::{Error, Result};
use serde::Serialize;
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Debug, Serialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub cpu_cores: usize,
    pub total_ram_bytes: u64,
    pub cgroup_ram_limit_bytes: Option<u64>,
    pub nvme_disks: usize,
    pub nofile_soft: Option<u64>,
    pub nofile_hard: Option<u64>,
}

pub fn run_preflight(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let state_dir = parse_state_dir_flag(args)?;
    let report = build_preflight_report(conn, state_dir.as_deref())?;
    print_output(format, &report)
}

pub fn run_doctor(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let state_dir = parse_state_dir_flag(args)?;
    let report = build_doctor_report(conn, state_dir.as_deref())?;
    print_output(format, &report)
}

pub fn run_diag(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (mut out_path, mut state_dir, mut config_path, mut ring_path) = (None, None, None, None);
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        let (slot, missing) = match flag {
            "--out" | "-o" => (&mut out_path, "--out requires <bundle.tar.zst>"),
            "--state-dir" => (&mut state_dir, "--state-dir requires a path"),
            "--config" => (&mut config_path, "--config requires a file path"),
            "--telemetry-ring" => (&mut ring_path, "--telemetry-ring requires a path"),
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: gamja diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>] [--telemetry-ring <dir-or-file>]".into(),
                ));
            }
        };
        *slot = Some(Path::new(cursor.next_os(missing)?));
    }
    let out_path = out_path.ok_or(Error::InvalidArgument(
        "usage: gamja diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>]".into(),
    ))?;

    let summary = build_diag_bundle(conn, out_path, state_dir, config_path, ring_path)?;
    print_output(format, &summary)
}

fn parse_state_dir_flag(args: &[OsString]) -> Result<Option<PathBuf>> {
    match args {
        [] => Ok(None),
        [flag, dir] if flag == "--state-dir" => Ok(Some(PathBuf::from(dir))),
        _ => Err(Error::InvalidArgument(
            "expected optional [--state-dir <dir>]".into(),
        )),
    }
}

pub fn collect_host_info() -> (HostInfo, ZeroKnobLimits) {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let mem = model::sys_mem::detect();
    let total_ram_bytes = mem
        .host_total_bytes
        .filter(|&bytes| bytes > 0)
        .unwrap_or(8 * 1024 * 1024 * 1024);
    let cgroup_ram_limit_bytes = mem.cgroup_limit_bytes;
    let nvme_disks = detect_nvme_disks();
    let (nofile_soft, nofile_hard) = detect_nofile_limits();
    let limits = compute_zero_knob_limits(
        total_ram_bytes,
        cpu_cores,
        nvme_disks,
        cgroup_ram_limit_bytes,
    );
    let info = HostInfo {
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
        hostname: detect_hostname(),
        cpu_cores,
        total_ram_bytes,
        cgroup_ram_limit_bytes,
        nvme_disks,
        nofile_soft,
        nofile_hard,
    };
    (info, limits)
}

pub(super) fn build_preflight_report(
    conn: &ConnectionFlags,
    state_dir: Option<&Path>,
) -> Result<PreflightReport> {
    let now_ms = now_ms();
    let (host, limits) = collect_host_info();
    let mut checks = local_checks(&host, &limits, state_dir);

    if conn.has_controller() {
        match conn.connect_controller().and_then(|c| c.preflight_report()) {
            Ok(remote) => {
                for item in remote.checks {
                    checks.push(item);
                }
            }
            Err(err) => {
                checks.push(DoctorCheckItem {
                    id: "controller_preflight".into(),
                    category: "controller".into(),
                    status: DoctorCheckStatus::Fail,
                    summary: format!("controller preflight RPC failed: {err}"),
                    remediation: Some("Verify controller seeds and mTLS PKI directory".into()),
                });
            }
        }
    }

    let ready = !checks.iter().any(|c| c.status == DoctorCheckStatus::Fail);
    Ok(PreflightReport {
        generated_at_ms: now_ms,
        ready,
        checks,
        limits: Some(limits),
    })
}

pub(super) fn build_doctor_report(
    conn: &ConnectionFlags,
    state_dir: Option<&Path>,
) -> Result<DoctorReport> {
    let now_ms = now_ms();
    let (host, limits) = collect_host_info();
    let mut checks = local_checks(&host, &limits, state_dir);

    if conn.has_controller() {
        match conn.connect_controller().and_then(|c| c.doctor_report()) {
            Ok(remote) => checks.extend(remote.checks),
            Err(err) => checks.push(DoctorCheckItem {
                id: "controller_doctor".into(),
                category: "controller".into(),
                status: DoctorCheckStatus::Fail,
                summary: format!("controller doctor RPC failed: {err}"),
                remediation: Some("Verify controller leader reachability and PKI certs".into()),
            }),
        }
    } else if conn.has_agent() {
        match conn.connect_agent().and_then(|a| {
            use contracts::agent::AgentAdmin;
            a.status()
        }) {
            Ok(status) => checks.push(DoctorCheckItem {
                id: "agent_connectivity".into(),
                category: "agent".into(),
                status: DoctorCheckStatus::Pass,
                summary: format!(
                    "agent {} reachable (state={:?})",
                    status.node_id, status.node_state
                ),
                remediation: None,
            }),
            Err(err) => checks.push(DoctorCheckItem {
                id: "agent_connectivity".into(),
                category: "agent".into(),
                status: DoctorCheckStatus::Fail,
                summary: format!("agent RPC failed: {err}"),
                remediation: Some("Verify GAMJA_AGENT address and TLS/token".into()),
            }),
        }
    }

    Ok(DoctorReport::from_checks(now_ms, checks))
}

fn local_checks(
    host: &HostInfo,
    limits: &ZeroKnobLimits,
    state_dir: Option<&Path>,
) -> Vec<DoctorCheckItem> {
    let mut checks = Vec::new();
    let nofile_item = match host.nofile_soft {
        Some(soft) if soft >= limits.max_open_files => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Pass,
            summary: format!(
                "RLIMIT_NOFILE={soft} >= recommended {}",
                limits.max_open_files
            ),
            remediation: None,
        },
        Some(soft) if soft >= 1024 => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Warn,
            summary: format!(
                "RLIMIT_NOFILE={soft} is below zero-knob target {}",
                limits.max_open_files
            ),
            remediation: Some(format!("Raise ulimit -n to >= {}", limits.max_open_files)),
        },
        Some(soft) => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Fail,
            summary: format!("RLIMIT_NOFILE={soft} is critically low (<1024)"),
            remediation: Some("Increase LimitNOFILE in systemd or container runtime".into()),
        },
        None => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Warn,
            summary: "unable to determine RLIMIT_NOFILE".into(),
            remediation: None,
        },
    };
    checks.push(nofile_item);

    let ram_status = if limits.effective_ram_bytes >= 512 * 1024 * 1024 {
        DoctorCheckStatus::Pass
    } else if limits.effective_ram_bytes > 0 {
        DoctorCheckStatus::Warn
    } else {
        DoctorCheckStatus::Fail
    };
    checks.push(DoctorCheckItem {
        id: "local_memory_cgroup".into(),
        category: "resources".into(),
        status: ram_status,
        summary: format!(
            "effective_ram={} MiB (cgroup={:?}), page_cache={} MiB, write_buf={} MiB",
            limits.effective_ram_bytes / (1024 * 1024),
            host.cgroup_ram_limit_bytes.map(|b| b / (1024 * 1024)),
            limits.page_cache_bytes / (1024 * 1024),
            limits.write_buffer_bytes / (1024 * 1024),
        ),
        remediation: None,
    });

    let check_dir = state_dir.map(PathBuf::from).unwrap_or_else(env::temp_dir);
    let writable = fs::create_dir_all(&check_dir).is_ok() && {
        let probe = check_dir.join(format!(".gamja-preflight-{}", std::process::id()));
        let ok = File::create(&probe).is_ok();
        let _ = fs::remove_file(&probe);
        ok
    };
    checks.push(DoctorCheckItem {
        id: "local_disk_writable".into(),
        category: "storage".into(),
        status: if writable {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: format!(
            "directory {} writable={writable}, nvme_disks={}",
            check_dir.display(),
            host.nvme_disks
        ),
        remediation: if writable {
            None
        } else {
            Some("Check directory permissions and mount state".into())
        },
    });

    checks.push(DoctorCheckItem {
        id: "zero_knob_compute".into(),
        category: "tuning".into(),
        status: DoctorCheckStatus::Pass,
        summary: format!(
            "cores={}, workers={}, io_queues={}, scrub_iops_limit={}",
            host.cpu_cores, limits.worker_threads, limits.io_queues, limits.scrub_iops_limit
        ),
        remediation: None,
    });
    checks
}

#[cfg(target_os = "linux")]
const MAX_PROC_SYS_BYTES: usize = 64 * 1024;

fn detect_nvme_disks() -> usize {
    #[cfg(target_os = "linux")]
    if let Ok(rd) = fs::read_dir("/sys/block") {
        let count = rd
            .flatten()
            .filter(|e| {
                let n = e.file_name();
                let s = n.to_string_lossy();
                s.starts_with("nvme") || e.path().join("device").exists()
            })
            .count();
        if count > 0 {
            return count;
        }
    }
    1
}

fn detect_nofile_limits() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    if let Ok(raw) = model::fs::read_text(Path::new("/proc/self/limits"), MAX_PROC_SYS_BYTES) {
        for line in raw.lines() {
            if line.starts_with("Max open files") {
                let nums: Vec<u64> = line
                    .split_whitespace()
                    .filter_map(|w| w.parse::<u64>().ok())
                    .collect();
                if nums.len() >= 2 {
                    return (Some(nums[0]), Some(nums[1]));
                }
            }
        }
    }
    if let Ok(out) = Command::new("sh").args(["-c", "ulimit -n"]).output()
        && out.status.success()
        && let Ok(soft) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
    {
        return (Some(soft), Some(soft));
    }
    (None, None)
}

fn detect_hostname() -> String {
    env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

pub(super) use model::time::now_ms;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        net::Ipv4Addr,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        },
    };
    #[test]
    fn run_diag_flag_contract() {
        let (c, fmt) = (ConnectionFlags::default(), OutputFormat::Json);
        let e = |a: &[OsString]| run_diag(&c, a, fmt).unwrap_err().to_string();
        let u = "invalid argument: usage: gamja diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>]";
        let unk = format!("{u} [--telemetry-ring <dir-or-file>]");
        assert_eq!((e(&[]), e(&["--x".into()])), (u.into(), unk.clone()));
        assert_eq!(e(&["--state-dir".into(), "--out".into()]), u);
        assert_eq!(e(&["--out".into(), "a".into(), "-o=b".into()]), unk);
        for (f, m) in [
            ("--out", "--out requires <bundle.tar.zst>"),
            ("-o", "--out requires <bundle.tar.zst>"),
            ("--state-dir", "--state-dir requires a path"),
            ("--config", "--config requires a file path"),
            ("--telemetry-ring", "--telemetry-ring requires a path"),
        ] {
            assert_eq!(e(&[f.into()]), format!("invalid argument: {m}"));
        }
        let d = env::temp_dir().join(format!("gd-{}", std::process::id()));
        let (a, b) = (d.join("a"), d.join("b"));
        let args = ["--out".into(), (&a).into(), "-o".into(), (&b).into()];
        assert!(run_diag(&c, &args, fmt).is_ok() && b.exists() && !a.exists());

        let cluster = |c: &ConnectionFlags| -> serde_json::Value {
            run_diag(c, &args, fmt).unwrap();
            let tar = zstd::decode_all(File::open(&b).unwrap()).unwrap();
            let name = b"gamja-diag/cluster-diag.json";
            let at = tar.windows(name.len()).position(|w| w == name).unwrap() + 512;
            let mut entry = serde_json::Deserializer::from_slice(&tar[at..]).into_iter();
            entry.next().unwrap().unwrap()
        };
        let mut conn = ConnectionFlags {
            controller_seeds: vec!["127.0.0.1:1".into()],
            pki_dir: Some(d.join("sentinel")),
            ..Default::default()
        };
        let down = json!({
            "mode": "controller_connect_failed", "errors": {"connection": "invalid_argument"}
        });
        assert_eq!(cluster(&conn), down);
        let now = pki::now_secs();
        let (ca, signer) = pki::CaAuthority::generate("diag", now).unwrap();
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec()).unwrap();
        let spec = pki::LeafCertSpec {
            serial: 1,
            role: pki::PeerRole::Controller,
            node_id: "diag",
            dns_names: &[],
            ip_addrs: &[Ipv4Addr::LOCALHOST.into()],
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        };
        let cert = signer.sign_leaf(&spec).unwrap().cert_pem;
        let (ca, cert, key) = (
            ca.cert_pem.as_bytes(),
            cert.as_bytes(),
            kp.key_pem.as_bytes(),
        );
        transport::bootstrap::write_pki_files_atomic(&d.join("pki"), ca, cert, key).unwrap();
        let (hits, broken) = (Arc::new(AtomicUsize::new(0)), AtomicBool::new(true));
        let seen = hits.clone();
        let handler: Arc<transport::ControllerHandler> = Arc::new(move |req| {
            seen.fetch_add(1, SeqCst);
            let hex = "1".repeat(64);
            let (st, body) = match req.path.as_str() {
                "/v1/ctrl/hooks/list" if broken.swap(false, SeqCst) => {
                    (409, json!({"code": "conflict", "message": "sentinel"}).to_string())
                }
                "/v1/ctrl/cluster/snapshot" => (200, json!({
                    "cluster_id": "c", "revision": 1, "term": 1, "committed_order": 1,
                    "applied_order": 1, "leader_id": hex[..32], "leader_addr": "", "quorum_size": 1,
                    "ca_sha256_pin": hex, "active_join_tokens": 0, "issued_certs_count": 0,
                    "audit_head_seq": 0, "audit_head_hash": hex, "captured_at_ms": 1,
                }).to_string()),
                "/v1/ctrl/ops/telemetry" => (200, json!({
                    "captured_at_ms": 1, "total_nodes": 0, "healthy_nodes": 0, "degraded_nodes": 0,
                    "total_capacity_bytes": 0, "used_capacity_bytes": 0, "total_iops": 0,
                    "total_bandwidth_bps": 0, "p99_latency_us": 0,
                }).to_string()),
                "/v1/ctrl/erasure-status" => (200, json!({
                    "healthy_nodes": 1, "policy": "auto", "active_policy_id": "p", "resolution":
                    {"tier1_replicas": 1, "single_node_disk_ec": false, "next_upgrade_hint": ""},
                }).to_string()),
                _ => (200, "[]".into()),
            };
            Box::pin(async move { transport::ControllerHttpResponse::json(st, body.into_bytes()) })
        });
        let server = transport::start_controller_tls(
            transport::ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into()),
            transport::MultiplexServices::default().with_controller_api(handler),
            cert,
            key,
            ca,
        )
        .unwrap();
        (conn.controller_seeds, conn.pki_dir) =
            (vec![server.address().to_string()], Some(d.join("pki")));
        let mixed = cluster(&conn);
        assert_eq!(
            (&mixed["errors"], &mixed["hooks"], &mixed["quotas"]),
            (&json!({"hooks": "conflict"}), &json!(null), &json!([]))
        );
        assert!(!mixed.to_string().contains("sentinel"), "{mixed}");
        assert!(cluster(&conn).get("errors").is_none());
        // Per bundle: seven probes plus preflight and doctor, so no retry and no extra call.
        assert_eq!(hits.load(SeqCst), 18);
        let _ = fs::remove_dir_all(d);
    }
}
