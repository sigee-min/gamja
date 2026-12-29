#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/asymmetric_replication.rs"]
mod asymmetric_replication;
#[path = "integration/auto_rag_multishard.rs"]
mod auto_rag_multishard;
#[path = "integration/branch_typed_merge.rs"]
mod branch_typed_merge;
#[path = "integration/device_evacuation.rs"]
mod device_evacuation;
#[path = "integration/k4_harness.rs"]
mod k4_harness;
use gamja_agent::test_support::outbox_fixture;
pub use gamja_agent::test_support::replicated_pair;
use replicated_pair::{bind_ephemeral_listeners, gid, rid, sign_leaf, test_pki};
#[path = "integration/platform_tables.rs"]
mod platform_tables;
#[path = "integration/profile_publication.rs"]
mod profile_publication;
#[path = "integration/quota_enforcement.rs"]
mod quota_enforcement;
#[path = "integration/runtime_features.rs"]
mod runtime_features;
#[path = "integration/s3_event_outbox.rs"]
mod s3_event_outbox;
#[path = "integration/shared_approval.rs"]
mod shared_approval;
#[path = "integration/slab_acquisition.rs"]
mod slab_acquisition;
#[path = "integration/storage_topology.rs"]
mod storage_topology;
#[path = "integration/table_cdc.rs"]
mod table_cdc;
#[path = "integration/table_decision.rs"]
mod table_decision;
#[path = "integration/wave16a_multishard.rs"]
mod wave16a_multishard;

use contracts::{
    ObjectService,
    agent::{AgentAdmin, DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcRequest},
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{
        FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesReadIoPort, FilesWriteIoPort,
    },
    rdb::scram::ScramVerifier,
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey, platform_specs::s3_multipart_spec,
    },
};
use gamja_agent::{AgentConfig, AgentNode};
use model::{DatasetId, Error, ObjectCondition, Result};
use pki::{CaAuthority, PeerRole, now_secs};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeMap,
    env::VarError,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentClient, CatalogClient, ClientConfig, ObjectClient, bootstrap::write_pki_files_atomic,
};

pub(crate) fn j<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}
pub(crate) fn base_cfg(image: &Path, metrics: bool) -> AgentConfig {
    let mut c: AgentConfig = toml::from_str(&format!(
        "node_id=\"test-agent-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=1000\nmax_blocking_workers=2\ndrain_timeout_seconds=15\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=false\nshares_enabled=false\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        image.to_str().unwrap(),
        test_pki().tls_dir_str(),
    ))
    .unwrap();
    c.network.metrics_bind = metrics.then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    c
}

pub(crate) fn env_cfg(pairs: &[(&str, &str)]) -> Result<AgentConfig> {
    AgentConfig::from_env_with(|k| {
        pairs
            .iter()
            .find(|(ek, _)| *ek == k)
            .map(|(_, v)| (*v).into())
    })
}

#[test]
fn storage_iops_config_contract() {
    let err =
        toml::from_str::<AgentConfig>("devices=[]\n[storage]\nrebuild_iops_cap=123").unwrap_err();
    assert!(err.message().contains("unknown field `rebuild_iops_cap`"));

    let load = |key, value| {
        env_cfg(&[
            ("GAMJA_DEVICES", "/tmp/dev0.img"),
            ("GAMJA_TLS_DIR", "/tmp/pki"),
            (key, value),
        ])
    };
    let storage = toml::to_string(&gamja_agent::config::StorageSettings::default()).unwrap();
    assert!(!storage.contains("rebuild_iops_cap"));
    for value in ["123", "invalid"] {
        let cfg = load("GAMJA_REBUILD_IOPS_CAP", value).unwrap();
        assert_eq!(toml::to_string(&cfg.storage).unwrap(), storage);
    }
    let scrub = load("GAMJA_SCRUB_IOPS_CAP", "444").unwrap();
    assert_eq!(scrub.storage.scrub_iops_cap, Some(444));
    assert!(load("GAMJA_SCRUB_IOPS_CAP", "0").is_err());
    assert!(load("GAMJA_SCRUB_IOPS_CAP", "invalid").is_err());
    let bound = env_cfg(&[
        ("GAMJA_DEVICES", "/tmp/dev0.img"),
        ("GAMJA_TLS_DIR", "/tmp/pki"),
        ("GAMJA_MEDIA_CLASS", "NVMe"),
        ("GAMJA_TIER_ROLE", "Hot"),
        ("GAMJA_GC_INTERVAL_SECS", "0"),
        ("GAMJA_BLOCK_SHARD", "7"),
        ("GAMJA_NFS_DATASET", "42"),
        ("GAMJA_NFS_ROOT_TENANT", "catalog-tenant"),
        ("GAMJA_NFS_ROOT_MODE", "0o750"),
        ("GAMJA_NFS_CREATE", "false"),
    ])
    .unwrap();
    assert_eq!(
        (
            bound.storage.media_class,
            bound.storage.tier_role,
            bound.gc.interval_secs,
            bound.block.unwrap().shard,
            bound.nfs_root.map(|n| (n.dataset, n.root_mode, n.create))
        ),
        (
            MediaClass::Nvme,
            Some(TierRole::Hot),
            0,
            7,
            Some((42, Some(0o750), false))
        )
    );
    for (k, v, msg) in [
        ("GAMJA_MEDIA_CLASS", "tape", "invalid GAMJA_MEDIA_CLASS"),
        ("GAMJA_TIER_ROLE", "warm", "invalid GAMJA_TIER_ROLE"),
    ] {
        assert!(load(k, v).unwrap_err().to_string().contains(msg));
    }
    let base = "devices=[\"/tmp/dev0.img\"]\ntls_dir=\"/tmp/pki\"\n";
    let root = format!(
        "{base}[nfs_root]\ntenant=\"catalog-tenant\"\ndataset=42\ncreate=false\nread_only=true\nroot_mode=493\nroot_uid=1000\nroot_gid=1001\n"
    );
    let nfs = |toml: &str, k: &str, v: &str| {
        let mut c: AgentConfig = toml::from_str(toml).unwrap();
        c.apply_env_with(|ek| (ek == k).then(|| v.into()))?;
        c.validate()?;
        Ok::<_, Error>(c.nfs_root.map(|n| {
            (
                n.dataset,
                n.create,
                n.read_only,
                n.root_mode,
                n.root_uid,
                n.root_gid,
            )
        }))
    };
    let (r, orig) = (
        root.as_str(),
        (42, false, true, Some(0o755), Some(1000), Some(1001)),
    );
    let fresh = |ds| Some((ds, true, false, None, None, None));
    for (t, k, v, exp) in [
        (
            r,
            "GAMJA_NFS_ROOT_MODE",
            "0o750",
            Some((42, false, true, Some(0o750), Some(1000), Some(1001))),
        ),
        (
            r,
            "GAMJA_NFS_ROOT_UID",
            "2000",
            Some((42, false, true, Some(0o755), Some(2000), Some(1001))),
        ),
        (
            r,
            "GAMJA_NFS_ROOT_GID",
            "2001",
            Some((42, false, true, Some(0o755), Some(1000), Some(2001))),
        ),
        (
            r,
            "GAMJA_NFS_READ_ONLY",
            "false",
            Some((42, false, false, Some(0o755), Some(1000), Some(1001))),
        ),
        (r, "GAMJA_NFS_DATASET", "42", Some(orig)),
        (base, "GAMJA_NFS_ROOT_MODE", "0o750", None),
    ] {
        assert_eq!(nfs(t, k, v).unwrap(), exp, "{k}={v}");
    }
    let env_only = env_cfg(&[
        ("GAMJA_DEVICES", "/tmp/dev0.img"),
        ("GAMJA_TLS_DIR", "/tmp/pki"),
        ("GAMJA_NFS_DATASET", "42"),
        ("GAMJA_NFS_ROOT_TENANT", "catalog-tenant"),
    ])
    .unwrap();
    assert_eq!(
        env_only.nfs_root.map(|n| (
            n.dataset,
            n.create,
            n.read_only,
            n.root_mode,
            n.root_uid,
            n.root_gid
        )),
        fresh(42)
    );
    for (t, k, v) in [
        (r, "GAMJA_NFS_DATASET", "99"),
        (base, "GAMJA_NFS_DATASET", "42"),
        (r, "GAMJA_NFS_ROOT_TENANT", ""),
        (r, "GAMJA_NFS_ROOT_MODE", "0o999"),
        (r, "GAMJA_NFS_ROOT_MODE", "0o10000"),
        (r, "GAMJA_NFS_ROOT_UID", "bad"),
        (r, "GAMJA_NFS_ROOT_GID", "-1"),
        (r, "GAMJA_NFS_READ_ONLY", "maybe"),
        (base, "GAMJA_NFS_ROOT_MODE", "0o999"),
        (base, "GAMJA_NFS_CREATE", "maybe"),
    ] {
        assert!(nfs(t, k, v).is_err(), "{k}={v}");
    }
}

pub(crate) fn make_target(i: u8, rmod: u8) -> ReplicaTarget {
    let rk = format!("rack-{}", if rmod == 0 { i } else { (i - 1) % rmod });
    ReplicaTarget {
        replica: rid(i),
        pool: format!("{i:032x}"),
        node: format!("node-{i:02}"),
        zone: None,
        rack: Some(rk),
        backing_devices: vec![format!("nvme-{i:02}")],
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::default(),
        tier_role: TierRole::default(),
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
        disk_id: None,
        disk_class: None,
        inventory_generation: 0,
    }
}

pub(crate) fn http_get(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map(|(_, b)| b.into())
            .unwrap_or_default(),
    ))
}

fn parse_ready_rpc_addr(stderr: &str) -> Option<SocketAddr> {
    stderr.lines().find_map(|line| {
        if !line.contains(" gamja-agent ready ") {
            return None;
        }
        line.split_whitespace().find_map(|tok| {
            tok.strip_prefix("rpc=")
                .map(|v| v.trim_matches('"'))
                .and_then(|v| v.parse::<SocketAddr>().ok())
        })
    })
}

pub(crate) struct ProcessGuard {
    child: Child,
    stderr_path: PathBuf,
}
impl ProcessGuard {
    pub(crate) fn spawn(cfg: &Path) -> Self {
        Self::spawn_with(cfg, None)
    }
    fn spawn_with(cfg: &Path, setting: Option<(&str, &OsStr)>) -> Self {
        let stderr_path = cfg.with_extension("stderr.log");
        let stderr_file = File::create(&stderr_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_gamja-agent"))
            .args(["serve"])
            .arg(cfg)
            .env("GAMJA_METRICS_BIND", "off")
            .env("GAMJA_LOG_FORMAT", "text")
            .env("GAMJA_LOG_LEVEL", "info")
            .envs(setting)
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap();
        Self { child, stderr_path }
    }
    pub(crate) fn kill_and_wait(&mut self) {
        self.child.kill().unwrap();
        assert!(!self.child.wait().unwrap().success());
    }
    pub(crate) fn terminate_and_wait(&mut self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.child.id().to_string()])
                .output()
                .unwrap()
                .status
                .success()
        );
        let st = self.child.wait().unwrap();
        assert!(st.success(), "SIGTERM ({st}): {}", self.drain_stderr());
    }
    pub(crate) fn drain_stderr(&mut self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
    fn wait_listener(&mut self) -> SocketAddr {
        self.wait_address(None)
    }
    pub(crate) fn wait_ready_ephemeral(&mut self, tls: (&[u8], &[u8], &[u8])) -> SocketAddr {
        self.wait_address(Some(tls))
    }
    fn wait_address(&mut self, tls: Option<(&[u8], &[u8], &[u8])>) -> SocketAddr {
        let dl = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                panic!("agent exited ({st}):\n{}", self.drain_stderr());
            }
            if let Some(addr) = parse_ready_rpc_addr(&self.drain_stderr()) {
                let Some((ca, c, k)) = tls else { return addr };
                let cli = AgentClient::with_tls(ClientConfig::mtls(addr), ca, c, k);
                if cli.is_ok_and(|c| c.status().is_ok()) {
                    return addr;
                }
            }
            assert!(
                Instant::now() < dl,
                "agent not ready (ephemeral):\n{}",
                self.drain_stderr()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = (self.child.kill(), self.child.wait());
        if thread::panicking() {
            let s = self.drain_stderr();
            if !s.is_empty() {
                eprintln!("agent stderr:\n{s}");
            }
        }
    }
}

#[test]
fn extension_override_contract() -> Result<()> {
    use gamja_agent::runtime::{rdb::rdb_config, sqs::sqs_config};
    use model::env::{RDB_IDLE_TX_TIMEOUT_MS as TIMEOUT, *};
    let from = |pairs: Vec<(&'static str, &'static [u8])>| {
        move |name: &str| {
            let found = pairs
                .iter()
                .find(|p| p.0 == name)
                .ok_or(VarError::NotPresent);
            let supplied = found.map(|p| OsString::from_vec(p.1.to_vec()));
            supplied.and_then(|v| v.into_string().map_err(VarError::NotUnicode))
        }
    };
    let keys = [
        RDB_REGION,
        RDB_CLUSTER,
        SQS_REGION,
        SQS_ENDPOINT_BASE,
        TIMEOUT,
    ];
    let (east, base) = ("us-east-1", "https://sqs.us-east-1.gamja.local");
    let unset = [east, "default", east, base];
    // Supplied values in `keys` order, then the resolved text settings and idle timeout.
    let rows: [(&[&str], [&str; 4], u64); 4] = [
        (&[], unset, 300_000),                                      // absent
        (&[" ", "", "\t", ""], unset, 300_000),                     // blank optional text
        (&["r", "c", "s", "b", " 15\n"], ["r", "c", "s", "b"], 15), // overrides, padded
        (&["", "", "", "", "0"], unset, 0),                         // zero disables
    ];
    for (supplied, text, timeout) in rows {
        let pairs: Vec<_> = keys
            .into_iter()
            .zip(supplied.iter().map(|v| v.as_bytes()))
            .collect();
        let (rdb, sqs) = (rdb_config(from(pairs.clone()))?, sqs_config(from(pairs))?);
        let got = [
            &*rdb.region,
            &*rdb.default_cluster,
            &*sqs.region,
            &*sqs.endpoint_base,
        ];
        assert_eq!((got, rdb.idle_in_transaction_timeout_ms), (text, timeout));
    }
    let rdb = rdb_config(from(vec![(RDB_BOOTSTRAP_PASSWORD, b" pw ")]))?; // exact bytes
    let verifier = ScramVerifier::parse(&rdb.bootstrap_scram_verifier.unwrap()).unwrap();
    assert!(verifier.verify_cleartext(" pw ") && !verifier.verify_cleartext("pw"));
    let empty = rdb_config(from(vec![(RDB_BOOTSTRAP_PASSWORD, b"")]))?;
    assert!(empty.bootstrap_scram_verifier.is_none());

    // The whole message is fixed text after the setting name, so no supplied data can leak.
    let refused = |key, supplied, why| {
        let lookup = from(vec![(key, supplied)]);
        let error = rdb_config(&lookup)
            .err()
            .or_else(|| sqs_config(&lookup).err());
        let want = Error::invalid_input(key, why).to_string();
        assert_eq!(error.map(|e| e.to_string()), Some(want));
    };
    for key in keys.into_iter().chain([RDB_BOOTSTRAP_PASSWORD]) {
        refused(key, b"hunter2\xff", "not valid Unicode");
    }
    for raw in ["", " ", "30s", "-1", "18446744073709551616"] {
        refused(TIMEOUT, raw.as_bytes(), "expected unsigned milliseconds");
    }

    let dir = tempfile::tempdir()?;
    let (img, cfg) = (dir.path().join("a.img"), dir.path().join("a.toml"));
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    fs::write(&cfg, toml::to_string(&base_cfg(&img, false)).unwrap())?;
    for (key, supplied) in [(TIMEOUT, &b"30s"[..]), (SQS_REGION, b"\xff")] {
        let mut agent = ProcessGuard::spawn_with(&cfg, Some((key, OsStr::from_bytes(supplied))));
        let deadline = Instant::now() + Duration::from_secs(20);
        while agent.child.try_wait()?.is_none() {
            assert!(Instant::now() < deadline, "{}", agent.drain_stderr());
            thread::sleep(Duration::from_millis(20));
        }
        let (status, log) = (agent.child.wait()?, agent.drain_stderr());
        let named = !log.contains(" gamja-agent ready ") && log.contains(key);
        assert!(!status.success() && named, "{log}");
    }
    Ok(())
}

#[test]
fn catalog_claims_survive_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    use replication::{Timer, simulation::Simulation};
    let pki = test_pki();
    let sim = Simulation::new(4716, "two replicas, four shards, GC stopped");
    sim.run_until(1_800_000_000_000);
    let mut pair = replicated_pair::K4ReplicatedAgentPair::start_with_runtime(
        dir.path(),
        "claims",
        73,
        false,
        [1, 2],
        (None, sim.clone()),
    )?;
    let node = pair.primary();
    let rpc = node.rpc_addr();
    let cat = pki.catalog(rpc)?;
    let pt = PlatformTableClient::from_unified(std::sync::Arc::new(pki.platform_table(rpc)?));
    let mut requests = Vec::new();
    for kind in [ContainerKind::Bucket, ContainerKind::Share] {
        let request = Create {
            kind,
            ..outbox_fixture::create_bucket_req("photos")
        };
        assert!(matches!(
            cat.create(request.clone()),
            Err(Error::Unauthorized)
        ));
        assert!(cat.containers(kind)?.is_empty());
        let req = replicated_pair::reserved(&pt, request.clone())?;
        assert_eq!(replicated_pair::reserved(&pt, request)?, req);
        let mut wrong = req.clone();
        wrong.name = "other".into();
        assert!(matches!(cat.create(wrong), Err(Error::Unauthorized)));
        requests.push(req);
    }
    drop((cat, pt));
    pair.restart(true)?;
    let node = pair.primary();
    let cat = pki.catalog(node.rpc_addr())?;
    let mut created = Vec::new();
    for req in requests {
        let c = cat.create(req.clone())?;
        assert!(!cat.has_pending(DatasetId(c.dataset))?);
        created.push((req, c.dataset));
    }
    drop(cat);
    let ds = DatasetId(created[0].1);
    let body = vec![b'x'; contracts::MAX_BUFFERED_PUT_BYTES + 1];
    let size = body.len() as u64;
    let usage = || {
        node.quota_enforcer()
            .usage(&pool::QuotaScope::tenant("catalog-tenant"))
            .map(|u| u.logical_bytes)
    };
    node.quota_runtime()
        .sync_from_quotas(&[quota_enforcement::quota("catalog-tenant", 0, size)])?;
    let objects = pki.objects(node.rpc_addr(), 1, "user")?;
    let write = || {
        objects
            .put_object_bytes(ds, "body", &body, ObjectCondition::Missing, b"")
            .map(|v| v.into_info())
    };
    let old = write()?;
    assert_eq!(usage()?, size);
    let stale = ObjectCondition::Version(old.version);
    let Some(contracts::puts::PutPreparation::Buffered(late)) = node
        .microstore_router()
        .shard_for_dataset_healthy(ds)?
        .user_objects()
        .prepare_put(ds, "body", 1)?
    else {
        return Err(Error::corruption("missing prepared upload"));
    };
    let physical = || node.slab_fabric().cas_index().live_bytes();
    let held = physical();
    assert!(held > 0);
    objects.delete_object(ds, "body", stale)?;
    let committed = sim.now();
    assert_eq!(physical(), held);
    assert_eq!(usage()?, 0);
    sim.run_until(committed + 1);
    assert_eq!(sim.now(), committed + 1);
    let next = write()?;
    assert_eq!(next.generation, old.generation + 1);
    assert!(matches!(
        late.publish(vec![1], ObjectCondition::Any, b""),
        Err(Error::Conflict(_))
    ));
    assert!(objects.delete_object(ds, "body", stale).is_err());
    assert!(
        objects
            .put_object_bytes(ds, "body", b"x", stale, b"")
            .is_err()
    );
    assert_eq!(usage()?, size);
    use contracts::{
        branch::{BranchId, BranchScope, BranchSelector, CreateBranchReq, DeleteBranchReq},
        branch_rpc::BranchRpcReq,
    };
    let connect = |node: &AgentNode| {
        pki.console_peer_pool()
            .branch_client(node.rpc_addr(), Duration::from_secs(5))
    };
    let client = connect(node)?;
    let branch_id = BranchId::parse("retained")?;
    let create = || {
        client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: branch_id.clone(),
            scope: BranchScope::Bucket("photos".into()),
            parent_branch: None,
            owner: None,
            as_of: None,
        }))
    };
    assert!(create().is_err());
    {
        let shard = node.microstore_router().shard_for_dataset_healthy(ds)?;
        let worm = shard.worm_lock_store();
        let req = pool::SealWormSnapshotReq {
            lock_id: "snapshot".into(),
            target: contracts::security_shield::WormLockTarget {
                scope: "bucket:photos".into(),
                snapshot_id: "snapshot".into(),
                branch_id: None,
                base_generation: worm.capture_baseline_snapshot()?,
                principal_id: "user:alice".into(),
                reason: "hold".into(),
            },
            sealed_at_ms: sim.now(),
            retain_secs: 1,
            sealed_by: "user".into(),
            objects: vec![pool::WormObjectInput::from_object_info(&next)],
            pinned_receipts: Vec::new(),
        };
        for owners in [1, 2] {
            node.quota_runtime()
                .sync_from_quotas(&[quota_enforcement::quota(
                    "catalog-tenant",
                    0,
                    size * owners,
                )])?;
            let result = worm.seal_worm_snapshot(&req);
            if owners == 1 {
                assert!(matches!(result, Err(Error::ResourceExhausted(_))));
                assert!(worm.list_worm_locks()?.is_empty());
            } else {
                result?;
                assert_eq!(usage()?, size * owners);
                sim.run_until(req.sealed_at_ms + 1000);
                worm.delete_or_expire_worm_lock(&req.lock_id, sim.now())?;
                assert!(matches!(
                    worm.get_worm_lock(&req.lock_id),
                    Err(Error::NotFound)
                ));
            }
            assert_eq!(usage()?, size);
            assert_eq!(objects.head_object(ds, "body")?.version, next.version);
        }
    }
    let contracts::branch_rpc::BranchRpcResp::CreatedBranch(cut) = create()? else {
        return Err(Error::corruption("missing branch cut"));
    };
    assert_eq!(usage()?, size * 2);
    let share = Some(DatasetId(created[1].1));
    let files = pki.files(node.rpc_addr(), share)?;
    let root = files.export_info()?.root;
    let ino = files.create(root, "report", FileKind::File, &Default::default(), None)?;
    let data = &body[..filesystem::BLOCK_BYTES];
    node.quota_runtime()
        .sync_from_quotas(&[quota_enforcement::quota("catalog-tenant", 0, size * 3)])?;
    assert_eq!(files.write(ino, 0, data)?, data.len());
    drop(files);
    pair.restart(true)?;
    let node = pair.primary();
    let client = connect(node)?;
    let objects = pki.objects(node.rpc_addr(), 1, "user")?;
    let charged = || {
        node.quota_enforcer()
            .usage(&pool::QuotaScope::tenant("catalog-tenant"))
            .map(|u| u.logical_bytes)
    };
    let files = pki.files(node.rpc_addr(), share)?;
    let mut actual = vec![0; data.len()];
    assert_eq!(files.read(ino, 0, &mut actual)?, data.len());
    assert_eq!(actual, data);
    assert_eq!(charged()?, 2 * size + data.len() as u64);
    files.remove(root, "report")?;
    let selected = BranchSelector {
        branch_name: Some(branch_id.to_string()),
        as_of_ms: None,
    }
    .encode_envelope("body")?;
    assert_eq!(charged()?, size * 2);
    for name in ["body", selected.as_str()] {
        let mut actual = Vec::new();
        objects.get_range(&objects.head_object(ds, name)?, 0, size, &mut actual)?;
        assert_eq!(actual, body);
        if name == "body" {
            let condition = ObjectCondition::Version(next.version);
            for lost in [true, false] {
                let caller = pki.objects(node.rpc_addr(), 1, "user")?;
                let reply = caller.delete_object(ds, name, condition);
                if lost {
                    drop(reply);
                    sim.action("delete reply lost");
                    assert!(matches!(
                        objects.head_object(ds, name),
                        Err(Error::NotFound)
                    ));
                } else {
                    assert!(reply.is_ok(), "retry of committed delete: {reply:?}");
                }
                assert_eq!(charged()?, size);
            }
        }
    }
    let historical = BranchId::parse("historical")?;
    client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
        branch_id: historical.clone(),
        scope: cut.scope,
        parent_branch: None,
        owner: None,
        as_of: Some(contracts::branch::AsOfPoint::Generation(
            cut.base_generation,
        )),
    }))?;
    assert_eq!(charged()?, size * 2);
    for (branch_id, remaining) in [(historical, size), (branch_id, 0)] {
        client.call(&BranchRpcReq::DeleteBranch(DeleteBranchReq { branch_id }))?;
        assert_eq!(charged()?, remaining);
    }
    let rpc = node.rpc_addr();
    let cat = pki.catalog(rpc)?;
    let pt = PlatformTableClient::from_unified(std::sync::Arc::new(pki.platform_table(rpc)?));
    let claims = contracts::ownership::Claims::open(&pt)?;
    for (req, ds) in created {
        let c = cat.create(req.clone())?;
        assert_eq!(c.dataset, ds);
        assert_eq!(claims.bind(&req, gid(73).0)?.tenant, "catalog-tenant");
    }
    assert_eq!(claims.count("catalog-tenant")?, 2);
    pair.shutdown()
}

#[test]
fn standalone_agent_multiplexes_owner_services_admin_and_prometheus_metrics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("agent.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let pki = test_pki();
    let cfg: AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-standalone-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nmetrics_bind=\"127.0.0.1:0\"\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=true\nshares_enabled=true\n[nfs_root]\ntenant=\"catalog-tenant\"\ndataset=20\ncreate=true\nroot_mode=493\nroot_uid=0\nroot_gid=0\n[block]\nshard=1\nlocal_writer=\"{}\"\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.to_str().unwrap(), pki.tls_dir_str(), "11".repeat(16)
    )).unwrap();
    let mut bad = cfg.clone();
    bad.nfs_root.as_mut().unwrap().tenant = "missing".into();
    let closed = AgentNode::start(bad)?;
    assert!(
        pki.files(closed.rpc_addr(), Some(DatasetId(20)))?
            .export_info()
            .is_err()
    );
    closed.shutdown()?;
    let node = AgentNode::start(cfg)?;
    let (rpc, metrics) = (node.rpc_addr(), node.metrics_addr().unwrap());
    let pt = PlatformTableClient::from_unified(std::sync::Arc::new(pki.platform_table(rpc)?));
    let b = pki.create(rpc, outbox_fixture::create_bucket_req("logs"))?;
    let objs = pki.objects(rpc, 1, "user")?;
    let put = objs
        .put_object_bytes(
            DatasetId(b.dataset),
            "hello.txt",
            b"gamja-agent-payload",
            ObjectCondition::Missing,
            b"",
        )?
        .into_info();
    let mut got = Vec::new();
    objs.get_range(&put, 0, put.size, &mut got)?;
    assert_eq!(got, b"gamja-agent-payload");

    let tid = pt.ensure_table(&s3_multipart_spec())?;
    pt.tables().put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S("identity-test".into())),
            ("sk".into(), AttributeValue::S("k1".into())),
            ("val".into(), AttributeValue::B(b"v1".to_vec())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let got_item = pt
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("identity-test".into()),
                sk: Some(KeyScalar::String("k1".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item
        .unwrap();
    assert_eq!(
        got_item.get("val"),
        Some(&AttributeValue::B(b"v1".to_vec()))
    );

    let files = pki.files(rpc, Some(DatasetId(20)))?;
    let attr = FileSetAttributes {
        mode: Some(0o644),
        ..Default::default()
    };
    let ino = files
        .create(
            files.export_info().unwrap().root,
            "note.txt",
            FileKind::File,
            &attr,
            None,
        )
        .unwrap();
    let mut buf = [0u8; 9];
    assert!(
        files.write(ino, 0, b"hello-nfs").unwrap() == 9
            && files.read(ino, 0, &mut buf).unwrap() == 9
            && &buf == b"hello-nfs"
    );

    let adm = pki.admin(rpc)?;
    assert!(
        adm.status()?.node_id == "agent-standalone-1"
            && adm.status()?.node_state == NodeState::Active
    );
    assert!(
        adm.telemetry()?.devices.len() == 1
            && adm
                .trigger_online_gc(OnlineGcRequest::default())?
                .generation
                > 0
            && adm.analyze_capacity()?.generation > 0
    );
    assert!(
        adm.device_op(DeviceOpRequest::Drain {
            device: None,
            timeout_ms: None,
        })?
        .submitted
            && adm.status()?.node_state == NodeState::Draining
    );
    assert_eq!(
        (
            http_get(metrics, "/livez")?.0,
            http_get(metrics, "/readyz")?.0
        ),
        (200, 200)
    );
    let (code, prom) = http_get(metrics, "/metrics")?;
    assert!(
        code == 200
            && prom.contains("gamja_agent_info")
            && prom.contains("gamja_rpc_requests_total")
    );
    assert_eq!(
        adm.set_node_state(NodeStateRequest {
            state: NodeState::Maintenance,
            reason: "planned".into()
        })?,
        NodeState::Maintenance
    );
    assert_eq!(http_get(metrics, "/readyz")?.0, 503);
    node.shutdown()
}

#[test]
fn static_mtls_agent_enforces_spiffe_role_rbac_and_config_guards() -> Result<()> {
    assert!(
        env_cfg(&[
            ("GAMJA_DEVICES", "/tmp/x.img"),
            ("GAMJA_AGENT_BIND", "0.0.0.0:7000"),
        ])
        .is_err()
    );
    assert!(
        env_cfg(&[
            ("GAMJA_DEVICES", "/tmp/x.img"),
            ("GAMJA_AGENT_BIND", "127.0.0.1:7000"),
        ])
        .is_err()
    );
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("mtls.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("agent-test-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ac, ak) = sign_leaf(&ca, now, 2, PeerRole::Agent, "agent-mtls-1")?;
    let (sc, sk) = sign_leaf(&ca, now, 3, PeerRole::GatewayS3, "gw-s3-1")?;
    let (mc, mk) = sign_leaf(&ca, now, 4, PeerRole::CliAdmin, "cli-1")?;
    let tls_dir = dir.path().join("pki");
    write_pki_files_atomic(&tls_dir, &ca_pem, &ac, &ak)?;

    let node = AgentNode::start(env_cfg(&[
        ("GAMJA_NODE_ID", "agent-mtls-1"),
        ("GAMJA_DEVICES", img.to_str().unwrap()),
        ("GAMJA_AGENT_BIND", "127.0.0.1:0"),
        ("GAMJA_METRICS_BIND", "off"),
        ("GAMJA_TLS_DIR", tls_dir.to_str().unwrap()),
    ])?)?;
    let addr = node.rpc_addr();
    let (cert, key) = sign_leaf(&ca, now, 5, PeerRole::Console, "console-1")?;
    let cat = CatalogClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &cert, &key)?;
    let tables = PlatformTableClient::from_unified(node.table_router().unwrap());
    let reserved =
        replicated_pair::reserved(&tables, outbox_fixture::create_bucket_req("archive"))?;
    let gateway = CatalogClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &sc, &sk)?;
    assert!(matches!(
        gateway.create(reserved.clone()),
        Err(Error::Unauthorized)
    ));
    let archive_ds = DatasetId(cat.create(reserved)?.dataset);
    let s3c = ObjectClient::with_tls(ClientConfig::mtls(addr), 1, &ca_pem, &sc, &sk)?;
    s3c.clone().with_scope("user")?.put_object_bytes(
        archive_ds,
        "obj",
        b"ok",
        ObjectCondition::Missing,
        b"",
    )?;
    assert!(matches!(
        s3c.with_scope("protocol:registry")?
            .head_object(archive_ds, "obj"),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        AgentClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &sc, &sk)?
            .trigger_online_gc(OnlineGcRequest::default()),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        AgentClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &mc, &mk)?
            .status()?
            .node_id,
        "agent-mtls-1"
    );
    node.shutdown()
}

mod online_gc {
    use super::*;
    #[test]
    fn online_gc_rpc_prometheus_metrics_and_env_overrides() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("online-gc.img");
        drop(pool::Pool::create_image(
            &img,
            768 << 20,
            volume::Limits::default(),
        )?);
        // Leave one closed extent that nothing references.
        let raw = volume::Store::open(std::slice::from_ref(&img), volume::Limits::default())?;
        raw.drain(Duration::from_secs(5))?;
        raw.maintenance(|session| {
            let group = session.group();
            group.seal_active_segments()?;
            group.append_page(&[0xD0; volume::PAGE_BYTES])?;
            group.seal_active_segments()?;
            group.commit(group.root())
        })?;
        drop(raw);
        let (pki, is) = (test_pki(), img.to_str().unwrap());
        let cfg = env_cfg(&[
            ("GAMJA_NODE_ID", "agent-gc-1"),
            ("GAMJA_DEVICES", is),
            ("GAMJA_AGENT_BIND", "127.0.0.1:0"),
            ("GAMJA_METRICS_BIND", "127.0.0.1:0"),
            ("GAMJA_TLS_DIR", pki.tls_dir_str()),
            ("GAMJA_AGENT_ALLOW_CONSOLE_ADMIN", "true"),
            ("GAMJA_GC_INTERVAL_SECS", "300"),
            ("GAMJA_GC_BANDWIDTH_MIB_S", "32"),
            ("GAMJA_GC_SNAPSHOT_PIN_TTL_SECS", "900"),
            ("GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS", "120"),
        ])?;
        assert_eq!(
            (
                cfg.gc.interval_secs,
                cfg.gc.bandwidth_mib_s,
                cfg.gc.snapshot_pin_ttl_secs,
                cfg.gc.high_pressure_pin_ttl_secs
            ),
            (300, 32, 900, 120)
        );
        assert!(env_cfg(&[("GAMJA_DEVICE", is), ("GAMJA_TLS_DIR", pki.tls_dir_str())]).is_err());
        assert!(
            env_cfg(&[
                ("GAMJA_DEVICES", is),
                ("GAMJA_TLS_DIR", pki.tls_dir_str()),
                ("GAMJA_GC_SNAPSHOT_PIN_TTL_SECS", "60"),
                ("GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS", "120")
            ])
            .is_err()
        );

        let node = AgentNode::start(cfg)?;
        let (rpc, metrics, store) = (
            node.rpc_addr(),
            node.metrics_addr().unwrap(),
            node.microstore_router().primary_shard().raw_store(),
        );
        let data_ds = DatasetId(
            pki.create(rpc, crate::outbox_fixture::create_bucket_req("data"))?
                .dataset,
        );
        let objs = pki.objects(rpc, 1, "user")?;
        let adm = pki.admin(rpc)?;

        let (mut dead, mut s) = (vec![0u8; 1_500_000], 0x1234_5678_9abc_def0u64);
        for b in &mut dead {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = s as u8;
        }
        let live = vec![0x42u8; 256 * 1024];
        objs.put_object(
            data_ds,
            "dead",
            &mut std::io::Cursor::new(&dead),
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();
        let linfo = objs
            .put_object_bytes(data_ds, "live", &live, ObjectCondition::Missing, &[])?
            .into_info();
        let pinned = store.snapshot()?;
        objs.delete_object(data_ds, "dead", ObjectCondition::Any)?;
        let prt = node.pool_runtime().unwrap();
        while prt.checkpoint(prt.checkpoint_batch_limit())? != 0 {}
        drop(prt);
        store.seal_active_data_segments()?;
        let dry = adm.trigger_online_gc(OnlineGcRequest {
            mark_timeout_ms: 10_000,
            dry_run: true,
        })?;
        assert!(!dry.ran && dry.detail.contains("dry_run"));
        let r1 = adm.trigger_online_gc(OnlineGcRequest {
            mark_timeout_ms: 30_000,
            dry_run: false,
        })?;
        assert!(
            r1.ran
                && r1.detail.contains("reclaimed_segments=0")
                && store.queued_pending_free_segments() >= 1,
            "{r1:?}"
        );
        let (c1, p1) = http_get(metrics, "/metrics")?;
        assert!(
            c1 == 200
                && [
                    "gamja_gc_runs_total 1",
                    "gamja_gc_pending_free_segments ",
                    "gamja_gc_oldest_pinned_snapshot_age_seconds ",
                    "gamja_gc_adaptive_threshold_percent 50"
                ]
                .iter()
                .all(|k| p1.contains(k))
        );

        drop(pinned);
        let r2 = adm.trigger_online_gc(OnlineGcRequest {
            mark_timeout_ms: 30_000,
            dry_run: false,
        })?;
        let st = adm.status()?;
        assert!(
            r2.ran
                && r2.reclaimed_bytes >= volume::SEGMENT_BYTES
                && st.disk.gc_runs_total == 2
                && st.disk.gc_reclaimed_bytes_total >= volume::SEGMENT_BYTES
                && st.disk.gc_adaptive_threshold_percent == 50
        );
        let (c2, p2) = http_get(metrics, "/metrics")?;
        assert!(
            c2 == 200
                && p2.contains("gamja_gc_runs_total 2")
                && p2.contains(&format!(
                    "gamja_gc_reclaimed_bytes_total {}",
                    st.disk.gc_reclaimed_bytes_total
                ))
                && p2.contains("gamja_gc_oldest_pinned_snapshot_age_seconds 0")
        );

        let mut got = Vec::new();
        objs.get_range(&linfo, 0, linfo.size, &mut got)?;
        assert_eq!(got, live);
        drop(store);
        node.shutdown()
    }
}

mod dense_partition_order {
    use super::*;
    use contracts::{
        agent::NodeState,
        controller::{
            AgentRecord, ClusterMapEpoch, ReplicaGroupRecord, WatchTopologyDeltaReply, binary_codec,
        },
        replication::{AuthorityTerm, ReplicaRole},
        table::{
            AttributeType, DistanceMetric, ExecutionPath, FusionStrategy, HybridQueryReq,
            KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionId, PartitionRange,
            QuantizationKind, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
            TableBranchContext, TableId, TableOwnership, TablePort, TableSpec, VectorIndexSpec,
            VectorQueryReq, VectorSearchPort,
        },
    };
    use transport::{AgentPool, AgentPoolConfig, ClusterMapState, PooledTableClient};

    const G1: u8 = 81;
    const G2: u8 = 82;
    const QUERY_VEC: [f32; 2] = [1.0, 0.0];
    const NEAR_VEC: [f32; 2] = [1.0, 0.0];
    const FAR_VEC: [f32; 2] = [0.0, 1.0];

    fn spec(name: &str) -> TableSpec {
        TableSpec {
            name: name.into(),
            ownership: TableOwnership::user("root"),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![VectorIndexSpec {
                embedding: None,
                name: "emb_idx".into(),
                vector_attr: "emb".into(),
                dimension: 2,
                metric: DistanceMetric::L2,
                quantization: QuantizationKind::Float32,
                nlist: 2,
            }],
            sparse_indexes: vec![
                SparseIndexSpec {
                    name: "bm25_idx".into(),
                    attribute: "body".into(),
                    metric: SparseMetric::Bm25 {
                        k1_millis: 1200,
                        b_millis: 750,
                    },
                    tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
                },
                SparseIndexSpec {
                    name: "sp_idx".into(),
                    attribute: "sp_vec".into(),
                    metric: SparseMetric::DotProduct,
                    tokenizer: SparseTokenizerMode::PreTokenizedSparse,
                },
            ],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: Default::default(),
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: None,
        }
    }

    fn publish(pool: &AgentPool, nodes: &[(u8, &AgentNode)]) -> Result<()> {
        let agents = nodes
            .iter()
            .map(|&(id, node)| AgentRecord {
                node_id: format!("dense-part-{id}"),
                replica_id: rid(id),
                pool_id: node.pool_id_hex(),
                rpc_addr: node.rpc_addr().to_string(),
                role: ReplicaRole::Primary,
                node_state: NodeState::Active,
                last_heartbeat_ms: 1,
                rack: "rack-a".into(),
                metrics_addr: None,
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: BTreeMap::new(),
                primary_affinity: None,
                disks: Vec::new(),
            })
            .collect();
        let replica_groups = nodes
            .iter()
            .map(|&(id, _)| ReplicaGroupRecord {
                group_id: gid(id),
                leader_replica: rid(id),
                term: AuthorityTerm(1),
                members: vec![rid(id)],
                erasure: None,
                last_promotion_ms: 1,
                sub_quorum_fail_closed: false,
            })
            .collect();
        let reply = WatchTopologyDeltaReply {
            revision: 1,
            epoch: 1,
            leader_id: rid(G1),
            leader_addr: "https://127.0.0.1:7443".into(),
            delta: None,
            full_snapshot: Some(ClusterMapEpoch {
                epoch: 1,
                revision: 1,
                min_term: 1,
                decision_group: Some(gid(G1)),
                agents,
                replica_groups,
                unavailable_replicas: vec![],
            }),
            next_snapshot_cursor: None,
            active_features: None,
        };
        let frame = binary_codec::encode_watch_topology_delta_reply(&reply)?;
        let mut map = ClusterMapState::default();
        map.apply_watch_reply(binary_codec::decode_watch_topology_delta_reply(&frame)?)?;
        map.publish_to_pool(pool)
    }

    fn seed(node: &AgentNode, table_id: TableId, rows: &[(&str, [f32; 2], &str)]) -> Result<()> {
        let rt = node.table_router().unwrap();
        for &(pk, vec, body) in rows {
            rt.put_item(&PutItemReq {
                table_id,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S(pk.into())),
                    ("emb".into(), AttributeValue::V(vec.to_vec())),
                    ("body".into(), AttributeValue::S(body.into())),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        Ok(())
    }

    fn seed_sparse(
        node: &AgentNode,
        table_id: TableId,
        rows: &[(&str, &[(u32, f32)])],
    ) -> Result<()> {
        let rt = node.table_router().unwrap();
        for &(pk, terms) in rows {
            rt.put_item(&PutItemReq {
                table_id,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S(pk.into())),
                    (
                        "sp_vec".into(),
                        AttributeValue::SparseVector(terms.to_vec()),
                    ),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        Ok(())
    }

    fn sparse_hybrid_req(
        table_id: TableId,
        top_k: usize,
        fusion: Option<FusionStrategy>,
        dense_index: Option<&str>,
    ) -> HybridQueryReq {
        match fusion {
            Some(fusion) => HybridQueryReq {
                table_id,
                dense_index: dense_index.map(str::to_owned),
                dense_vector: None,
                sparse_index: Some("sp_idx".into()),
                sparse_vector: Some(vec![(1, 1.0)]),
                text_query: None,
                fusion,
                payload_filter: None,
                top_k,
                nprobe: None,
                ef_search: None,
                consistent_read: false,
                include_item: true,
                explain: true,
            },
            None => serde_json::from_value(serde_json::json!({
                "table_id": table_id,
                "dense_index": dense_index,
                "sparse_index": "sp_idx",
                "sparse_vector": [[1, 1.0]],
                "top_k": top_k,
                "include_item": true,
                "explain": true,
            }))
            .expect("omitted fusion HybridQueryReq"),
        }
    }

    fn assert_sparse_order(
        client: &PooledTableClient,
        table_id: TableId,
        label: &str,
        expected: &[(&str, f32)],
    ) -> Result<()> {
        let modes = [
            ("omitted", None, None),
            ("rrf60", Some(FusionStrategy::Rrf { k: 60 }), None),
            (
                "rrf60_inactive_dense",
                Some(FusionStrategy::Rrf { k: 60 }),
                Some("emb_idx"),
            ),
            (
                "sparse_linear",
                Some(FusionStrategy::WeightedLinear {
                    dense_weight: 0.0,
                    sparse_weight: 1.0,
                }),
                None,
            ),
        ];
        for top_k in [1, 2, 3] {
            let want: Vec<(&str, f32, Option<u32>, Option<u32>)> = expected[..top_k]
                .iter()
                .enumerate()
                .map(|(i, &(id, score))| (id, score, None, Some((i as u32) + 1)))
                .collect();
            for (fname, fusion, dense_idx) in modes {
                let hq =
                    client.hybrid_query(&sparse_hybrid_req(table_id, top_k, fusion, dense_idx))?;
                let got: Vec<(&str, f32, Option<u32>, Option<u32>)> = hq
                    .items
                    .iter()
                    .map(|h| (pk_str(&h.key), h.score, h.dense_rank, h.sparse_rank))
                    .collect();
                assert_eq!(got, want, "{label} sparse {fname} top_k={top_k}");
                assert!(
                    hq.items.iter().all(|h| h.item.is_some()),
                    "{label} sparse {fname} top_k={top_k} missing hydrated item"
                );
                assert_eq!(
                    hq.plan.map(|p| p.execution_path),
                    Some(ExecutionPath::SparseWand),
                    "{label} sparse {fname} top_k={top_k} plan"
                );
            }
        }
        Ok(())
    }

    fn dir(table_id: TableId, two_partitions: bool) -> Result<PartitionDirectorySnapshot> {
        let partitions = if two_partitions {
            let mid = KeyScalar::String("m".into()).encode_order_key()?;
            vec![
                PartitionRange {
                    id: PartitionId(1),
                    table_id,
                    start_key: vec![],
                    end_key: Some(mid.clone()),
                    group_id: gid(G1),
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(2),
                    table_id,
                    start_key: mid,
                    end_key: None,
                    group_id: gid(G2),
                    epoch: 1,
                },
            ]
        } else {
            vec![PartitionRange {
                id: PartitionId(1),
                table_id,
                start_key: vec![],
                end_key: None,
                group_id: gid(G1),
                epoch: 1,
            }]
        };
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions,
        })
    }

    fn pk_str(key: &TableKey) -> &str {
        match &key.pk {
            KeyScalar::String(s) => s.as_str(),
            other => panic!("expected string pk, got {other:?}"),
        }
    }

    fn vec_req(table_id: TableId, top_k: usize, partition_key: Option<&str>) -> VectorQueryReq {
        VectorQueryReq {
            table_id,
            index_name: "emb_idx".into(),
            partition_key: partition_key.map(|pk| AttributeValue::S(pk.into())),
            vector: QUERY_VEC.to_vec(),
            top_k,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: true,
        }
    }

    fn dense_hybrid_req(
        table_id: TableId,
        top_k: usize,
        fusion: FusionStrategy,
        sparse_index: Option<&str>,
    ) -> HybridQueryReq {
        HybridQueryReq {
            table_id,
            dense_index: Some("emb_idx".into()),
            dense_vector: Some(QUERY_VEC.to_vec()),
            sparse_index: sparse_index.map(str::to_owned),
            sparse_vector: None,
            text_query: None,
            fusion,
            payload_filter: None,
            top_k,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: true,
            explain: true,
        }
    }

    fn assert_dense_order(
        client: &PooledTableClient,
        table_id: TableId,
        label: &str,
        expected: &[(&str, f32)],
    ) -> Result<()> {
        for top_k in [1, 2] {
            let want = &expected[..top_k];
            let vq = client.vector_query(&vec_req(table_id, top_k, None))?;
            let got_vq: Vec<(&str, f32)> =
                vq.hits.iter().map(|h| (pk_str(&h.key), h.score)).collect();
            assert_eq!(got_vq, want, "{label} vector_query top_k={top_k}");
            assert!(
                vq.hits.iter().all(|h| h.item.is_some()),
                "{label} vector_query top_k={top_k} missing hydrated item"
            );

            for (fname, fusion, sparse_idx) in [
                (
                    "linear",
                    FusionStrategy::WeightedLinear {
                        dense_weight: 1.0,
                        sparse_weight: 0.0,
                    },
                    None,
                ),
                ("rrf", FusionStrategy::Rrf { k: 60 }, None),
                (
                    "rrf_with_unused_sparse_index",
                    FusionStrategy::Rrf { k: 60 },
                    Some("bm25_idx"),
                ),
            ] {
                let hq =
                    client.hybrid_query(&dense_hybrid_req(table_id, top_k, fusion, sparse_idx))?;
                let got_hq: Vec<(&str, f32, Option<u32>, Option<u32>)> = hq
                    .items
                    .iter()
                    .map(|h| (pk_str(&h.key), h.score, h.dense_rank, h.sparse_rank))
                    .collect();
                let want_hq: Vec<(&str, f32, Option<u32>, Option<u32>)> = want
                    .iter()
                    .enumerate()
                    .map(|(i, &(id, dist))| (id, dist, Some((i as u32) + 1), None))
                    .collect();
                assert_eq!(got_hq, want_hq, "{label} hybrid {fname} top_k={top_k}");
                assert!(
                    hq.items.iter().all(|h| h.item.is_some()),
                    "{label} hybrid {fname} top_k={top_k} missing hydrated item"
                );
                assert_eq!(
                    hq.plan.map(|p| p.execution_path),
                    Some(ExecutionPath::DenseOnly),
                    "{label} hybrid {fname} top_k={top_k} plan"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn pooled_dense_search_preserves_nearest_first_order_across_partitions() -> Result<()> {
        let d1 = tempfile::tempdir()?;
        let d2 = tempfile::tempdir()?;
        let (img1, img2) = (d1.path().join("a.img"), d2.path().join("b.img"));
        for img in [&img1, &img2] {
            drop(pool::Pool::create_image(
                img,
                32 << 20,
                volume::Limits::default(),
            )?);
        }
        let node_a = AgentNode::start(base_cfg(&img1, false))?;
        let node_b = AgentNode::start(base_cfg(&img2, false))?;
        let pki = test_pki();
        let (ca, cert, key_pem) = pki.table_gateway_tls();
        let agent_pool = AgentPool::new(vec![], AgentPoolConfig::mtls(ca, cert, key_pem)?)?;
        publish(&agent_pool, &[(G1, &node_a), (G2, &node_b)])?;
        let client = agent_pool.pooled_table();

        // Single-partition control: matches both rows on node_a directly.
        let ctrl_spec = spec("dense_ctrl");
        let ctrl_schema = node_a.table_router().unwrap().create_table(&ctrl_spec)?;
        let ctrl_schema_b = node_b.table_router().unwrap().create_table(&ctrl_spec)?;
        assert_eq!(ctrl_schema.id, ctrl_schema_b.id);
        seed(
            &node_a,
            ctrl_schema.id,
            &[("a_near", NEAR_VEC, "alpha"), ("z_far", FAR_VEC, "beta")],
        )?;
        client.put_cached_schema(ctrl_schema.clone())?;
        client.put_cached_directory(dir(ctrl_schema.id, false)?)?;
        assert_dense_order(
            &client,
            ctrl_schema.id,
            "single_partition_control",
            &[("a_near", 0.0), ("z_far", 2.0)],
        )?;

        // Table-driven two-partition matrix: normal, swapped, tie, empty_p2, empty_p1.
        type Row = (&'static str, [f32; 2], &'static str);
        type Case = (
            &'static str,
            &'static [Row],
            &'static [Row],
            &'static [(&'static str, f32)],
        );
        let cases: &[Case] = &[
            (
                "normal",
                &[("a_near", NEAR_VEC, "alpha")],
                &[("z_far", FAR_VEC, "beta")],
                &[("a_near", 0.0), ("z_far", 2.0)],
            ),
            (
                "swapped",
                &[("z_far", FAR_VEC, "beta")],
                &[("a_near", NEAR_VEC, "alpha")],
                &[("a_near", 0.0), ("z_far", 2.0)],
            ),
            (
                "tie",
                &[("z_tie", FAR_VEC, "beta")],
                &[("a_tie", FAR_VEC, "alpha")],
                &[("a_tie", 2.0), ("z_tie", 2.0)],
            ),
            (
                "empty_p2",
                &[("a_near", NEAR_VEC, "alpha"), ("z_far", FAR_VEC, "beta")],
                &[],
                &[("a_near", 0.0), ("z_far", 2.0)],
            ),
            (
                "empty_p1",
                &[],
                &[("a_near", NEAR_VEC, "alpha"), ("z_far", FAR_VEC, "beta")],
                &[("a_near", 0.0), ("z_far", 2.0)],
            ),
        ];

        let mut normal_id = None;
        for &(label, p1_rows, p2_rows, expected) in cases {
            let tspec = spec(&format!("dense_{label}"));
            let sa = node_a.table_router().unwrap().create_table(&tspec)?;
            let sb = node_b.table_router().unwrap().create_table(&tspec)?;
            assert_eq!(sa.id, sb.id);
            seed(&node_a, sa.id, p1_rows)?;
            seed(&node_b, sb.id, p2_rows)?;
            client.put_cached_schema(sa.clone())?;
            client.put_cached_directory(dir(sa.id, true)?)?;
            assert_dense_order(&client, sa.id, label, expected)?;
            if label == "normal" {
                normal_id = Some(sa.id);
            }
        }

        // Control: PK routing targets partition 2 directly and returns z_far.
        let nid = normal_id.unwrap();
        let routed = client.vector_query(&vec_req(nid, 2, Some("z_far")))?;
        assert_eq!(
            routed
                .hits
                .iter()
                .map(|h| (pk_str(&h.key), h.score))
                .collect::<Vec<_>>(),
            vec![("z_far", 2.0)]
        );

        // Control: branch search on main stays nearest-first with raw distances.
        let rt_a = node_a
            .table_router()
            .unwrap()
            .engine_for_table(ctrl_schema.id)?;
        let main_ctx = TableBranchContext::default();
        let bvq = rt_a
            .engine()
            .vector_query_branch(&vec_req(ctrl_schema.id, 2, None), Some(&main_ctx))?;
        assert_eq!(
            bvq.hits
                .iter()
                .map(|h| (pk_str(&h.key), h.score))
                .collect::<Vec<_>>(),
            vec![("a_near", 0.0), ("z_far", 2.0)]
        );
        let bhq = rt_a.engine().hybrid_query_branch(
            &dense_hybrid_req(ctrl_schema.id, 2, FusionStrategy::Rrf { k: 60 }, None),
            Some(&main_ctx),
        )?;
        assert_eq!(
            bhq.items
                .iter()
                .map(|h| (pk_str(&h.key), h.score, h.dense_rank, h.sparse_rank))
                .collect::<Vec<_>>(),
            vec![
                ("a_near", 0.0, Some(1), None),
                ("z_far", 2.0, Some(2), None)
            ]
        );

        // Controls: sparse-only and genuine two-leg fusion across two partitions stay unchanged.
        let fspec = spec("hybrid_controls");
        let fa = node_a.table_router().unwrap().create_table(&fspec)?;
        let fb = node_b.table_router().unwrap().create_table(&fspec)?;
        assert_eq!(fa.id, fb.id);
        seed(
            &node_a,
            fa.id,
            &[("a_near", NEAR_VEC, "needle needle rare")],
        )?;
        seed(&node_b, fb.id, &[("z_far", FAR_VEC, "needle")])?;
        client.put_cached_schema(fa.clone())?;
        client.put_cached_directory(dir(fa.id, true)?)?;

        let sparse = client.hybrid_query(&HybridQueryReq {
            table_id: fa.id,
            dense_index: None,
            dense_vector: None,
            sparse_index: Some("bm25_idx".into()),
            sparse_vector: None,
            text_query: Some("needle".into()),
            fusion: FusionStrategy::WeightedLinear {
                dense_weight: 0.0,
                sparse_weight: 1.0,
            },
            payload_filter: None,
            top_k: 2,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: true,
            explain: true,
        })?;
        assert_eq!(sparse.items.len(), 2);
        assert!(sparse.items[0].score >= sparse.items[1].score);
        assert!(
            sparse
                .items
                .iter()
                .all(|h| h.dense_rank.is_none() && h.sparse_rank.is_some())
        );
        assert_eq!(
            sparse.plan.map(|p| p.execution_path),
            Some(ExecutionPath::SparseWand)
        );

        for (fusion, want_path) in [
            (
                FusionStrategy::WeightedLinear {
                    dense_weight: 0.6,
                    sparse_weight: 0.4,
                },
                ExecutionPath::HybridLinear,
            ),
            (FusionStrategy::Rrf { k: 60 }, ExecutionPath::HybridRrf),
        ] {
            let dual = client.hybrid_query(&HybridQueryReq {
                table_id: fa.id,
                dense_index: Some("emb_idx".into()),
                dense_vector: Some(QUERY_VEC.to_vec()),
                sparse_index: Some("bm25_idx".into()),
                sparse_vector: None,
                text_query: Some("needle".into()),
                fusion,
                payload_filter: None,
                top_k: 2,
                nprobe: None,
                ef_search: None,
                consistent_read: false,
                include_item: true,
                explain: true,
            })?;
            assert_eq!(dual.items.len(), 2);
            assert!(dual.items[0].score >= dual.items[1].score);
            assert!(
                dual.items
                    .iter()
                    .all(|h| h.dense_rank.is_some() && h.sparse_rank.is_some())
            );
            assert_eq!(dual.plan.map(|p| p.execution_path), Some(want_path));
        }

        // Sparse-only single-leg matrix: single-partition control, normal, and swapped placement.
        type SparseRow = (&'static str, &'static [(u32, f32)]);
        type SparseCase = (
            &'static str,
            bool,
            &'static [SparseRow],
            &'static [SparseRow],
            &'static [(&'static str, f32)],
        );
        let sparse_cases: &[SparseCase] = &[
            (
                "single_partition_control",
                false,
                &[
                    ("a_top", &[(1, 10.0)]),
                    ("b_mid", &[(1, 8.0)]),
                    ("z_low", &[(1, 1.0)]),
                ],
                &[],
                &[("a_top", 10.0), ("b_mid", 8.0), ("z_low", 1.0)],
            ),
            (
                "normal",
                true,
                &[("a_top", &[(1, 10.0)]), ("b_mid", &[(1, 8.0)])],
                &[("z_low", &[(1, 1.0)])],
                &[("a_top", 10.0), ("b_mid", 8.0), ("z_low", 1.0)],
            ),
            (
                "swapped",
                true,
                &[("a_low", &[(1, 1.0)])],
                &[("n_top", &[(1, 10.0)]), ("p_mid", &[(1, 8.0)])],
                &[("n_top", 10.0), ("p_mid", 8.0), ("a_low", 1.0)],
            ),
        ];
        for &(label, two_parts, p1_rows, p2_rows, expected) in sparse_cases {
            let sspec = spec(&format!("sparse_{label}"));
            let sa = node_a.table_router().unwrap().create_table(&sspec)?;
            let sb = node_b.table_router().unwrap().create_table(&sspec)?;
            assert_eq!(sa.id, sb.id);
            seed_sparse(&node_a, sa.id, p1_rows)?;
            if two_parts {
                seed_sparse(&node_b, sb.id, p2_rows)?;
            }
            client.put_cached_schema(sa.clone())?;
            client.put_cached_directory(dir(sa.id, two_parts)?)?;
            assert_sparse_order(&client, sa.id, label, expected)?;
        }

        node_b.shutdown()?;
        node_a.shutdown()
    }
}
