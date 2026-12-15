//! End-to-end integration tests for live `TenantQuota` enforcement in `gamja-agent`:
//! - Object writes (`put_object`, `put_object_bytes`, `put_object_once`, overwrite, delete, rename)
//! - File writes (`write`, `write_checked`, `write_group`, `replace_file`, `setattr` grow/truncate, `remove`)
//! - Soft-quota warning counters/logs when crossing `soft_bytes`
//! - Live `gamja-controller` mTLS quota sync (startup, rule update, rule lift, and fail-safe preservation on transient outage)

use super::{base_cfg, sign_leaf, test_pki};
use contracts::{
    ObjectPublication, ObjectService,
    containers::{Create, Directory, Kind as ContainerKind},
    controller::ControlDomainRevisions,
    files::{
        EntryCondition, FileKind, FileSetAttributes, FilesError, FilesNamespaceReadPort,
        FilesNamespaceWritePort, FilesReadIoPort, FilesWriteIoPort, WriteGroupError, WriteOp,
        WriteSlice,
    },
    ops::{QuotaRule, TenantQuota},
};
use gamja_agent::AgentNode;
use model::{ChunkId, DatasetId, Error, ObjectCondition, PublicationRequest, Result};
use parking_lot::Mutex;
use pki::{CaAuthority, PeerRole, now_secs};
use pool::{Pool, QuotaScope};
use serde_json::json;
use std::{
    io::Cursor,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    CatalogClient, ClientConfig, ControllerHttpRequest, ControllerHttpResponse, MultiplexServices,
    ObjectClient, ServerConfig, bootstrap::write_pki_files_atomic, start_controller_tls,
};
use volume::Limits;

fn quota(tenant_id: &str, soft_bytes: u64, hard_bytes: u64) -> TenantQuota {
    TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes,
            hard_bytes,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }
}

fn wait_until(timeout_secs: u64, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

#[test]
fn object_quota_enforces_hard_limit_soft_warn_overwrite_delete_and_put_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("quota-objects.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    let node = AgentNode::start(cfg)?;

    // Install TenantQuota matching bucket name "analytics" (soft=500, hard=1000, warn_at=80% -> 400).
    node.quota_runtime()
        .sync_from_quotas(&[quota("analytics", 500, 1_000)])?;

    let ds = DatasetId(
        test_pki()
            .catalog(node.rpc_addr())?
            .create(Create {
                kind: ContainerKind::Bucket,
                name: "analytics".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })?
            .dataset,
    );
    let objs = test_pki().objects(node.rpc_addr(), 1, "user")?;
    let scope = QuotaScope::tenant("analytics");

    // (a) Under-quota writes succeed (300 bytes via put_object_bytes, 300 bytes via streaming put_object).
    let a = vec![b'a'; 300];
    objs.put_object_bytes(ds, "k1", &a, ObjectCondition::Missing, b"")?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 300);
    assert_eq!(node.quota_runtime().soft_warnings_total(), 0);

    // (e) Second 300-byte streaming write crosses soft_bytes (600 >= 400/500) -> succeeds + emits soft warning.
    let b = vec![b'b'; 300];
    objs.put_object(
        ds,
        "k2",
        &mut Cursor::new(&b),
        ObjectCondition::Missing,
        b"",
    )?
    .into_info();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 600);
    assert!(
        node.quota_runtime().soft_warnings_total() >= 1,
        "expected soft-quota warning on crossing soft_bytes"
    );

    // (b) Crossing hard_bytes (600 + 500 = 1100 > 1000) fails closed on buffered, streaming, and put_object_once!
    let too_big = vec![b'x'; 500];
    assert!(matches!(
        objs.put_object_bytes(ds, "over-buf", &too_big, ObjectCondition::Missing, b""),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        objs.put_object(
            ds,
            "over-stream",
            &mut Cursor::new(&too_big),
            ObjectCondition::Missing,
            b""
        ),
        Err(Error::ResourceExhausted(_))
    ));
    let over_pub = PublicationRequest {
        dataset_id: ds,
        key: "over-once".into(),
        request_id: ChunkId([0x11; 32]),
        signature: ChunkId([0x12; 32]),
        condition: ObjectCondition::Missing,
        application_metadata: vec![],
    };
    assert!(matches!(
        objs.put_object_once(&over_pub, &mut Cursor::new(&too_big)),
        Err(Error::ResourceExhausted(_))
    ));
    // Rejected objects must not exist and usage must remain unchanged at 600.
    assert!(matches!(
        objs.head_object(ds, "over-buf"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        objs.head_object(ds, "over-stream"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        objs.head_object(ds, "over-once"),
        Err(Error::NotFound)
    ));
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 600);
    assert!(node.quota_runtime().hard_rejections_total() >= 3);

    // put_object_once within quota (600 + 300 = 900 <= 1000) succeeds, and idempotent replay does not double-charge.
    let c = vec![b'c'; 300];
    let ok_pub = PublicationRequest {
        dataset_id: ds,
        key: "k3".into(),
        request_id: ChunkId([0x22; 32]),
        signature: ChunkId([0x23; 32]),
        condition: ObjectCondition::Missing,
        application_metadata: vec![],
    };
    objs.put_object_once(&ok_pub, &mut Cursor::new(&c))?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 900);
    objs.put_object_once(&ok_pub, &mut Cursor::new(&c))?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 900);

    // Overwriting k3 (300 bytes -> 350 bytes => net +50 => 950 <= 1000) succeeds; growing to 500 fails closed.
    let c_grow = vec![b'd'; 350];
    objs.put_object_bytes(ds, "k3", &c_grow, ObjectCondition::Any, b"")?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 950);
    assert!(matches!(
        objs.put_object_bytes(ds, "k3", &too_big, ObjectCondition::Any, b""),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 950);

    // (c) Deleting k3 frees 350 bytes (950 -> 600), allowing a new 400-byte write (600 + 400 = 1000)!
    objs.delete_object(ds, "k3", ObjectCondition::Any)?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 600);
    let fit = vec![b'e'; 400];
    objs.put_object_bytes(ds, "k4", &fit, ObjectCondition::Missing, b"")?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_000);

    // Renaming k4 over k1 frees k1's 300 bytes (1000 -> 700), allowing another 300-byte write.
    objs.rename_object(ds, "k4", "k1")?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 700);
    objs.put_object_bytes(ds, "k5", &a, ObjectCondition::Missing, b"")?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_000);

    node.shutdown()
}

#[test]
fn file_quota_enforces_hard_limit_truncate_replace_write_group_and_unlink() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("quota-files.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let mut cfg = base_cfg(&img, false);
    cfg.datasets.shares_enabled = true;
    let node = AgentNode::start(cfg)?;

    let pki = test_pki();
    let cat = pki.catalog(node.rpc_addr())?;
    let share = cat.create(Create {
        kind: ContainerKind::Share,
        name: "docs".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(share.dataset);

    // Install explicit share/volume quota ("share:docs" -> QuotaScope::Volume("docs")).
    node.quota_runtime()
        .sync_from_quotas(&[quota("share:docs", 400, 800)])?;
    let scope = QuotaScope::volume("docs");

    let files = pki.files(node.rpc_addr(), Some(ds))?;
    let root = files.export_info().unwrap().root;
    let attr = FileSetAttributes {
        mode: Some(0o644),
        ..Default::default()
    };
    let f1 = files
        .create(root, "a.bin", FileKind::File, &attr, None)
        .unwrap();

    // (a)+(e) 500-byte write succeeds and crosses soft_bytes (400).
    let d500 = vec![0x55u8; 500];
    assert_eq!(files.write(f1, 0, &d500).unwrap(), 500);
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 500);
    assert!(node.quota_runtime().soft_warnings_total() >= 1);

    let page = files.readdir_plus(root, 0, 8).unwrap();
    let attrs = page
        .entries
        .iter()
        .find(|entry| entry.inode == f1)
        .unwrap()
        .attrs
        .as_ref()
        .unwrap();
    let mut output = Vec::new();
    assert_eq!(
        files.read_stream(
            f1,
            Some((attrs.generation, attrs.change)),
            0,
            500,
            &mut output
        ),
        Ok(500)
    );
    assert_eq!(output, d500);
    assert_eq!(
        files.write_checked(f1, attrs.generation, attrs.change, 500, &[0; 400]),
        Err(FilesError::NoSpace)
    );
    assert_eq!(
        files.write_group_slices(&[WriteSlice {
            inode: f1,
            offset: 0,
            data: b"abc",
            precondition: None,
        }]),
        Ok(vec![3])
    );
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 500);

    // (b) Appending 400 bytes (500 + 400 = 900 > 800) fails closed with FilesError::NoSpace!
    let d400 = vec![0x66u8; 400];
    assert_eq!(files.write(f1, 500, &d400), Err(FilesError::NoSpace));
    // Streaming replace_file over hard limit fails closed with FilesError::NoSpace!
    let d900 = vec![0x77u8; 900];
    assert_eq!(
        files.replace_file(
            root,
            "b.bin",
            EntryCondition::Missing,
            b"",
            None,
            &mut Cursor::new(&d900),
        ),
        Err(FilesError::NoSpace)
    );
    // Extending file via setattr over hard limit fails closed with FilesError::NoSpace!
    assert_eq!(
        files.setattr(
            f1,
            &FileSetAttributes {
                size: Some(900),
                ..Default::default()
            }
        ),
        Err(FilesError::NoSpace)
    );
    // write_group over hard limit fails closed with Rejected(NoSpace)!
    assert!(matches!(
        files.write_group(&[WriteOp {
            inode: f1,
            offset: 500,
            data: d400.clone(),
            precondition: None,
        }]),
        Err(WriteGroupError::Rejected {
            error: FilesError::NoSpace,
            ..
        })
    ));
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 500);

    // (c) Truncating down to 100 bytes frees 400 bytes -> 600-byte write on second file now succeeds!
    files
        .setattr(
            f1,
            &FileSetAttributes {
                size: Some(100),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 100);
    let d600 = vec![0x88u8; 600];
    files
        .replace_file(
            root,
            "b.bin",
            EntryCondition::Missing,
            b"",
            None,
            &mut Cursor::new(&d600),
        )
        .unwrap();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 700);

    // Unlinking b.bin frees 600 bytes (700 -> 100), allowing a 700-byte write!
    files.remove(root, "b.bin").unwrap();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 100);
    let d700 = vec![0x99u8; 700];
    files
        .replace_file(
            root,
            "c.bin",
            EntryCondition::Missing,
            b"",
            None,
            &mut Cursor::new(&d700),
        )
        .unwrap();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 800);

    node.shutdown()
}

#[test]
fn controller_quota_sync_updates_lifts_and_survives_transient_outage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("quota-ctrl-sync.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    // Build real mTLS CA + controller & agent leaf certs.
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("quota-sync-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 2, PeerRole::Controller, "ctrl-1")?;
    let (agent_cert, agent_key) = sign_leaf(&ca, now, 3, PeerRole::Agent, "agent-quota-1")?;
    let (s3_cert, s3_key) = sign_leaf(&ca, now, 4, PeerRole::GatewayS3, "gw-s3-1")?;

    let pki_dir = dir.path().join("agent-pki");
    write_pki_files_atomic(&pki_dir, &ca_pem, &agent_cert, &agent_key)?;

    // Shared mutable controller state: revision, active quotas, and transient outage toggle.
    let revision = Arc::new(AtomicU64::new(1));
    let outage = Arc::new(AtomicBool::new(false));
    let quotas: Arc<Mutex<Vec<TenantQuota>>> =
        Arc::new(Mutex::new(vec![quota("tenant-bucket", 300, 500)]));

    let rev_h = revision.clone();
    let out_h = outage.clone();
    let quo_h = quotas.clone();
    let ctrl_handler = Arc::new(move |req: ControllerHttpRequest| {
        let rev_h = rev_h.clone();
        let out_h = out_h.clone();
        let quo_h = quo_h.clone();
        Box::pin(async move {
            let rev = rev_h.load(Ordering::Acquire);
            match req.path.as_str() {
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts::test_support::watch_delta_snapshot_body(&req.body, rev, &[], &[])
                        .unwrap(),
                ),
                "/v1/ctrl/heartbeat" => ControllerHttpResponse::binary(
                    200,
                    contracts::controller::binary_codec::encode_heartbeat_batch_reply(
                        &contracts::controller::HeartbeatBatchReply {
                            revision: rev,
                            epoch: 1,
                            server_time_ms: 1_700_000_000_000,
                            domain_revisions: ControlDomainRevisions {
                                quota: rev,
                                ..Default::default()
                            },
                            desired_states: vec![],
                            missing_descriptors: vec![],
                        },
                    )
                    .unwrap(),
                ),
                "/v1/ctrl/ops/runtime-limits" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&json!({
                        "scrub_iops_limits": []
                    }))
                    .unwrap(),
                ),
                "/v1/ctrl/ops/quotas/list" => {
                    if out_h.load(Ordering::Acquire) {
                        return ControllerHttpResponse::json(
                            503,
                            br#"{"error":"transient controller outage"}"#.to_vec(),
                        );
                    }
                    let list = quo_h.lock().clone();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&list).unwrap())
                }
                _ => ControllerHttpResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            }
        })
            as std::pin::Pin<Box<dyn std::future::Future<Output = ControllerHttpResponse> + Send>>
    });

    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(ctrl_handler),
        &ctrl_cert,
        &ctrl_key,
        &ca_pem,
    )?;

    let mut cfg: gamja_agent::AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-quota-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=100\nmax_blocking_workers=2\ndrain_timeout_seconds=10\nbuckets_enabled=true\nshares_enabled=false\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir={:?}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.to_str().unwrap(),
        ctrl_srv.address(),
        pki_dir.to_str().unwrap(),
    ))
    .unwrap();
    cfg.network.metrics_bind = None;
    let node = AgentNode::start(cfg)?;

    let scope = QuotaScope::tenant("tenant-bucket");
    assert!(
        wait_until(5, || node.quota_enforcer().has_scope(&scope)),
        "initial quota rule must be synced from controller on startup"
    );

    let cat = CatalogClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        &ca_pem,
        &s3_cert,
        &s3_key,
    )?;
    let ds = DatasetId(
        cat.create(Create {
            kind: ContainerKind::Bucket,
            name: "tenant-bucket".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?
        .dataset,
    );
    let objs = ObjectClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        1,
        &ca_pem,
        &s3_cert,
        &s3_key,
    )?
    .with_scope("user")?;

    // 1. Initial rule (hard_bytes=500): 400 bytes succeeds, additional 200 bytes fails closed.
    objs.put_object_bytes(ds, "obj1", &[1u8; 400], ObjectCondition::Missing, b"")?;
    assert!(matches!(
        objs.put_object_bytes(ds, "obj2", &[2u8; 200], ObjectCondition::Missing, b""),
        Err(Error::ResourceExhausted(_))
    ));

    // 2. Transient controller outage + revision bump: agent must preserve last-known 500B rule!
    outage.store(true, Ordering::Release);
    revision.fetch_add(1, Ordering::AcqRel);
    thread::sleep(Duration::from_millis(200));
    assert!(node.quota_enforcer().has_scope(&scope));
    assert!(matches!(
        objs.put_object_bytes(ds, "obj2", &[2u8; 200], ObjectCondition::Missing, b""),
        Err(Error::ResourceExhausted(_))
    ));

    // 3. Controller recovers with raised quota (hard_bytes=1200) -> sync retries automatically!
    *quotas.lock() = vec![quota("tenant-bucket", 900, 1_200)];
    outage.store(false, Ordering::Release);
    assert!(
        wait_until(5, || {
            node.quota_enforcer()
                .rule(&scope)
                .and_then(|r| r.hard_bytes)
                == Some(1_200)
        }),
        "raised quota rule must take effect after transient outage clears"
    );
    // Existing usage (400B) is preserved: 400 + 700 = 1100 <= 1200 succeeds, +200 fails closed.
    objs.put_object_bytes(ds, "obj2", &[2u8; 700], ObjectCondition::Missing, b"")?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_100);
    assert!(matches!(
        objs.put_object_bytes(ds, "obj3", &[3u8; 200], ObjectCondition::Missing, b""),
        Err(Error::ResourceExhausted(_))
    ));

    // 4. Lifting quota from controller (empty list + revision bump) removes cap cleanly!
    quotas.lock().clear();
    revision.fetch_add(1, Ordering::AcqRel);
    assert!(
        wait_until(5, || !node.quota_enforcer().has_scope(&scope)),
        "lifted quota rule must be removed on controller sync"
    );
    objs.put_object_bytes(ds, "obj3", &[3u8; 2_000], ObjectCondition::Missing, b"")?;

    node.shutdown()?;
    ctrl_srv.shutdown()
}
