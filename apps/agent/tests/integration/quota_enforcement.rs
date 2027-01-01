//! End-to-end integration tests for live `TenantQuota` enforcement in `gamja-agent`:
//! - Object writes (`put_object`, `put_object_bytes`, `put_object_once`, overwrite, delete, rename)
//! - File writes (`write`, `write_checked`, `write_group`, `replace_file`, `setattr` grow/truncate, `remove`)
//! - Soft-quota warning counters/logs when crossing `soft_bytes`
//! - Live `gamja-controller` mTLS quota sync (startup, rule update, rule lift, and fail-safe preservation on transient outage)

use super::{base_cfg, sign_leaf, test_pki};
use contracts::{
    ObjectPublication, ObjectService,
    agent::OnlineGcRequest,
    containers::Directory,
    controller::ControlDomainRevisions,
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

pub(super) fn quota(tenant_id: &str, soft_bytes: u64, hard_bytes: u64) -> TenantQuota {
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
    drop(Pool::create_image(&img, 64 << 20, Limits::default())?);

    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    cfg.datasets.shares_enabled = true;
    // The refill below waits on collection, not on its bandwidth limit.
    cfg.gc.bandwidth_mib_s = 4_096;
    let node = AgentNode::start(cfg.clone())?;

    let ds = DatasetId(
        test_pki()
            .create(
                node.rpc_addr(),
                crate::outbox_fixture::create_bucket_req("analytics"),
            )?
            .dataset,
    );
    let objs = test_pki().objects(node.rpc_addr(), 1, "user")?;
    let scope = QuotaScope::bucket("analytics");
    let tag = format!("dataset-{}", ds.0);
    node.quota_runtime().sync_from_quotas(&[
        quota("bucket:analytics", 500, 1_000),
        quota("analytics", 0, 1_000),
        quota(&tag, 0, 1_000),
        quota(&format!("bucket:{tag}"), 0, 1_000),
        quota("tenant:catalog-tenant", 0, 1_000),
        quota("*", 0, 1_000),
        quota("share:analytics", 0, 1_000),
    ])?;

    // (a) Under-quota writes succeed (300 bytes via put_object_bytes, 300 bytes via streaming put_object).
    let a = vec![b'a'; 300];
    objs.put_object_bytes(ds, "k1", &a, ObjectCondition::Missing, b"")?;
    let mut actual = Vec::new();
    objs.get_range(&objs.head_object(ds, "k1")?, 0, a.len() as u64, &mut actual)?;
    assert_eq!(actual, a);
    for reload in [false, true] {
        if reload {
            node.quota_runtime().reload_durable_counters()?;
        }
        for key in [
            &scope,
            &QuotaScope::bucket(&tag),
            &QuotaScope::tenant("catalog-tenant"),
            &QuotaScope::tenant("*"),
        ] {
            assert_eq!(
                node.quota_enforcer().usage(key)?.logical_bytes,
                actual.len() as u64
            );
        }
        for key in [
            QuotaScope::tenant("analytics"),
            QuotaScope::tenant(&tag),
            QuotaScope::volume("analytics"),
        ] {
            assert_eq!(node.quota_enforcer().usage(&key)?.logical_bytes, 0);
        }
    }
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

    // Collection held back across those deletes and reuses of a name changes
    // neither the usage nor what any name reads.
    let visible = || -> Result<Vec<(String, Vec<u8>)>> {
        let mut seen = Vec::new();
        for object in objs.list_objects(ds, "", None, 100)?.objects {
            let mut body = Vec::new();
            objs.get_range(&object, 0, object.size, &mut body)?;
            seen.push((object.key, body));
        }
        Ok(seen)
    };
    let before = visible()?;
    use contracts::agent::AgentAdmin;
    let admin = test_pki().admin(node.rpc_addr())?;
    assert!(admin.trigger_online_gc(Default::default())?.ran);
    assert_eq!(visible()?, before);
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_000);

    use contracts::files::{
        FileKind, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesReadIoPort,
        FilesWriteIoPort,
    };
    let scope = QuotaScope::tenant("catalog-tenant");
    let share = test_pki().create(
        node.rpc_addr(),
        contracts::containers::Create {
            kind: contracts::containers::Kind::Share,
            ..crate::outbox_fixture::create_bucket_req("reports")
        },
    )?;
    let files = test_pki().files(node.rpc_addr(), Some(DatasetId(share.dataset)))?;
    let ino = files.create(
        files.export_info()?.root,
        "report",
        FileKind::File,
        &Default::default(),
        None,
    )?;
    node.quota_runtime()
        .sync_from_quotas(&[quota("catalog-tenant", 0, 1_001)])?;
    let write = || objs.put_object_bytes(ds, "last", b"x", ObjectCondition::Missing, b"");
    let (file, object) = thread::scope(|s| {
        let start = Arc::new(std::sync::Barrier::new(2));
        let other = start.clone();
        let write = &write;
        let object = s.spawn(move || {
            other.wait();
            write()
        });
        start.wait();
        (files.write(ino, 0, b"x"), object.join().unwrap())
    });
    assert_ne!(file.is_ok(), object.is_ok());
    let mut bytes = Vec::new();
    for obj in objs.list_objects(ds, "", None, 100)?.objects {
        objs.get_range(&obj, 0, obj.size, &mut bytes)?;
    }
    let mut read = [0; 1];
    let count = files.read(ino, 0, &mut read)?;
    assert_eq!(bytes.len() + count, 1_001);
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_001);
    objs.delete_object(ds, "k5", ObjectCondition::Any)?;
    assert_eq!(files.write(ino, count as u64, &a)?, a.len());
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_001);
    node.shutdown()?;
    let node = AgentNode::start(cfg)?;
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_001);

    // One request, over the limit with room and then within it without: two
    // answers, and neither books anything.
    let objs = test_pki().objects(node.rpc_addr(), 1, "user")?;
    // 16 KiB of each body is its own and does not compress: the slots of this
    // image end after a few hundred bodies, on any machine, long before the
    // metadata ring does.
    let put = |key: &str, n: u16| {
        let mut body = vec![b'f'; 60 << 10];
        let mut x = u64::from(n) + 1;
        for word in body[..16 << 10].chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            word.copy_from_slice(&x.to_le_bytes());
        }
        objs.put_object_bytes(ds, key, &body, ObjectCondition::Missing, b"")
    };
    let booked = || -> Result<u64> { Ok(node.quota_enforcer().usage(&scope)?.logical_bytes) };
    let refused = || -> Result<String> {
        let before = booked()?;
        let Err(Error::ResourceExhausted(why)) = put("last-of-all", 0) else {
            return Err(Error::corruption("the request was not refused"));
        };
        assert_eq!(booked()?, before);
        Ok(why.into_owned())
    };
    let over_quota = refused()?;
    node.quota_runtime()
        .sync_from_quotas(&[quota("catalog-tenant", 0, 1 << 30)])?;
    let filled = (1..=2_048)
        .take_while(|&n| put(&format!("fill-{n}"), n).is_ok())
        .count() as u16;
    assert!(filled < 2_048, "the disk never filled");
    let full = refused()?;
    assert!(
        over_quota.contains("quota") && full.contains("no free slots"),
        "{over_quota} / {full}"
    );

    // No slot is free: as many new bodies as were deleted fit in the room
    // the old ones held, and then none is free again. Nothing else moves.
    let filled = filled.min(64);
    let kept = || -> Result<Vec<(String, Vec<u8>)>> {
        let mut seen = Vec::new();
        for object in objs.list_objects(ds, "k", None, 100)?.objects {
            let mut body = Vec::new();
            objs.get_range(&object, 0, object.size, &mut body)?;
            seen.push((object.key, body));
        }
        Ok(seen)
    };
    let (names, usage) = (kept()?, booked()?);
    assert!(!names.is_empty());
    for n in 1..=filled {
        objs.delete_object(ds, &format!("fill-{n}"), ObjectCondition::Any)?;
    }
    let admin = test_pki().admin(node.rpc_addr())?;
    let mut again = 1;
    let started = Instant::now();
    while again <= filled {
        match put(&format!("again-{again}"), filled + again) {
            Ok(_) => again += 1,
            Err(err) => {
                assert!(started.elapsed().as_secs() < 30, "{again}/{filled}: {err}");
                let mark_timeout_ms = 20_000;
                admin.trigger_online_gc(OnlineGcRequest {
                    mark_timeout_ms,
                    dry_run: false,
                })?;
            }
        }
    }
    let full = refused()?;
    assert!(full.contains("no free slots"), "{full}");
    assert_eq!(kept()?, names);
    assert_eq!(booked()?, usage);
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
        Arc::new(Mutex::new(vec![quota("bucket:tenant-bucket", 300, 500)]));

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
                    contracts_test_support::watch_delta_snapshot_body(&req.body, rev, &[], &[])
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
                "/v1/ctrl/ops/ilm/list"
                | "/v1/ctrl/ops/storage-profiles/list"
                | "/v1/ctrl/ops/storage-profiles/bindings/list" => {
                    ControllerHttpResponse::json(200, b"[]".to_vec())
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
    let node = super::replicated_pair::before_enrollment(&mut cfg)?;
    let cat = CatalogClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        &ca_pem,
        &ctrl_cert,
        &ctrl_key,
    )?;
    let ds = DatasetId(
        cat.create(super::replicated_pair::reserved(
            &contracts::table::PlatformTableClient::from_unified(node.table_router().unwrap()),
            crate::outbox_fixture::create_bucket_req("tenant-bucket"),
        )?)?
        .dataset,
    );
    node.shutdown()?;
    let node = AgentNode::start(cfg)?;

    let scope = QuotaScope::bucket("tenant-bucket");
    assert!(
        wait_until(5, || node.quota_enforcer().has_scope(&scope)),
        "initial quota rule must be synced from controller on startup"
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
    *quotas.lock() = vec![quota("bucket:tenant-bucket", 900, 1_200)];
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
