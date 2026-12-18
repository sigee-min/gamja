//! End-to-end deterministic & live-controller integration tests for `gamja-agent`
//! background ILM policy execution (`AgentIlmRuntime`) and scheduled snapshots
//! (`AgentSnapshotRuntime`).

use super::{base_cfg, env_cfg, sign_leaf, test_pki};
use contracts::{
    ObjectService,
    containers::{Create, Directory, Kind as ContainerKind},
    controller::ControlDomainRevisions,
    object_meta::{self, ObjectMeta, S3_METADATA_VERSION},
    ops::{IlmAction, IlmPolicy, IlmRule, QuotaRule, SnapshotSchedule, TenantQuota},
    security_shield::WormLockTarget,
};
use gamja_agent::AgentNode;
use model::{DatasetId, Error, ObjectCondition, Result, time::now_secs};
use parking_lot::Mutex;
use pki::{CaAuthority, PeerRole};
use pool::{Pool, QuotaScope, SealWormSnapshotReq, quota_ilm::MS_PER_DAY};
use serde_json::json;
use std::{
    collections::BTreeMap,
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

fn encode_meta(modified_secs: u64, extra: &[(&str, &str)]) -> Vec<u8> {
    object_meta::encode(&ObjectMeta {
        checksums: BTreeMap::new(),
        content_encoding: None,
        content_type: "application/octet-stream".into(),
        etag: format!("etag-{modified_secs}"),
        metadata: extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        modified: modified_secs,
        sse_kms: None,
        version: S3_METADATA_VERSION,
    })
    .unwrap()
}

fn wait_until(timeout_secs: u64, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    pred()
}

#[test]
fn ilm_worker_expires_old_objects_transitions_cold_and_protects_internal_and_worm_locks()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ilm-worker.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    cfg.lifecycle.ilm_interval_secs = 0;
    cfg.lifecycle.snapshot_interval_secs = 0;
    let node = AgentNode::start(cfg)?;

    // Install a tenant quota on "logs" so we also verify ILM deletions free quota usage.
    node.quota_runtime().sync_from_quotas(&[TenantQuota {
        tenant_id: "logs".into(),
        limits: QuotaRule {
            soft_bytes: 50_000,
            hard_bytes: 100_000,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }])?;

    let cat = test_pki().catalog(node.rpc_addr())?;
    let ds_logs = DatasetId(
        cat.create(Create {
            kind: ContainerKind::Bucket,
            name: "logs".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?
        .dataset,
    );
    let ds_vault = DatasetId(
        cat.create(Create {
            kind: ContainerKind::Bucket,
            name: "vault".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?
        .dataset,
    );
    let objs = test_pki().objects(node.rpc_addr(), 1, "user")?;

    let base_secs = 1_700_000_000u64;
    let now_ms = base_secs * 1000;
    let day_secs = 86_400u64;

    // 1. Expired matching object (age 40d >= 30d) -> must be deleted.
    objs.put_object_bytes(
        ds_logs,
        "logs/expired.log",
        &vec![b'e'; 400],
        ObjectCondition::Missing,
        &encode_meta(base_secs - 40 * day_secs, &[]),
    )?
    .into_info();
    // 2. Non-expired matching object (age 5d < 30d) -> must remain untouched.
    objs.put_object_bytes(
        ds_logs,
        "logs/fresh.log",
        b"fresh-log",
        ObjectCondition::Missing,
        &encode_meta(base_secs - 5 * day_secs, &[]),
    )?
    .into_info();
    // 3. Old non-matching object -> must remain untouched.
    objs.put_object_bytes(
        ds_logs,
        "other/old.bin",
        b"other-old",
        ObjectCondition::Missing,
        &encode_meta(base_secs - 40 * day_secs, &[]),
    )?
    .into_info();
    // 4. Cold-transition object (age 15d >= 7d) -> must remain readable + marked cold durably.
    let cold_info = objs
        .put_object_bytes(
            ds_logs,
            "archive/data.parquet",
            b"parquet-payload",
            ObjectCondition::Missing,
            &encode_meta(base_secs - 15 * day_secs, &[]),
        )?
        .into_info();
    // 5. Internal system key (age 90d) -> must be strictly skipped even under wildcard rule.
    objs.put_object_bytes(
        ds_logs,
        "_gamja_ops/internal.state",
        b"internal-ops",
        ObjectCondition::Missing,
        &encode_meta(base_secs - 90 * day_secs, &[]),
    )?
    .into_info();
    // 6. Active S3 Object Lock legal-hold object (age 40d) -> must remain untouched.
    objs.put_object_bytes(
        ds_logs,
        "logs/legal-hold.log",
        b"legal-hold",
        ObjectCondition::Missing,
        &encode_meta(
            base_secs - 40 * day_secs,
            &[("x-amz-object-lock-legal-hold", "ON")],
        ),
    )?
    .into_info();
    // 7. Timed object-level WORM retention (retains until now_ms + 1 day) -> skipped at now_ms,
    //    then expired once retention elapses.
    let retain_until_ms = now_ms + MS_PER_DAY;
    objs.put_object_bytes(
        ds_logs,
        "logs/worm-timed.log",
        b"timed-worm",
        ObjectCondition::Missing,
        &encode_meta(
            base_secs - 40 * day_secs,
            &[("x-gamja-worm-retain-until-ms", &retain_until_ms.to_string())],
        ),
    )?
    .into_info();
    // 8. Prefix-scoped WormLockStore lock on `logs/worm-prefix/` (retains for 3600s).
    objs.put_object_bytes(
        ds_logs,
        "logs/worm-prefix/sealed.log",
        b"worm-store-protected",
        ObjectCondition::Missing,
        &encode_meta(base_secs - 40 * day_secs, &[]),
    )?
    .into_info();
    // 9. Bucket-scoped WormLockStore lock on `vault` (retains for 7200s).
    objs.put_object_bytes(
        ds_vault,
        "vault/old.csv",
        b"vault-protected",
        ObjectCondition::Missing,
        &encode_meta(base_secs - 40 * day_secs, &[]),
    )?
    .into_info();

    let worm = node.microstore_router().primary_shard().worm_lock_store();
    let base_gen = worm.capture_baseline_snapshot()?;
    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "worm-prefix-1".into(),
        target: WormLockTarget {
            scope: "bucket:logs/logs/worm-prefix/".into(),
            snapshot_id: "snap-prefix-1".into(),
            branch_id: None,
            base_generation: base_gen,
            principal_id: "user:auditor".into(),
            reason: "compliance lock".into(),
        },
        sealed_at_ms: now_ms,
        retain_secs: 3600,
        sealed_by: "shield".into(),
        objects: vec![],
        pinned_receipts: vec![],
    })?;
    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "worm-vault-1".into(),
        target: WormLockTarget {
            scope: "bucket:vault".into(),
            snapshot_id: "snap-vault-1".into(),
            branch_id: None,
            base_generation: base_gen,
            principal_id: "user:auditor".into(),
            reason: "bucket compliance lock".into(),
        },
        sealed_at_ms: now_ms,
        retain_secs: 7200,
        sealed_by: "shield".into(),
        objects: vec![],
        pinned_receipts: vec![],
    })?;

    let quota_before = node
        .quota_enforcer()
        .usage(&QuotaScope::tenant("logs"))?
        .logical_bytes;

    node.ilm_runtime().sync_policies(&[
        IlmPolicy {
            policy_id: "logs-policy".into(),
            dataset: "logs".into(),
            rules: vec![
                IlmRule {
                    id: "expire-logs-30d".into(),
                    prefix: "logs/".into(),
                    action: IlmAction::Expire { after_days: 30 },
                    enabled: true,
                },
                IlmRule {
                    id: "cold-archive-7d".into(),
                    prefix: "archive/".into(),
                    action: IlmAction::TransitionCold { after_days: 7 },
                    enabled: true,
                },
                IlmRule {
                    id: "expire-internal-attempt".into(),
                    prefix: "_gamja_ops/".into(),
                    action: IlmAction::Expire { after_days: 1 },
                    enabled: true,
                },
                IlmRule {
                    id: "disabled-expire".into(),
                    prefix: "other/".into(),
                    action: IlmAction::Expire { after_days: 1 },
                    enabled: false,
                },
            ],
            updated_at_ms: now_ms,
        },
        IlmPolicy {
            policy_id: "vault-policy".into(),
            dataset: "vault".into(),
            rules: vec![IlmRule {
                id: "expire-vault-1d".into(),
                prefix: "".into(),
                action: IlmAction::Expire { after_days: 1 },
                enabled: true,
            }],
            updated_at_ms: now_ms,
        },
    ])?;

    // Tick 1 at `now_ms`: expires ONLY `logs/expired.log`, transitions `archive/data.parquet`,
    // and skips internal key + all 4 active WORM-locked objects.
    let r1 = node.ilm_runtime().tick_at(now_ms, None)?;
    assert_eq!(r1.policies_evaluated, 2);
    assert_eq!(r1.expired_objects, 1);
    assert_eq!(r1.expired_bytes, 400);
    assert_eq!(r1.transitioned_objects, 1);
    assert_eq!(r1.skipped_internal, 1);
    assert_eq!(r1.skipped_worm, 4);

    assert!(matches!(
        objs.head_object(ds_logs, "logs/expired.log"),
        Err(Error::NotFound)
    ));
    for intact in [
        "logs/fresh.log",
        "other/old.bin",
        "archive/data.parquet",
        "_gamja_ops/internal.state",
        "logs/legal-hold.log",
        "logs/worm-timed.log",
        "logs/worm-prefix/sealed.log",
    ] {
        assert!(
            objs.head_object(ds_logs, intact).is_ok(),
            "expected '{intact}' to remain untouched"
        );
    }
    assert!(objs.head_object(ds_vault, "vault/old.csv").is_ok());
    assert!(node.ilm_runtime().is_marked_cold(
        ds_logs,
        "archive/data.parquet",
        cold_info.version
    )?);

    // Quota usage must have decreased by the 400-byte expired object.
    let quota_after = node
        .quota_enforcer()
        .usage(&QuotaScope::tenant("logs"))?
        .logical_bytes;
    assert_eq!(quota_before - quota_after, 400);

    // Tick 2 at same timestamp: `archive/data.parquet` is already Cold (idempotent, 0 transitions).
    let r2 = node.ilm_runtime().tick_at(now_ms, None)?;
    assert_eq!(r2.expired_objects, 0);
    assert_eq!(r2.transitioned_objects, 0);

    // Tick 3 after 2 days: timed WORM locks (3600s, 7200s, 1d) have expired, so those 3 objects
    // now expire while legal-hold, fresh (now 7d < 30d), other, and internal remain untouched!
    let r3 = node.ilm_runtime().tick_at(now_ms + 2 * MS_PER_DAY, None)?;
    assert_eq!(r3.expired_objects, 3);
    assert!(matches!(
        objs.head_object(ds_logs, "logs/worm-timed.log"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        objs.head_object(ds_logs, "logs/worm-prefix/sealed.log"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        objs.head_object(ds_vault, "vault/old.csv"),
        Err(Error::NotFound)
    ));
    assert!(objs.head_object(ds_logs, "logs/legal-hold.log").is_ok());
    assert!(objs.head_object(ds_logs, "logs/fresh.log").is_ok());
    assert!(
        objs.head_object(ds_logs, "_gamja_ops/internal.state")
            .is_ok()
    );

    let stats = node.ilm_runtime().stats();
    assert_eq!(stats.ticks_total, 3);
    assert_eq!(stats.expired_objects_total, 4);
    assert_eq!(stats.transitioned_objects_total, 1);

    node.shutdown()
}

#[test]
fn live_controller_mtls_background_ilm_and_snapshot_workers_and_outage_resilience() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("lifecycle-ctrl-sync.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    // Verify lifecycle env overrides parse cleanly.
    let parsed_env = env_cfg(&[
        ("GAMJA_DEVICES", img.to_str().unwrap()),
        ("GAMJA_TLS_DIR", test_pki().tls_dir_str()),
        ("GAMJA_ILM_INTERVAL_SECS", "15"),
        ("GAMJA_ILM_BATCH_SIZE", "64"),
        ("GAMJA_SNAPSHOT_INTERVAL_SECS", "30"),
    ])?;
    assert_eq!(
        (
            parsed_env.lifecycle.ilm_interval_secs,
            parsed_env.lifecycle.ilm_batch_size,
            parsed_env.lifecycle.snapshot_interval_secs
        ),
        (15, 64, 30)
    );

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("lifecycle-sync-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 2, PeerRole::Controller, "ctrl-1")?;
    let (agent_cert, agent_key) = sign_leaf(&ca, now, 3, PeerRole::Agent, "agent-lifecycle-1")?;
    let (s3_cert, s3_key) = sign_leaf(&ca, now, 4, PeerRole::GatewayS3, "gw-s3-1")?;

    let pki_dir = dir.path().join("agent-pki");
    write_pki_files_atomic(&pki_dir, &ca_pem, &agent_cert, &agent_key)?;

    let revision = Arc::new(AtomicU64::new(1));
    let outage = Arc::new(AtomicBool::new(false));
    let ilm_policies: Arc<Mutex<Vec<IlmPolicy>>> = Arc::new(Mutex::new(vec![IlmPolicy {
        policy_id: "live-ilm".into(),
        dataset: "live-bucket".into(),
        rules: vec![IlmRule {
            id: "expire-7d".into(),
            prefix: "logs/".into(),
            action: IlmAction::Expire { after_days: 7 },
            enabled: true,
        }],
        updated_at_ms: now * 1000,
    }]));
    let snap_schedules: Arc<Mutex<Vec<SnapshotSchedule>>> =
        Arc::new(Mutex::new(vec![SnapshotSchedule {
            schedule_id: "live-snap".into(),
            dataset: "live-bucket".into(),
            interval_secs: 1,
            keep_last: 2,
            max_age_secs: 0,
            enabled: true,
            last_run_ms: None,
        }]));

    let rev_h = revision.clone();
    let out_h = outage.clone();
    let ilm_h = ilm_policies.clone();
    let snap_h = snap_schedules.clone();
    let ctrl_handler = Arc::new(move |req: ControllerHttpRequest| {
        let rev_h = rev_h.clone();
        let out_h = out_h.clone();
        let ilm_h = ilm_h.clone();
        let snap_h = snap_h.clone();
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
                            server_time_ms: now * 1000,
                            domain_revisions: ControlDomainRevisions::default(),
                            desired_states: vec![],
                            missing_descriptors: vec![],
                        },
                    )
                    .unwrap(),
                ),
                "/v1/ctrl/ops/runtime-limits" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&json!({ "scrub_iops_limits": [] })).unwrap(),
                ),
                "/v1/ctrl/ops/quotas/list" => ControllerHttpResponse::json(200, b"[]".to_vec()),
                "/v1/ctrl/ops/ilm/list" => {
                    if out_h.load(Ordering::Acquire) {
                        return ControllerHttpResponse::json(
                            503,
                            br#"{"error":"transient outage"}"#.to_vec(),
                        );
                    }
                    let list = ilm_h.lock().clone();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&list).unwrap())
                }
                "/v1/ctrl/ops/backups/schedule/list" => {
                    if out_h.load(Ordering::Acquire) {
                        return ControllerHttpResponse::json(
                            503,
                            br#"{"error":"transient outage"}"#.to_vec(),
                        );
                    }
                    let list = snap_h.lock().clone();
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
        "node_id=\"agent-lifecycle-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=200\nmax_blocking_workers=2\ndrain_timeout_seconds=10\nbuckets_enabled=true\nshares_enabled=false\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir={:?}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[lifecycle]\nilm_interval_secs=1\nilm_batch_size=128\nsnapshot_interval_secs=1\n",
        img.to_str().unwrap(),
        ctrl_srv.address(),
        pki_dir.to_str().unwrap(),
    ))
    .unwrap();
    cfg.network.metrics_bind = None;

    // Disabling periodic work must not suppress the initial controller refresh.
    let mut disabled = cfg.clone();
    disabled.lifecycle.ilm_interval_secs = 0;
    disabled.lifecycle.snapshot_interval_secs = 0;
    let idle = AgentNode::start(disabled)?;
    assert_eq!(idle.ilm_runtime().active_policies(), *ilm_policies.lock());
    assert_eq!(
        idle.snapshot_runtime().active_schedules(),
        *snap_schedules.lock()
    );
    assert_eq!(idle.ilm_runtime().stats().ticks_total, 0);
    assert_eq!(idle.snapshot_runtime().stats().ticks_total, 0);
    idle.shutdown()?;

    let node = AgentNode::start(cfg)?;

    let ds = DatasetId(
        CatalogClient::with_tls(
            ClientConfig::mtls(node.rpc_addr()),
            &ca_pem,
            &s3_cert,
            &s3_key,
        )?
        .create(Create {
            kind: ContainerKind::Bucket,
            name: "live-bucket".into(),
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

    // Upload expired object (10 days old) + fresh object (current timestamp).
    objs.put_object_bytes(
        ds,
        "logs/stale.log",
        b"stale-payload",
        ObjectCondition::Missing,
        &encode_meta(now.saturating_sub(10 * 86_400), &[]),
    )?
    .into_info();
    objs.put_object_bytes(
        ds,
        "logs/current.log",
        b"current-payload",
        ObjectCondition::Missing,
        &encode_meta(now, &[]),
    )?
    .into_info();

    // Background ILM worker must automatically delete `logs/stale.log` while keeping `logs/current.log`.
    assert!(
        wait_until(8, || matches!(
            objs.head_object(ds, "logs/stale.log"),
            Err(Error::NotFound)
        )),
        "background ILM worker must delete expired object"
    );
    assert!(objs.head_object(ds, "logs/current.log").is_ok());

    // Background snapshot scheduler must automatically create snapshots AND prune beyond keep_last=2.
    assert!(
        wait_until(8, || {
            let stats = node.snapshot_runtime().stats();
            stats.snapshots_created_total >= 3 && stats.snapshots_pruned_total >= 1
        }),
        "background snapshot worker must create >=3 snapshots and prune oldest beyond keep_last=2"
    );
    assert!(
        node.snapshot_runtime()
            .list_schedule_snapshots("live-snap")?
            .len()
            <= 2
    );

    // Transient controller outage: workers must log + increment error counters and preserve last-known rules.
    outage.store(true, Ordering::Release);
    assert!(
        wait_until(6, || {
            node.ilm_runtime().stats().controller_sync_errors_total >= 1
                && node.snapshot_runtime().stats().controller_sync_errors_total >= 1
        }),
        "transient controller outage must be tracked fail-safely"
    );
    assert_eq!(node.ilm_runtime().active_policies().len(), 1);
    assert_eq!(node.snapshot_runtime().active_schedules().len(), 1);

    // Clean shutdown must honor ShutdownSignal promptly without hanging.
    node.shutdown()?;
    ctrl_srv.shutdown()
}
