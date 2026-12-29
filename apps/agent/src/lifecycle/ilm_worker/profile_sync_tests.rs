//! Contract tests for fail-closed storage profile startup gating and atomic ILM/profile refresh.

use super::{AgentIlmRuntime, StorageProfileRegistry};
use crate::{
    AgentConfig, AgentNode, catalog::Catalog, config::MicroStoreDiskSettings,
    runtime::microstore_routing::MicroStoreObjectRouter, test_support::replicated_pair::test_pki,
};
use contracts::{
    ObjectService,
    containers::{BucketInstance, Directory, UploadActivity},
    controller::{AgentRecord, ControllerRoute, DiskInventoryRecord},
    object_meta,
    ops::{
        BucketProfileBinding, IlmAction, IlmPolicy, IlmRule, StorageProfile,
        StorageProtectionPolicy, StorageTier,
    },
    replication::ReplicaId,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use parking_lot::Mutex;
use placement::{
    MediaClass,
    replication::{AgentTargetOptions, assign_unique_target_pools, replica_targets_from_agent},
};
use pool::{MicroStoreConfig, MicroStoreRouter, Pool, PrimaryMicroStoreSpec, approval::Owner};
use replication::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::sync::Arc;
use transport::{
    ControllerClient, ControllerHandler, ControllerHttpResponse, MultiplexServices, ServerConfig,
    start_controller_tls,
};
use volume::Limits;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

type Reply = (u16, Vec<u8>);
#[derive(Clone, Default)]
struct Stub {
    profiles: Reply,
    bindings: Reply,
    policies: Reply,
}

fn ok_json<T: serde::Serialize>(v: &T) -> Reply {
    (200, serde_json::to_vec(v).unwrap())
}

fn err_500() -> Reply {
    (500, br#"{"error":"boom"}"#.to_vec())
}

fn spawn_ctrl(state: Arc<Mutex<Stub>>) -> (transport::ServerHandle, ControllerClient) {
    let pki = test_pki();
    let (ca, cert, key) = pki.ctrl_tls();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let state = Arc::clone(&state);
        Box::pin(async move {
            let s = state.lock();
            let (code, body) = match ControllerRoute::from_path(&req.path) {
                Some(ControllerRoute::OpsStorageProfileList) => s.profiles.clone(),
                Some(ControllerRoute::OpsStorageProfileBindingsList) => s.bindings.clone(),
                Some(ControllerRoute::OpsIlmList) => s.policies.clone(),
                _ => (404, br#"{"error":"not_found"}"#.to_vec()),
            };
            ControllerHttpResponse::json(code, body)
        })
    });
    let mux = MultiplexServices::default().with_controller_api(handler);
    let srv = start_controller_tls(
        ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
        mux,
        cert,
        key,
        ca,
    )
    .unwrap();
    let cli =
        ControllerClient::connect_mtls(vec![format!("https://{}", srv.address())], ca, cert, key)
            .unwrap();
    (srv, cli)
}

fn emitted_extents(fabric: &SlabFabric) -> u64 {
    let s = fabric.stats();
    s.raw_extents_emitted
        + s.zero_extents_emitted
        + s.delta_extents_emitted
        + s.zstd_extents_emitted
}

fn mk_stub(p: &StorageProfile, b: &BucketProfileBinding, pol: &IlmPolicy, case: &str) -> Stub {
    let (mut s, bad_p) = (
        Stub {
            profiles: ok_json(&[p]),
            bindings: ok_json(&[b]),
            policies: ok_json(&[pol]),
        },
        StorageProfile {
            disk_class: "".into(),
            ..p.clone()
        },
    );
    match case {
        "prof_500" => s.profiles = err_500(),
        "bind_500" => s.bindings = err_500(),
        "pol_500" => s.policies = err_500(),
        "bad_prof" => s.profiles = ok_json(&[bad_p]),
        "bad_bind" => {
            s.bindings = ok_json(&[BucketProfileBinding {
                bucket_incarnation: "".into(),
                ..b.clone()
            }])
        }
        "bad_pol" => {
            s.policies = ok_json(&[IlmPolicy {
                policy_id: "".into(),
                ..pol.clone()
            }])
        }
        "no_prof" => s.profiles = ok_json(&Vec::<StorageProfile>::new()),
        "new_bind" => {
            s.bindings = ok_json(&[BucketProfileBinding {
                profile_revision: b.profile_revision + 1,
                ..b.clone()
            }])
        }
        _ => {}
    }
    s
}

#[test]
fn enrolled_profile_sync_gates_startup_and_keeps_complete_snapshots() -> Result<()> {
    let (dir, cap, bt) = (
        tempfile::tempdir()?,
        32 << 20,
        Arc::new(BlockTransport::new()),
    );
    let mut targets = Vec::new();
    for n in 1u8..=3 {
        let store = Pool::create_self_contained_image(
            dir.path().join(format!("d{n}.img")),
            cap,
            Limits::default(),
        )?
        .raw_store();
        let disk = DiskInventoryRecord {
            disk_id: format!("n{n}-hot"),
            replica_id: ReplicaId([n; 16]),
            pool_id: model::hex::encode(&store.id()),
            media_class: MediaClass::Nvme,
            disk_class: Some("nvme-hot".into()),
            tier_role: Some("hot".into()),
            labels: [("disk_class".into(), "nvme-hot".into())]
                .into_iter()
                .collect(),
            backing_devices: vec![format!("dev-{n}")],
            capacity_bytes: cap,
            unavailable_bytes: 0,
            healthy: true,
            generation: 1,
        };
        bt.register_container(disk.replica_id, store.block_container());
        let agent: AgentRecord = serde_json::from_value(serde_json::json!({
            "replica_id": disk.replica_id, "pool_id": disk.pool_id, "node_id": format!("n{n}"), "rack": "r1",
            "rpc_addr": "127.0.0.1:7000", "role": "primary", "node_state": "active", "last_heartbeat_ms": 1, "labels": {}, "disks": [disk],
        })).unwrap();
        targets.extend(replica_targets_from_agent(
            &agent,
            AgentTargetOptions::default(),
        )?);
    }
    assign_unique_target_pools(&mut targets)?;
    let fabric = Arc::new(SlabFabric::new(
        SlabConfig::new(targets),
        bt as Arc<dyn ShardTransport>,
    )?);
    let img = dir.path().join("agent.img");
    drop(Pool::create_self_contained_image(
        &img,
        64 << 20,
        Limits::default(),
    )?);
    let owner = Arc::new(Owner::open_for_serving_with_fabric(
        &[img],
        Limits::default(),
        Some(Arc::clone(&fabric)),
    )?);
    let _workers = crate::lifecycle::ApprovalWorkers::start(&[(&owner, 1)])?;
    let router = Arc::new(MicroStoreRouter::open_with_primary_and_fabric(
        PrimaryMicroStoreSpec {
            config: MicroStoreConfig::default(),
            primary_owner: Arc::clone(&owner),
            primary_disk_id: "disk-0".into(),
            primary_media_class: MediaClass::Nvme,
            extra_disks: Vec::new(),
            fabric: Some(Arc::clone(&fabric)),
        },
    )?);
    let mut cfg: AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let cat = Catalog::open(
        Arc::clone(&owner),
        Arc::clone(&router),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let mk_b = |name: &str| {
        cat.create_fixture(crate::test_support::outbox_fixture::create_bucket_req(name))
    };
    let (b1, b2) = (mk_b("bound")?, mk_b("unbound")?);
    let (ds1, inst1, inst2) = (
        DatasetId(b1.dataset),
        b1.bucket_instance()?,
        b2.bucket_instance()?,
    );
    let reg = Arc::new(StorageProfileRegistry::new());
    let obj: Arc<dyn ObjectService> = Arc::new(
        MicroStoreObjectRouter::new(Arc::clone(&router)).with_storage_profiles(
            cat.clone() as Arc<dyn Directory>,
            Arc::clone(&reg),
            Arc::clone(&fabric),
        ),
    );
    let ilm = AgentIlmRuntime::new(
        Arc::clone(&router),
        owner.runtime().clone(),
        cat,
        obj.clone(),
        64,
    )
    .with_storage_profiles(Arc::clone(&reg), Arc::clone(&fabric));

    let mk_p = |rev| StorageProfile {
        profile_id: "hot-rf3".into(),
        revision: rev,
        disk_class: "nvme-hot".into(),
        required_tags: Default::default(),
        strict_tier: true,
        tier_role: StorageTier::Hot,
        protection: StorageProtectionPolicy::Replicated {
            factor: 3,
            write_quorum: 2,
        },
        rf1_risk_ack: None,
        min_distinct_nodes: None,
        updated_at_ms: rev,
    };
    let mk_bind = |inst: BucketInstance, p: &StorageProfile| BucketProfileBinding {
        bucket_name: "bound".into(),
        bucket_incarnation: inst.id(),
        dataset_id: inst.dataset.0,
        owner_generation: inst.owner_generation,
        profile_id: p.profile_id.clone(),
        profile_revision: p.revision,
        binding_revision: p.revision,
        updated_at_ms: p.revision,
    };
    let mk_pol = |id: &str, days| IlmPolicy {
        policy_id: id.into(),
        dataset: "bound".into(),
        updated_at_ms: days as u64,
        rules: vec![IlmRule {
            id: "r1".into(),
            prefix: "".into(),
            enabled: true,
            action: IlmAction::TransitionCold {
                after_days: days,
                target_profile_id: None,
                target_profile_revision: None,
            },
        }],
    };
    let (p1, p2, pol1, pol2) = (mk_p(1), mk_p(2), mk_pol("p-v1", 7), mk_pol("p-v2", 14));
    let (bind1, bind2) = (mk_bind(inst1, &p1), mk_bind(inst1, &p2));
    let state = Arc::new(Mutex::new(Stub::default()));
    let (_srv, ctrl) = spawn_ctrl(Arc::clone(&state));
    let (before_ext, mut errs) = (emitted_extents(&fabric), 0u64);
    let cases = [
        "prof_500", "bind_500", "bad_prof", "bad_bind", "bad_pol", "pol_500", "no_prof", "new_bind",
    ];

    // 1. Pre-sync failures gate writes & transitions with zero default-slab extents or publication.
    for case in cases {
        *state.lock() = mk_stub(&p1, &bind1, &pol1, case);
        errs += 1;
        assert!(
            !ilm.sync_from_controller(&ctrl),
            "pre-sync {case} must fail"
        );
        assert_eq!(
            (
                ilm.stats().controller_sync_errors_total,
                ilm.stats().last_sync_ok_ms
            ),
            (errs, 0),
            "{case}"
        );
        assert!(ilm.policies.load().is_empty(), "{case}");
        assert!(
            matches!(reg.resolve_for_bucket(inst1), Err(Error::OutcomeUnknown(_))),
            "{case}"
        );
        assert!(
            matches!(
                reg.resolve_ilm_cold_destination(Some(inst1), None),
                Err(Error::OutcomeUnknown(_))
            ),
            "{case}"
        );
        assert!(
            obj.put_object_bytes(ds1, "pre.bin", b"data", ObjectCondition::Missing, &[])
                .is_err(),
            "{case}"
        );
        assert!(
            matches!(obj.head_object(ds1, "pre.bin"), Err(Error::NotFound))
                && obj.list_objects(ds1, "", None, 16)?.objects.is_empty()
        );
    }
    assert_eq!(emitted_extents(&fabric), before_ext);

    // 2. Retry succeeds with v1: bound write places onto selected profile; invariants hold.
    let gen_inst = BucketInstance {
        dataset: DatasetId(999),
        revision: 1,
        owner_generation: 2,
    };
    *state.lock() = Stub {
        profiles: ok_json(&[&p1]),
        bindings: ok_json(&[&bind1, &mk_bind(gen_inst, &p1)]),
        policies: ok_json(&[&pol1]),
    };
    assert!(ilm.sync_from_controller(&ctrl));
    let ok_ts = ilm.stats().last_sync_ok_ms;
    assert!(ok_ts > 0 && ilm.stats().controller_sync_errors_total == errs);
    let sp = object_meta::decode_object(
        obj.put_object_bytes(ds1, "ok.bin", b"payload", ObjectCondition::Missing, &[])?
            .info(),
    )?
    .storage_profile
    .unwrap();
    assert_eq!(
        (
            sp.profile_id.as_str(),
            sp.profile_revision,
            sp.disk_class.as_str()
        ),
        ("hot-rf3", 1, "nvme-hot")
    );
    assert!(
        !sp.slab_ids.is_empty()
            && sp.shard_nodes.len() == 3
            && fabric.slab_storage_profile(sp.slab_ids[0]).as_ref() == Some(&p1)
    );
    assert!(reg.resolve_for_bucket(inst2)?.is_none());
    assert!(matches!(
        reg.resolve_for_bucket(BucketInstance {
            owner_generation: 3,
            ..gen_inst
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        reg.get("hot-rf3", Some(9)),
        Err(Error::Conflict(_))
    ));
    let s = StorageProfileRegistry::new();
    s.replace(std::slice::from_ref(&p2), std::slice::from_ref(&bind1))?;
    assert!(matches!(
        s.resolve_for_bucket(inst1),
        Err(Error::Conflict(_))
    ));

    // 3. Failed v2 refresh preserves complete v1 snapshot (no mixed-generation profiles/policies).
    for case in cases {
        *state.lock() = mk_stub(&p2, &bind2, &pol2, case);
        errs += 1;
        assert!(!ilm.sync_from_controller(&ctrl), "refresh {case} must fail");
        assert_eq!(
            (
                ilm.stats().controller_sync_errors_total,
                ilm.stats().last_sync_ok_ms
            ),
            (errs, ok_ts),
            "{case}"
        );
        assert_eq!(
            (
                reg.resolve_for_bucket(inst1)?.unwrap().revision,
                ilm.policies.load()[0].policy_id.as_str()
            ),
            (1, "p-v1"),
            "{case}"
        );
    }

    // 4. Validated empty snapshot and controller-less direct mode keep ordinary writes working.
    *state.lock() = Stub {
        profiles: ok_json(&Vec::<StorageProfile>::new()),
        bindings: ok_json(&Vec::<BucketProfileBinding>::new()),
        policies: ok_json(&Vec::<IlmPolicy>::new()),
    };
    assert!(ilm.sync_from_controller(&ctrl));
    let ord = obj.put_object_bytes(
        DatasetId(b2.dataset),
        "plain.bin",
        b"ok",
        ObjectCondition::Missing,
        &[],
    )?;
    assert!(
        object_meta::decode(&ord.info().application_metadata)?
            .and_then(|m| m.storage_profile)
            .is_none()
    );
    let node_img = dir.path().join("direct.img");
    drop(Pool::create_self_contained_image(
        &node_img,
        64 << 20,
        Limits::default(),
    )?);
    let mut dcfg: AgentConfig = toml::from_str(&format!(
        "devices = [\"{}\"]\nbuckets_enabled = true\ntls_dir = \"{}\"\nrpc_bind = \"127.0.0.1:0\"",
        node_img.display(),
        test_pki().tls_dir_str()
    ))
    .unwrap();
    dcfg.storage.microstore_disks = vec![MicroStoreDiskSettings {
        disk_id: "disk-0".into(),
        control_path: node_img,
        devices: vec![],
        media_class: MediaClass::Nvme,
        disk_class: Some("nvme-hot".into()),
        tier_role: Some(placement::TierRole::Hot),
        labels: Default::default(),
        shards_override: Some(1),
        backing_devices: vec![],
    }];
    let node = AgentNode::start(dcfg)?;
    let db = test_pki().create(
        node.rpc_addr(),
        crate::test_support::outbox_fixture::create_bucket_req("direct"),
    )?;
    test_pki()
        .s3_objects(node.rpc_addr(), "user")?
        .put_object_bytes(
            DatasetId(db.dataset),
            "k",
            b"v",
            ObjectCondition::Missing,
            &[],
        )?;
    node.shutdown()
}

#[test]
fn enrolled_zero_ilm_interval_retries_and_refreshes_bindings() -> Result<()> {
    use contracts::{
        controller::{HeartbeatBatchReply, PlacementPolicyRecord, binary_codec},
        ops::ColdRf1RiskAcknowledgement,
        shield::{ShieldPolicy, ShieldStatusReply},
    };
    use std::time::{Duration, Instant};

    let (dir, rep) = (tempfile::tempdir()?, ReplicaId([7; 16]));
    let img = dir.path().join("enrolled.img");
    let pool_id = model::hex::encode(
        &Pool::create_self_contained_image(&img, 64 << 20, Limits::default())?
            .raw_store()
            .id(),
    );
    let agent: AgentRecord = serde_json::from_value(serde_json::json!({
        "replica_id": rep, "pool_id": pool_id, "node_id": "test-agent-1", "rack": "r1",
        "rpc_addr": "127.0.0.1:7000", "role": "primary", "node_state": "active",
        "last_heartbeat_ms": 1, "labels": {},
        "disks": [{
            "disk_id": "disk-0", "replica_id": rep, "pool_id": pool_id, "media_class": "hdd",
            "disk_class": "hdd-cold", "tier_role": "cold", "labels": {"disk_class": "hdd-cold"},
            "backing_devices": ["dev-0"], "capacity_bytes": 64 << 20, "unavailable_bytes": 0,
            "healthy": true, "generation": 1
        }],
    }))
    .unwrap();
    let empty = ok_json(&Vec::<StorageProfile>::new());
    let init = (
        0u64,
        Stub {
            profiles: empty.clone(),
            bindings: err_500(),
            policies: empty.clone(),
        },
        None::<Reply>,
        0u64,
    );
    let (state, fetches) = (
        Arc::new(Mutex::new(init)),
        Arc::new((Mutex::new((0u64, 0u64)), parking_lot::Condvar::new())),
    );
    let (st, fc, ag) = (Arc::clone(&state), Arc::clone(&fetches), vec![agent]);
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let (st, fc, ag) = (Arc::clone(&st), Arc::clone(&fc), ag.clone());
        Box::pin(async move {
            let reply = |r: Reply| ControllerHttpResponse::json(r.0, r.1);
            match req.path.as_str() {
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts_test_support::watch_delta_snapshot_body(&req.body, 1, &ag, &[])
                        .unwrap(),
                ),
                "/v1/ctrl/heartbeat" => ControllerHttpResponse::binary(
                    200,
                    binary_codec::encode_heartbeat_batch_reply(&HeartbeatBatchReply {
                        revision: 1,
                        epoch: 1,
                        server_time_ms: 1_700_000_000_000,
                        domain_revisions: Default::default(),
                        desired_states: vec![],
                        missing_descriptors: vec![],
                    })
                    .unwrap(),
                ),
                "/v1/ctrl/ops/runtime-limits" => {
                    reply((200, br#"{"scrub_iops_limits":[]}"#.into()))
                }
                "/v1/ctrl/placement-policy/get" => reply(ok_json(&PlacementPolicyRecord {
                    policy_id: "default".into(),
                    ..Default::default()
                })),
                "/v1/ctrl/ops/quotas/list" => reply((200, b"[]".into())),
                "/v1/ctrl/ops/shield/status" => reply(ok_json(&ShieldStatusReply {
                    policy_revision: 1,
                    policy: ShieldPolicy::default(),
                    active_worm_locks: vec![],
                    quarantined_principals: vec![],
                    suspected_alerts_total: 0,
                })),
                "/v1/ctrl/ops/storage-profiles/list" => {
                    let mut s = st.lock();
                    reply(s.2.take().unwrap_or_else(|| {
                        s.3 = s.0;
                        s.1.profiles.clone()
                    }))
                }
                "/v1/ctrl/ops/storage-profiles/bindings/list" => {
                    let s = st.lock().clone();
                    if s.3 == s.0 {
                        let mut g = fc.0.lock();
                        *g = if g.0 == s.0 { (s.0, g.1 + 1) } else { (s.0, 1) };
                        fc.1.notify_all();
                    }
                    reply(s.1.bindings)
                }
                "/v1/ctrl/ops/ilm/list" => reply(st.lock().1.policies.clone()),
                _ => reply((404, br#"{"error":"not_found"}"#.into())),
            }
        })
    });
    let (ca, cert, key) = test_pki().ctrl_tls();
    let srv = start_controller_tls(
        ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
        MultiplexServices::default().with_controller_api(handler),
        cert,
        key,
        ca,
    )?;
    let mut cfg: AgentConfig = toml::from_str(&format!(
        "node_id=\"test-agent-1\"\ndevices=[\"{}\"]\nbuckets_enabled=true\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=100\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir=\"{}\"\n[lifecycle]\nilm_interval_secs=0\nsnapshot_interval_secs=0\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.display(),
        srv.address(),
        test_pki().tls_dir_str(),
    ))
    .unwrap();
    cfg.identity.replica_id = Some(rep);
    cfg.network.metrics_bind = None;
    cfg.storage.microstore_disks = vec![MicroStoreDiskSettings {
        disk_id: "disk-0".into(),
        control_path: img,
        devices: vec![],
        media_class: MediaClass::Hdd,
        disk_class: None,
        tier_role: None,
        labels: Default::default(),
        shards_override: Some(1),
        backing_devices: vec!["dev-0".into()],
    }];
    let node = crate::replicated_pair::before_enrollment(&mut cfg)?;
    let b = test_pki().create(
        node.rpc_addr(),
        crate::test_support::outbox_fixture::create_bucket_req("bound"),
    )?;
    node.shutdown()?;
    let node = AgentNode::start(cfg)?;
    let (ds, inst, obj) = (
        DatasetId(b.dataset),
        b.bucket_instance()?,
        test_pki().s3_objects(node.rpc_addr(), "user")?,
    );
    let mk_p = |rev| StorageProfile {
        profile_id: "cold-rf1".into(),
        revision: rev,
        disk_class: "hdd-cold".into(),
        required_tags: Default::default(),
        strict_tier: true,
        tier_role: StorageTier::Cold,
        protection: StorageProtectionPolicy::Replicated {
            factor: 1,
            write_quorum: 1,
        },
        rf1_risk_ack: Some(ColdRf1RiskAcknowledgement {
            acknowledged: true,
            accepted_by: "ops@gamja".into(),
            accepted_at_ms: Some(1),
        }),
        min_distinct_nodes: None,
        updated_at_ms: rev,
    };
    let (p1, p2) = (mk_p(1), mk_p(2));
    let pol = IlmPolicy {
        policy_id: "exp".into(),
        dataset: "bound".into(),
        updated_at_ms: 1,
        rules: vec![IlmRule {
            id: "r1".into(),
            prefix: "".into(),
            enabled: true,
            action: IlmAction::Expire { after_days: 1 },
        }],
    };
    let bind = |p: &StorageProfile| BucketProfileBinding {
        bucket_name: "bound".into(),
        bucket_incarnation: inst.id(),
        dataset_id: inst.dataset.0,
        owner_generation: inst.owner_generation,
        profile_id: p.profile_id.clone(),
        profile_revision: p.revision,
        binding_revision: p.revision,
        updated_at_ms: p.revision,
    };

    assert!(
        obj.put_object_bytes(ds, "pre.bin", b"data", ObjectCondition::Missing, &[])
            .is_err()
            && matches!(obj.head_object(ds, "pre.bin"), Err(Error::NotFound))
    );
    for (epoch, key, case, next, want, secs, torn) in [
        (1, "v1.bin", "ok", &p1, &p1, 3, Some(empty)),
        (2, "v2.bin", "ok", &p2, &p2, 10, Some(ok_json(&[&p1]))),
        (3, "ret.bin", "bad_bind", &p1, &p2, 10, None),
    ] {
        *state.lock() = (epoch, mk_stub(next, &bind(next), &pol, case), torn, 0);
        let ok = case == "ok";
        let dl = Instant::now() + Duration::from_secs(secs);
        let (mu, cv) = (&fetches.0, &fetches.1);
        let mut g = mu.lock();
        while g.0 < epoch || g.1 < if ok { 1 } else { 2 } {
            let left = dl.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "timed out waiting for scheduled refresh");
            assert!(!cv.wait_for(&mut g, left).timed_out());
        }
        drop(g);
        let sp = loop {
            match obj.put_object_bytes(ds, key, b"ok", ObjectCondition::Any, &[]) {
                Ok(i) => {
                    let sp = object_meta::decode_object(i.info())?
                        .storage_profile
                        .unwrap();
                    if !ok || sp.profile_revision == want.revision || Instant::now() >= dl {
                        break sp;
                    }
                }
                Err(_) if ok && Instant::now() < dl => {}
                Err(err) => return Err(err),
            }
            let _ = cv.wait_for(&mut mu.lock(), Duration::from_millis(50));
        };
        assert_eq!(
            (
                sp.profile_id.as_str(),
                sp.profile_revision,
                sp.disk_class.as_str()
            ),
            ("cold-rf1", want.revision, "hdd-cold"),
            "{key}"
        );
        assert_eq!(
            node.slab_fabric()
                .slab_storage_profile(sp.slab_ids[0])
                .as_ref(),
            Some(want),
            "{key}"
        );
    }
    assert!(obj.head_object(ds, "v1.bin").is_ok());
    node.shutdown()
}
