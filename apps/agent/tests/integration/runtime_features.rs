//! Consolidated `apps/agent` runtime feature tests:
//! zero-knob tuning, telemetry ring, MicroStore, scrubber, parallel RPO=0 promotion,
//! Object/Table/Block CoW branches, Ransomware Shield, and P2 Auto-RAG.

use super::{base_cfg, bind_ephemeral_listeners, j, test_pki};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, MaintenanceKind},
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    controller::ClusterMapEpoch,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    routing::{OwnerEpoch, ShardId},
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{MemoryLimits, MicroStoreDiskSettings, resolve_zero_knob_limits_from},
    lifecycle::{AsyncPromotionReporter, promote_groups_parallel},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use pool::{DiskSpec, Pool, TELEMETRY_RING_CAPACITY_BYTES};
use std::{
    fs,
    net::SocketAddr,
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

pub(super) fn seed_rag_owner(
    node: &AgentNode,
    c: &contracts::containers::Container,
    namespace: &str,
) -> Result<()> {
    let table_router = node.table_router().unwrap();
    use contracts::{
        containers::ownership::{BucketOwnerRecord, BucketOwnerState, bucket_owner_s3_key},
        table::{
            AttributeValue, PutItemReq, ReturnValues, TableId, TablePort,
            platform_specs::auth_resource_policies_spec,
        },
    };
    let table_id = TableId(882);
    let runtime = table_router.engine_for_table(table_id)?;
    runtime.create_table(&auth_resource_policies_spec().to_table_schema(table_id, 1)?)?;
    let owner = BucketOwnerRecord {
        bucket: c.name.clone(),
        owner_namespace: namespace.into(),
        bucket_id: Some(c.bucket_instance_id()),
        generation: c.bucket_instance().owner_generation,
        creation_token: c.creation_token.clone(),
        state: BucketOwnerState::Active,
        publication: None,
        attempt_id: None,
        lease_expires_at_ms: None,
        created_at: 1,
    };
    runtime.put_item(&PutItemReq {
        table_id,
        item: [
            ("pk".into(), AttributeValue::S("other".into())),
            ("sk".into(), AttributeValue::S(bucket_owner_s3_key(&c.name))),
            (
                "val".into(),
                AttributeValue::B(serde_json::to_vec(&owner).unwrap()),
            ),
        ]
        .into_iter()
        .collect(),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < dl {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    f()
}

#[test]
fn agent_zero_knob_telemetry_ring_microstore_and_scrubber() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ops.img");
    let lim = Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_image(&img, 32 << 20, lim.clone())?);

    let mut cfg = base_cfg(&img, false);
    cfg.limits = MemoryLimits {
        memory_bytes: Some(32 << 20),
        ..MemoryLimits::default()
    };
    cfg.datasets.buckets_enabled = true;
    // Exercise the manual pass in isolation: the periodic scrubber can enter
    // maintenance on its jittered schedule during the subsequent status RPC.
    cfg.gc.scrub_interval_secs = 0;
    (cfg.storage.media_class, cfg.storage.nvme_shards_per_disk) = (MediaClass::Nvme, 3);
    cfg.storage.microstore_disks = vec![
        MicroStoreDiskSettings {
            disk_id: "hdd-0".into(),
            control_path: dir.path().join("hdd0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            disk_class: None,
            tier_role: None,
            labels: Default::default(),
            shards_override: Some(4),
            backing_devices: vec!["phys-hdd-0".into()],
        },
        MicroStoreDiskSettings {
            disk_id: "nvme-0".into(),
            control_path: dir.path().join("nvme0"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            disk_class: None,
            tier_role: None,
            labels: Default::default(),
            shards_override: None,
            backing_devices: vec!["phys-nvme-0".into()],
        },
    ];
    let res = resolve_zero_knob_limits_from(16 << 30, 8, 4, Some(8 << 30), &cfg, &lim);
    assert!(
        res.hardware.effective_ram_bytes == 8 << 30
            && res.max_connections >= 64
            && (res.scrub_iops_cap, res.background_worker_threads) == (2_000, 8)
    );
    let mut ovc = cfg.clone();
    (
        ovc.storage.max_connections,
        ovc.storage.scrub_iops_cap,
        ovc.storage.background_worker_threads,
    ) = (Some(222), Some(444), Some(6));
    let ov = resolve_zero_knob_limits_from(16 << 30, 8, 4, None, &ovc, &lim);
    assert_eq!(
        (
            ov.max_connections,
            ov.scrub_iops_cap,
            ov.background_worker_threads
        ),
        (222, 444, 6)
    );

    gamja_agent::test_support::create_storage_images(&cfg, 64 << 20)?;
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);
    assert_eq!(
        node.microstore_shard_for_key(b"k").shard_id,
        router.shard_for_key(b"k").shard_id
    );
    let disk = DiskSpec {
        disk_id: "nvme-1".into(),
        control_path: dir.path().join("nvme1"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: None,
    };
    pool::microstore::create_missing_images(
        router.config(),
        std::slice::from_ref(&disk),
        64 << 20,
    )?;
    let added = node.add_microstore_disk(disk)?;
    assert_eq!((added.len(), router.shards().len()), (3, 7));

    assert!(
        node.telemetry_ring().unwrap().capacity_bytes() == TELEMETRY_RING_CAPACITY_BYTES
            && node.sample_telemetry_once()?.flushed_1m > 0
    );
    let admin = test_pki().admin(node.rpc_addr())?;
    {
        let _g = node.maintenance_tracker().enter(MaintenanceKind::Scrub);
        assert!(
            admin
                .status()?
                .in_flight_maintenance
                .contains(&MaintenanceKind::Scrub)
        );
    }
    let srep = node.trigger_scrub()?;
    let maintenance = admin.status()?.in_flight_maintenance;
    assert!(
        maintenance.is_empty(),
        "in-flight maintenance: {maintenance:?}"
    );
    assert_eq!(srep.corruptions_detected, 0, "{srep:?}");
    assert!(
        srep.events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed"),
        "{srep:?}"
    );
    node.shutdown()
}

#[test]
fn agent_parallel_rpo_zero_quorum_promotion_with_stale_primary_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (lim, wid) = (
        Limits::for_memory_budget(32 << 20)?,
        test_pki().csi_writer_id(),
    );
    let mk_rep = |i| {
        let mut b = [0u8; 16];
        (b[0], b[15]) = (1, i);
        ReplicaId(b)
    };
    let grp = {
        let mut b = [0u8; 16];
        (b[0], b[15]) = (1, 1);
        ReplicaGroupId(b)
    };
    let acc1 = Access {
        volume: VolumeId([1; 16]),
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: wid,
        },
    };

    let listeners = bind_ephemeral_listeners(3);
    let a: Vec<SocketAddr> = listeners
        .iter()
        .map(transport::PreboundListener::addr)
        .collect();
    let mut ns: Vec<(ReplicaId, SocketAddr, AgentNode)> = (1u8..=3).zip(listeners).map(|(i, listener)| {
        let root = dir.path().join(format!("g1-n{i}"));
        fs::create_dir_all(&root).unwrap();
        let img = root.join("pool.img");
        {
            let blk = Pool::create_image(&img, 32 << 20, lim.clone()).unwrap().offline_block_owner(ShardId(1));
            blk.create(VolumeId([1; 16]), OwnerEpoch(1), (16 * SECTOR_BYTES) as u64).unwrap();
            blk.grant(VolumeId([1; 16]), OwnerEpoch(1), Attachment { generation: 1, writer: wid }).unwrap();
        }
        let peers: String = (1u8..=3).filter(|&p| p != i).map(|p| format!("\n[[replication.peers]]\nreplica_id=\"{}\"\nnode=\"g1-node-{p}\"\nrack=\"rack-{p}\"\naddress=\"{}\"\nquorum=true\n", mk_rep(p).to_hex(), a[(p - 1) as usize])).collect();
        let role = if i == 1 { "primary" } else { "follower" };
        let mut cfg: AgentConfig = toml::from_str(&format!(
            "node_id=\"g1-node-{i}\"\nrack=\"rack-{i}\"\nreplica_id=\"{}\"\ndevices=[{:?}]\nrpc_bind=\"{}\"\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=false\nshares_enabled=false\n[limits]\nmemory_bytes={}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[ec]\nauto_seal_enabled=false\nauto_seal_interval_secs=0\norphan_scrub_interval_secs=0\n[block]\nshard=1\n[replication]\nreplica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"{role}\"\nterm=1\ncatchup_directory={:?}\nmax_catchup_bytes={}\nrpc_timeout_ms=1000\n[replication.reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n{peers}",
            mk_rep(i).to_hex(), img.to_str().unwrap(), a[(i - 1) as usize], test_pki().tls_dir_str(), 32u64 << 20, mk_rep(i).to_hex(), grp.to_hex(), root.join("catchup").to_str().unwrap(), 16u64 << 20
        )).unwrap();
        cfg.network.metrics_bind = None;
        let n = AgentNode::start_with_listener(cfg, listener).unwrap();
        (mk_rep(i), n.rpc_addr(), n)
    }).collect();

    let (cli, p) = (test_pki().block(ns[0].1)?, vec![0xA5; SECTOR_BYTES]);
    cli.write(acc1, 0, &p)?;
    cli.write(acc1, SECTOR_BYTES as u64, &p)?;
    cli.flush(acc1)?;
    assert!(wait_for(3, || ns[1..].iter().all(|(_, _, n)| n
        .agent_admin()
        .status()
        .unwrap()
        .applied_order
        >= 2)));

    let old1 = ns.remove(0).2;
    let (r1, a1) = (old1.replica_id(), old1.rpc_addr());
    let epoch = ClusterMapEpoch {
        epoch: 2,
        revision: 10,
        min_term: 2,
        decision_group: None,
        unavailable_replicas: vec![r1],
        replica_groups: vec![],
        agents: vec![j(&format!(
            r#"{{"replica_id":"{}","pool_id":"{}","node_id":"g1-node-1","rack":"rack-1","rpc_addr":"{a1}","role":"primary","node_state":"fenced","labels":{{}},"last_heartbeat_ms":1000}}"#,
            r1.to_hex(),
            "01".repeat(16)
        ))],
    };
    assert!(
        old1.replication_cluster()
            .unwrap()
            .promote_from_cluster_epoch(&epoch)?
            .is_none()
    );
    assert!(matches!(
        test_pki()
            .block(a1)?
            .write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x5A; SECTOR_BYTES]),
        Err(Error::Conflict(_))
    ));
    old1.shutdown()?;

    let (ba, bb) = (
        vec![ns[0].2.replication_cluster().unwrap().clone()],
        vec![ns[1].2.replication_cluster().unwrap().clone()],
    );
    let (ra, rb) = thread::scope(|s| {
        (
            s.spawn(|| promote_groups_parallel(&ba, &epoch))
                .join()
                .unwrap(),
            s.spawn(|| promote_groups_parallel(&bb, &epoch))
                .join()
                .unwrap(),
        )
    });
    assert!(ra.failures.is_empty() && rb.failures.is_empty());
    let os: Vec<_> = ra.outcomes.iter().chain(&rb.outcomes).collect();
    assert!(
        os.len() == 2
            && os.iter().filter(|o| o.promoted_locally).count() == 1
            && os
                .iter()
                .all(|o| o.new_term == AuthorityTerm(2) && o.durable_order >= 2)
    );
    let reporter = AsyncPromotionReporter::new();
    reporter.submit_async(ra).join().unwrap();
    assert_eq!(reporter.drain_reports()[0].epoch, 2);

    let np = ns
        .iter()
        .find(|(_, _, n)| n.agent_admin().status().unwrap().role == ReplicaRole::Primary)
        .unwrap()
        .1;
    let ncli = test_pki().block(np)?;
    let mut got = vec![0u8; SECTOR_BYTES];
    ncli.read(acc1, 0, &mut got)?;
    assert_eq!(got, vec![0xA5; SECTOR_BYTES]);
    ncli.write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x7E; SECTOR_BYTES])?;
    ncli.flush(acc1)?;
    for (_, _, n) in ns {
        n.shutdown()?;
    }
    Ok(())
}

#[test]
fn self_contained_multidisk_7000_routing_and_per_disk_fencing_isolation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("primary.img");
    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    cfg.storage.microstore_disks = vec![
        MicroStoreDiskSettings {
            disk_id: "disk-0".into(),
            control_path: dir.path().join("disk-0.img"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            disk_class: None,
            tier_role: None,
            labels: Default::default(),
            shards_override: Some(1),
            backing_devices: vec!["phys-0".into()],
        },
        MicroStoreDiskSettings {
            disk_id: "disk-1".into(),
            control_path: dir.path().join("disk-1.img"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            disk_class: None,
            tier_role: None,
            labels: Default::default(),
            shards_override: Some(1),
            backing_devices: vec!["phys-1".into()],
        },
    ];

    gamja_agent::test_support::create_storage_images(&cfg, 64 << 20)?;
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 2);

    // Zero sidecars (.slab / .overlay.wal / .store-approval) anywhere in dir.
    for entry in fs::read_dir(dir.path())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".slab")
                && !name.ends_with(".overlay.wal")
                && !name.ends_with(".store-approval"),
            "unexpected legacy sidecar {name}"
        );
    }

    // Both MicroStoreShards share the node-wide SlabFabric and have mandatory BlockContainers.
    for shard in router.shards().iter() {
        assert!(shard.block_container().superblock().capacity > 0);
        assert!(node.local_backend().owns_replica(shard.replica_id));
    }

    // :7000 ObjectClient routes writes & reads across mounted shards.
    let cat = test_pki().catalog(node.rpc_addr())?;
    let mut bucket_ids = Vec::with_capacity(8);
    for i in 1u64..=8 {
        let c = contracts::containers::Directory::create(
            &cat,
            contracts::containers::Create {
                kind: contracts::containers::Kind::Bucket,
                name: format!("bkt-{i}"),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            },
        )?;
        bucket_ids.push(DatasetId(c.dataset));
    }
    let obj_client = test_pki().objects(node.rpc_addr(), 1, "user")?;
    for &ds in &bucket_ids {
        let payload = format!("self-contained-payload-{}", ds.0);
        obj_client.put_object_bytes(ds, "k1", payload.as_bytes(), ObjectCondition::Missing, &[])?;
        let info = obj_client.head_object(ds, "k1")?;
        let mut out = Vec::new();
        obj_client.get_range(&info, 0, info.size, &mut out)?;
        assert_eq!(out, payload.as_bytes());
    }

    // Live add_microstore_disk registers disk-2 into both MicroStoreRouter & BlockTransport.
    let disk = DiskSpec {
        disk_id: "disk-2".into(),
        control_path: dir.path().join("disk-2.img"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: Some(1),
    };
    pool::microstore::create_missing_images(
        router.config(),
        std::slice::from_ref(&disk),
        64 << 20,
    )?;
    let added = node.add_microstore_disk(disk)?;
    assert_eq!(added.len(), 1);
    let r2 = router.shards()[2].replica_id;
    assert!(node.local_backend().owns_replica(r2));

    // Per-disk fencing isolates disk-0 while disk-1/disk-2 stay healthy and serve :7000.
    let r0 = router.shards()[0].replica_id;
    let r1 = router.shards()[1].replica_id;
    let fenced = node.fence_microstore_disk("disk-0", "simulated EIO")?;
    assert_eq!(fenced, vec![r0]);
    assert!(node.local_backend().is_disk_fenced(r0));
    assert!(!node.local_backend().is_disk_fenced(r1));
    assert!(!node.local_backend().is_disk_fenced(r2));
    assert_eq!(router.healthy_shards().len(), 2);
    node.s3_event_dispatcher()
        .unwrap()
        .registry()
        .refresh_periodic(&router.primary_shard())?;

    obj_client.put_object_bytes(
        bucket_ids[0],
        "after-fence",
        b"healthy-disks-serving",
        ObjectCondition::Missing,
        &[],
    )?;
    let info = obj_client.head_object(bucket_ids[0], "after-fence")?;
    let mut after = Vec::new();
    obj_client.get_range(&info, 0, info.size, &mut after)?;
    assert_eq!(after, b"healthy-disks-serving");

    // First write to a brand-new UNPINNED bucket created after fencing disk-0 must succeed
    // on a healthy sibling shard (per-disk failure isolation without Shard-0 SPOF).
    let unpinned_bucket = contracts::containers::Directory::create(
        &cat,
        contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "bkt-unpinned-after-fence".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        },
    )?;
    let unpinned_ds = DatasetId(unpinned_bucket.dataset);
    obj_client.put_object_bytes(
        unpinned_ds,
        "fresh-key",
        b"unpinned-route-healthy",
        ObjectCondition::Missing,
        &[],
    )?;
    let unpinned_info = obj_client.head_object(unpinned_ds, "fresh-key")?;
    let mut unpinned_out = Vec::new();
    obj_client.get_range(&unpinned_info, 0, unpinned_info.size, &mut unpinned_out)?;
    assert_eq!(unpinned_out, b"unpinned-route-healthy");

    // Existing buckets pinned to fenced disk-0 must fail closed instead of redirecting.
    if let Some(&fenced_ds) = bucket_ids
        .iter()
        .find(|&&ds| router.shard_for_dataset(ds).shard_id == 0)
    {
        assert!(
            obj_client
                .put_object_bytes(
                    fenced_ds,
                    "must-not-redirect",
                    b"blocked",
                    ObjectCondition::Missing,
                    &[],
                )
                .is_err(),
            "existing dataset pinned to fenced shard 0 must not redirect"
        );
    }

    // Confirm per-disk backing_devices propagate to local SlabFabric targets without node-wide broadcast.
    let tgts = node.slab_fabric().targets_snapshot();
    assert!(
        tgts.iter()
            .any(|t| t.disk_id.as_deref() == Some("disk-0") && t.backing_devices == ["phys-0"])
    );
    assert!(
        tgts.iter()
            .any(|t| t.disk_id.as_deref() == Some("disk-1") && t.backing_devices == ["phys-1"])
    );
    node.shutdown()
}

#[test]
fn storage_profiles_4node_mixed_inventory_transitions_and_fault_recovery() -> Result<()> {
    use contracts::{
        ObjectCloning, ObjectPublication,
        containers::{Directory, Kind as ContainerKind},
        controller::{AgentRecord, DiskInventoryRecord},
        ops::{
            BucketProfileBinding, ColdRf1RiskAcknowledgement, StorageProfile,
            StorageProtectionPolicy, StorageTier,
        },
        replication::ErasureScheme,
        slab::{SlabId, SlabPort},
    };
    use gamja_agent::{
        lifecycle::StorageProfileRegistry, runtime::microstore_routing::MicroStoreObjectRouter,
    };
    use model::ChunkId;
    use placement::{
        MediaClass, PlacementPolicy,
        replication::{AgentTargetOptions, assign_unique_target_pools, replica_targets_from_agent},
    };
    use replication::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
    use std::{collections::BTreeSet, sync::Arc};

    let dir = tempfile::tempdir()?;
    // 1. Config parsing + duplicate/invalid backing_devices rejections.
    let base_toml =
        "node_id = \"n0\"\ntls_dir = \"/tmp/tls\"\ndevices = [\"/dev/gamja0\", \"/dev/gamja1\"]\n";
    let ok_cfg: gamja_agent::AgentConfig = toml::from_str(&format!("{base_toml}[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\nbacking_devices = [\"phys-a\"]\n[[storage.microstore_disks]]\ndisk_id = \"d1\"\ncontrol_path = \"/dev/gamja1\"\nbacking_devices = [\"phys-b\"]\n")).unwrap();
    ok_cfg.validate()?;
    assert_eq!(
        ok_cfg.storage.disk_metadata("d1").unwrap().backing_devices,
        ["phys-b"]
    );
    for bad in ["[\"dup\", \"dup\"]", "[\"/dev/nvme0n1\"]"] {
        let c: gamja_agent::AgentConfig = toml::from_str(&format!("{base_toml}[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\nbacking_devices = {bad}\n")).unwrap();
        assert!(c.validate().is_err(), "expected rejection for {bad}");
    }

    // 2. 4-node mixed inventory + remote target parity (incl. backing_devices) + MetaWal reopen.
    let (cap, bt) = (96 << 20, Arc::new(BlockTransport::new()));
    let (mut by_node, mut stores) = (
        std::collections::BTreeMap::<String, Vec<DiskInventoryRecord>>::new(),
        std::collections::BTreeMap::new(),
    );
    let mut disk_entries = Vec::new();
    for n in 1u8..=4 {
        for (rep, m, cls, role) in [
            (n, MediaClass::Nvme, "nvme-hot", "hot"),
            (n + 10, MediaClass::Hdd, "hdd-cold", "cold"),
        ] {
            let id = format!("n{n}-{cls}");
            let store = Pool::create_self_contained_image(
                dir.path().join(format!("{id}.img")),
                cap,
                Limits::default(),
            )?
            .raw_store();
            let rec = DiskInventoryRecord {
                disk_id: id.clone(),
                replica_id: ReplicaId([rep; 16]),
                pool_id: model::hex::encode(&store.id()),
                media_class: m,
                disk_class: Some(cls.into()),
                tier_role: Some(role.into()),
                labels: [("disk_class".into(), cls.into())].into_iter().collect(),
                backing_devices: vec![format!("dev-{rep}")],
                capacity_bytes: cap,
                unavailable_bytes: 0,
                healthy: true,
                generation: 1,
            };
            bt.register_container(rec.replica_id, store.block_container());
            by_node
                .entry(format!("n{n}"))
                .or_default()
                .push(rec.clone());
            stores.insert(id, Arc::clone(&store));
            disk_entries.push((rec, store));
        }
    }
    let mut targets = Vec::new();
    for (n, ndisks) in by_node {
        let agent: AgentRecord = serde_json::from_value(serde_json::json!({
            "replica_id": ndisks[0].replica_id, "pool_id": ndisks[0].pool_id, "node_id": n, "rack": "r1",
            "rpc_addr": "127.0.0.1:7000", "role": "primary", "node_state": "active", "last_heartbeat_ms": 1,
            "media_class": "nvme", "tier_role": "hot", "labels": {}, "disks": ndisks,
        }))
        .unwrap();
        let expanded = replica_targets_from_agent(&agent, AgentTargetOptions::default())?;
        for (r, t) in ndisks.iter().zip(&expanded) {
            assert_eq!(
                (
                    t.disk_id.as_deref(),
                    t.disk_class.as_deref(),
                    t.media_class,
                    t.inventory_generation,
                    &t.backing_devices
                ),
                (
                    Some(r.disk_id.as_str()),
                    r.disk_class.as_deref(),
                    r.media_class,
                    r.generation,
                    &r.backing_devices
                )
            );
        }
        targets.extend(expanded);
    }
    assign_unique_target_pools(&mut targets)?;
    let meta_store = Arc::clone(&stores["n1-nvme-hot"]);
    let mk_fabric = |tgts, tr| -> Result<Arc<SlabFabric>> {
        let mut c = SlabConfig::new(tgts);
        c.meta_ring = Some(Arc::clone(
            meta_store
                .block_container()
                .ring_wal(volume::block_container::RingLane::MetaWal),
        ));
        Ok(Arc::new(SlabFabric::new(c, tr)?))
    };
    let fabric = mk_fabric(targets.clone(), bt as Arc<dyn ShardTransport>)?;
    let legacy_ptr = fabric.put(&vec![0x7Eu8; 16 * 1024])?;
    assert!(
        replication::slab::plan_placement_with_policy(
            SlabId(1),
            &targets,
            None,
            None,
            1,
            &PlacementPolicy::default()
        )?
        .targets
        .iter()
        .all(|t| t.tier_role != placement::TierRole::Cold)
    );

    let mk_p = |id: &str, cls: &str, tier, prot, ack| StorageProfile {
        profile_id: id.into(),
        revision: 1,
        disk_class: cls.into(),
        required_tags: Default::default(),
        strict_tier: true,
        tier_role: tier,
        protection: prot,
        rf1_risk_ack: ack,
        min_distinct_nodes: None,
        updated_at_ms: 0,
    };
    let rf3 = mk_p(
        "hot-rf3",
        "nvme-hot",
        StorageTier::Hot,
        StorageProtectionPolicy::Replicated {
            factor: 3,
            write_quorum: 2,
        },
        None,
    );
    let ec21 = mk_p(
        "cold-ec21",
        "hdd-cold",
        StorageTier::Cold,
        StorageProtectionPolicy::Erasure {
            scheme: ErasureScheme::RS_2_1,
            write_quorum: 3,
        },
        None,
    );
    let rf1 = mk_p(
        "cold-rf1",
        "hdd-cold",
        StorageTier::Cold,
        StorageProtectionPolicy::Replicated {
            factor: 1,
            write_quorum: 1,
        },
        Some(ColdRf1RiskAcknowledgement {
            acknowledged: true,
            accepted_by: "ops@gamja".into(),
            accepted_at_ms: Some(1),
        }),
    );

    // Shared, empty, and partially shared backing IDs across distinct nodes fail closed before writes.
    let hot3: Vec<_> = targets
        .iter()
        .filter(|t| t.tier_role == placement::TierRole::Hot)
        .take(3)
        .cloned()
        .collect();
    for bad in [
        &["shared", "shared", "shared"],
        &["", "", ""],
        &["same", "same", "uniq"],
    ] {
        let mut t = hot3.clone();
        for (x, d) in t.iter_mut().zip(bad) {
            x.backing_devices = if d.is_empty() {
                Vec::new()
            } else {
                vec![(*d).into()]
            };
        }
        assert!(
            replication::slab::plan_placement_for_storage_profile(
                SlabId(9),
                &t,
                None,
                None,
                1,
                &rf3
            )
            .is_err(),
            "{bad:?}"
        );
    }
    assert!(
        replication::slab::plan_placement_for_storage_profile(
            SlabId(9),
            &targets,
            None,
            None,
            1,
            &rf3
        )
        .is_ok()
    );

    // 3. Real ObjectService writes (RF3, EC 2+1, Cold RF1), GC/compact, and bounded <=1 MiB streaming.
    let obj_img = dir.path().join("obj-agent.img");
    drop(Pool::create_self_contained_image(
        &obj_img,
        64 << 20,
        Limits::default(),
    )?);
    let bspecs = [
        ("b-rf3", 101u64, &rf3),
        ("b-ec21", 102u64, &ec21),
        ("b-rf1", 103u64, &rf1),
    ];
    let cat_obj = Arc::new(contracts_test_support::MemCatalog::new(
        bspecs
            .iter()
            .enumerate()
            .map(|(i, (n, ds, _))| {
                contracts_test_support::MemCatalog::container(
                    ContainerKind::Bucket,
                    n,
                    *ds,
                    i as u32 + 1,
                )
            })
            .collect(),
    ));
    let obj_reg = Arc::new(StorageProfileRegistry::new());
    let bindings: Vec<_> = bspecs
        .iter()
        .enumerate()
        .map(|(i, (n, ds, p))| {
            let inst = cat_obj.containers(ContainerKind::Bucket).unwrap()[i].bucket_instance();
            BucketProfileBinding {
                bucket_name: (*n).into(),
                bucket_incarnation: inst.id(),
                dataset_id: *ds,
                owner_generation: inst.owner_generation,
                profile_id: p.profile_id.clone(),
                profile_revision: p.revision,
                binding_revision: 1,
                updated_at_ms: 0,
            }
        })
        .collect();
    obj_reg.replace(&[rf3.clone(), ec21.clone(), rf1.clone()], &bindings)?;
    let open_stack = |fab: Arc<SlabFabric>| -> Result<_> {
        let owner = Arc::new(pool::approval::Owner::open_for_serving_with_fabric(
            std::slice::from_ref(&obj_img),
            Limits::default(),
            Some(Arc::clone(&fab)),
        )?);
        let workers = gamja_agent::lifecycle::ApprovalWorkers::start(&[(&owner, 1)])?;
        let router = Arc::new(pool::MicroStoreRouter::open_with_primary_and_fabric(
            pool::PrimaryMicroStoreSpec {
                config: pool::MicroStoreConfig::default(),
                primary_owner: Arc::clone(&owner),
                primary_disk_id: "disk-0".into(),
                primary_media_class: MediaClass::Nvme,
                extra_disks: Vec::new(),
                fabric: Some(Arc::clone(&fab)),
            },
        )?);
        let obj = Arc::new(
            MicroStoreObjectRouter::new(Arc::clone(&router)).with_storage_profiles(
                Arc::clone(&cat_obj) as Arc<dyn contracts::containers::Directory>,
                Arc::clone(&obj_reg),
                fab,
            ),
        );
        Ok((owner, workers, router, obj))
    };
    let (owner, workers, router, obj_router) = open_stack(Arc::clone(&fabric))?;
    let payload = vec![0x5Au8; 128 * 1024];
    let want_sum = model::hex::encode(&ChunkId::from_bytes(&payload).0);
    let (mut written_slabs, mut rf1_node) = (Vec::new(), String::new());
    for ((_, ds, prof), want_hosts, want_cls) in [
        (bspecs[0], 3usize, "nvme-hot"),
        (bspecs[1], 3, "hdd-cold"),
        (bspecs[2], 1, "hdd-cold"),
    ] {
        let info = obj_router
            .put_object_bytes(
                DatasetId(ds),
                "obj.bin",
                &payload,
                ObjectCondition::Missing,
                &[],
            )?
            .info()
            .clone();
        let mut got = Vec::new();
        obj_router.get_range(&info, 0, info.size, &mut got)?;
        assert_eq!(got, payload);
        let sp = contracts::object_meta::decode_object(&info)?
            .storage_profile
            .unwrap();
        assert_eq!(
            (
                sp.shard_nodes.iter().collect::<BTreeSet<_>>().len(),
                sp.disk_class.as_str(),
                sp.verified_checksum.as_deref()
            ),
            (want_hosts, want_cls, Some(want_sum.as_str()))
        );
        let sid = SlabId(sp.slab_ids[0]);
        assert_eq!(fabric.slab_storage_profile(sid).as_ref(), Some(prof));
        if prof.profile_id == "cold-rf1" {
            rf1_node = sp.shard_nodes[0].clone();
        }
        written_slabs.push(sid);
    }
    let gc_old = SlabId(
        contracts::object_meta::decode_object(
            obj_router
                .put_object_bytes(
                    DatasetId(101),
                    "gc.bin",
                    &payload,
                    ObjectCondition::Missing,
                    &[],
                )?
                .info(),
        )?
        .storage_profile
        .unwrap()
        .slab_ids[0],
    );
    let _ =
        obj_router.put_object_bytes(DatasetId(101), "gc.bin", b"new", ObjectCondition::Any, &[])?;
    obj_router.delete_object(DatasetId(101), "gc.bin", ObjectCondition::Any)?;
    let gc_engine = pool::gc::OnlineGcEngine::for_runtime(
        Arc::clone(router.primary_shard().runtime()),
        pool::gc::OnlineGcConfig::default(),
    )?;
    for _ in 0..3 {
        let _ = gc_engine.run_once(contracts::agent::OnlineGcRequest::default())?;
    }
    let _ = fabric.compact()?;
    assert_eq!(fabric.cas_index().slab_live_extents(gc_old).unwrap_or(0), 0);

    // Non-profile positive control (< 50% live) alongside a live profile-bound slab (< 50% live):
    // compact()? must compact the non-profile slab while keeping the live profile slab EXCLUDED
    // with its binding, placement, and contents intact.
    let _ = fabric.seal_active_slab()?;
    let fill_incomp = |seed: u64, len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut x = seed;
        for _ in 0..len {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((x >> 33) as u8);
        }
        out
    };
    let pos_dead = fabric.put(&fill_incomp(1, 32 * 1024))?;
    let pos_keep_bytes = fill_incomp(2, 8 * 1024);
    let pos_keep = fabric.put(&pos_keep_bytes)?;
    let pos_slab = pos_dead.slab_id;
    assert_eq!(pos_keep.slab_id, pos_slab);
    let _ = fabric.seal_active_slab()?;
    fabric.release(&pos_dead)?;

    let mut frag_payload = vec![0x41u8; 1024 * 1024];
    frag_payload.extend(std::iter::repeat_n(0x42u8, 1024 * 1024));
    frag_payload.extend(std::iter::repeat_n(0x43u8, 1024 * 1024));
    let frag = fabric.write_bytes_for_profile(&frag_payload, &rf3)?;
    assert_eq!(frag.extents.len(), 3);
    let (frag_slab, kept_ptr) = (frag.slab_id, frag.extents[2]);
    let kept_chunk = &frag_payload[2 * 1024 * 1024..];
    let kept_sum = model::hex::encode(&ChunkId::from_bytes(kept_chunk).0);
    fabric.release_batch(&frag.extents[..2])?;
    let stripe_shards = |fab: &SlabFabric, sid: SlabId| -> Vec<Vec<(u8, [u8; 16], String)>> {
        fab.directory()
            .slab_stripes(sid)
            .into_iter()
            .map(|r| {
                r.location
                    .shards
                    .iter()
                    .map(|s| (s.index, s.replica, s.node.clone()))
                    .collect()
            })
            .collect()
    };
    let frag_shards = stripe_shards(&fabric, frag_slab);
    let prof_rep = fabric.compact()?;
    assert!(
        prof_rep.eligible_slabs.contains(&pos_slab) && prof_rep.compacted_slabs >= 1,
        "positive control slab must be compacted: {prof_rep:?}"
    );
    assert_eq!(fabric.get(&pos_keep)?.as_ref(), pos_keep_bytes.as_slice());
    assert!(
        !prof_rep.eligible_slabs.contains(&frag_slab),
        "live profile slab must stay excluded from compaction: {prof_rep:?}"
    );
    assert!(
        fabric.slab_storage_profile(frag_slab).as_ref() == Some(&rf3)
            && stripe_shards(&fabric, frag_slab) == frag_shards
            && fabric.read_verified_profile_bytes(&[kept_ptr], Some(&kept_sum))? == kept_chunk
    );

    struct BoundedReader {
        rem: usize,
        byte: u8,
        max_buf: usize,
    }
    impl std::io::Read for BoundedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.max_buf = self.max_buf.max(buf.len());
            let n = buf.len().min(self.rem).min(64 * 1024);
            buf[..n].fill(self.byte);
            self.rem -= n;
            Ok(n)
        }
    }
    let big_len = 2 * 1024 * 1024 + 128 * 1024;
    let mut br = BoundedReader {
        rem: big_len,
        byte: 0x3C,
        max_buf: 0,
    };
    let big_info = obj_router
        .put_object(
            DatasetId(101),
            "big.bin",
            &mut br,
            ObjectCondition::Missing,
            &[],
        )?
        .info()
        .clone();
    let mut big_tail = Vec::new();
    obj_router.get_range(&big_info, (big_len - 4096) as u64, 4096, &mut big_tail)?;
    assert!(
        br.max_buf <= 1024 * 1024
            && big_info.size == big_len as u64
            && big_tail == vec![0x3Cu8; 4096]
    );
    let cloned = obj_router.clone_object(
        obj_router.domain_id(),
        &obj_router.head_object(DatasetId(101), "obj.bin")?,
        "cloned.bin",
        ObjectCondition::Missing,
        &[],
    )?;
    let composed = obj_router.compose_objects(
        obj_router.domain_id(),
        &[
            obj_router.head_object(DatasetId(101), "obj.bin")?,
            cloned.clone(),
        ],
        "composed.bin",
        ObjectCondition::Missing,
        &[],
    )?;
    assert_eq!(composed.size, (payload.len() * 2) as u64);
    let mut br2 = BoundedReader {
        rem: 128 * 1024,
        byte: 0x6D,
        max_buf: 0,
    };
    let once_info = obj_router
        .put_object_once(
            &model::PublicationRequest {
                request_id: ChunkId::from_bytes(b"once-prof-1"),
                signature: ChunkId::from_bytes(&vec![0x6Du8; 128 * 1024]),
                dataset_id: DatasetId(102),
                key: "once.bin".into(),
                condition: ObjectCondition::Missing,
                application_metadata: Vec::new(),
            },
            &mut br2,
        )?
        .info()
        .clone();
    assert!(
        br2.max_buf <= 1024 * 1024
            && contracts::object_meta::decode_object(&once_info)?
                .storage_profile
                .unwrap()
                .disk_class
                == "hdd-cold"
    );

    // 4. Reopen with Cold RF1 node removed: MetaWal tags 21/22, compact, legacy extent, HA OK / RF1 fail closed.
    drop((gc_engine, obj_router, router, workers, owner, fabric));
    let degraded: Vec<_> = targets
        .iter()
        .cloned()
        .map(|mut t| {
            if t.node == rf1_node {
                t.unhealthy = true;
            }
            t
        })
        .collect();
    let bt_down = Arc::new(BlockTransport::new());
    for (rec, store) in &disk_entries {
        if !degraded
            .iter()
            .any(|t| t.replica == rec.replica_id && t.unhealthy)
        {
            bt_down.register_container(rec.replica_id, store.block_container());
        }
    }
    let fab2 = mk_fabric(degraded, bt_down as Arc<dyn ShardTransport>)?;
    assert_eq!(
        (
            fab2.slab_storage_profile(written_slabs[0]).as_ref(),
            fab2.slab_storage_profile(written_slabs[1]).as_ref()
        ),
        (Some(&rf3), Some(&ec21))
    );
    let rep2 = fab2.compact()?;
    assert!(
        !rep2.eligible_slabs.contains(&frag_slab)
            && rep2.compacted_slabs == 0
            && fab2.slab_storage_profile(frag_slab).as_ref() == Some(&rf3)
            && stripe_shards(&fab2, frag_slab) == frag_shards
            && fab2.read_verified_profile_bytes(&[kept_ptr], Some(&kept_sum))? == kept_chunk
            && fab2.slab_storage_profile(written_slabs[0]).as_ref() == Some(&rf3)
            && fab2.get(&legacy_ptr)?.as_ref() == vec![0x7Eu8; 16 * 1024].as_slice()
    );
    let (owner2, workers2, router2, obj2) = open_stack(Arc::clone(&fab2))?;
    for (ds, ok) in [(101u64, true), (102, true), (103, false)] {
        let mut got = Vec::new();
        let res = obj2.get_range(
            &obj2.head_object(DatasetId(ds), "obj.bin")?,
            0,
            payload.len() as u64,
            &mut got,
        );
        assert_eq!(res.is_ok(), ok, "ds={ds}");
        if ok {
            assert_eq!(got, payload);
        }
    }
    drop((obj2, router2, workers2, owner2, fab2));

    // 5. Live agent restart backing_devices (no node-wide broadcast, shard aliases share ID) + incarnation isolation.
    let (agent_dir, img) = (dir.path().join("agent"), dir.path().join("agent/pool.img"));
    fs::create_dir_all(&agent_dir)?;
    let mk_agent_cfg = || {
        let mut c = base_cfg(&img, false);
        c.identity.node_id = "n-ilm".into();
        c.datasets.buckets_enabled = true;
        c.replication = Some(gamja_agent::config::ReplicationConfig {
            replica_id: ReplicaId([9; 16]),
            group_id: contracts::replication::ReplicaGroupId([9; 16]),
            role: gamja_agent::config::ReplicationRole::Primary,
            term: 1,
            catchup_directory: agent_dir.join("catchup"),
            max_catchup_bytes: 1 << 20,
            rpc_timeout_ms: 5_000,
            backing_devices: vec!["node-wide-ignored".into()],
            peers: Vec::new(),
            reconcile: Default::default(),
        });
        c.storage.microstore_disks = vec![MicroStoreDiskSettings {
            disk_id: "disk-0".into(),
            control_path: img.clone(),
            devices: vec![],
            media_class: MediaClass::Nvme,
            disk_class: Some("nvme-hot".into()),
            tier_role: Some(placement::TierRole::Hot),
            labels: Default::default(),
            shards_override: Some(4),
            backing_devices: vec!["phys-restart".into()],
        }];
        c
    };
    gamja_agent::test_support::create_storage_images(&mk_agent_cfg(), 64 << 20)?;
    let node = AgentNode::start(mk_agent_cfg())?;
    let tgts1 = node.slab_fabric().targets_snapshot();
    assert!(
        !tgts1.is_empty()
            && tgts1
                .iter()
                .all(|t| t.backing_devices == ["phys-restart"] && t.node == "n-ilm")
    );
    let cat = test_pki().catalog(node.rpc_addr())?;
    let mk_bucket = |name: &str| {
        cat.create(contracts::containers::Create {
            kind: ContainerKind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })
    };
    let b1 = mk_bucket("ilm-b")?;
    let b1_inst = b1.bucket_instance();
    let reg = Arc::new(StorageProfileRegistry::new());
    reg.replace(
        &[rf3],
        &[BucketProfileBinding {
            bucket_name: "ilm-b".into(),
            bucket_incarnation: b1_inst.id(),
            dataset_id: b1.dataset,
            owner_generation: b1_inst.owner_generation,
            profile_id: "hot-rf3".into(),
            profile_revision: 1,
            binding_revision: 1,
            updated_at_ms: 0,
        }],
    )?;
    assert_eq!(
        reg.resolve_for_bucket(b1_inst)?.unwrap().profile_id,
        "hot-rf3"
    );
    cat.delete(ContainerKind::Bucket, "ilm-b", b1.revision)?;
    let _ = node.retire_pending_datasets(64)?;
    let b2 = mk_bucket("ilm-b")?;
    assert!(
        b2.bucket_instance().id() != b1_inst.id()
            && reg.resolve_for_bucket(b2.bucket_instance())?.is_none()
    );
    node.shutdown()?;
    let node2 = AgentNode::start(mk_agent_cfg())?;
    assert!(
        node2
            .slab_fabric()
            .targets_snapshot()
            .iter()
            .all(|t| t.backing_devices == ["phys-restart"])
    );
    node2.shutdown()
}

#[test]
fn guarded_seal_takes_the_active_slab_once_under_the_configured_policy() -> Result<()> {
    use contracts::{
        agent::{SealSegmentReport, SealSegmentRequest},
        slab::SlabPort,
    };
    let pair = super::replicated_pair::K4ReplicatedAgentPair::start("guarded-seal", 84)?;
    let cluster = pair.primary().replication_cluster().unwrap();
    let fabric = pair.primary().slab_fabric();
    let admin = test_pki().admin(pair.primary().rpc_addr())?;
    let seal = |dry_run| admin.seal_segment(SealSegmentRequest { dry_run });
    let block = |seed, i| model::ChunkId::from_bytes(&[seed, i]).0;
    let noise = |seed: u8, n: u8| -> Vec<u8> { (0..n).flat_map(|i| block(seed, i)).collect() };
    let slabs = || (fabric.active_slab_id(), fabric.directory().slab_count());
    let stats = || cluster.auto_seal_stats();
    // Without work every count is zero.
    assert_eq!(seal(false)?, SealSegmentReport::default());
    let kept = fabric.put(&noise(1, 255))?;
    let before = (slabs(), stats());
    let dry_run_matches_the_source = || {
        let (indexed, now) = (slabs().1 as u64, stats());
        let found = seal(true).unwrap().inventory.unwrap();
        assert_eq!(found.indexed_slabs, indexed);
        assert_eq!(found.sealed_slabs_total, now.sealed_segments_total);
        assert_eq!(found.sealed_bytes_total, now.sealed_bytes_total);
    };
    dry_run_matches_the_source();
    assert_eq!((slabs(), stats()), before);
    // The policy keeps one copy on each of the two nodes.
    let report = seal(false)?;
    let stripes = fabric.directory().slab_stripes(kept.slab_id);
    let copies = stripes.iter().map(|s| {
        assert_eq!(s.header.profile, replication::ErasureProfile::RS_1_1);
        2 * u64::from(s.header.shard_bytes)
    });
    assert_eq!(report.bytes_sealed, copies.sum::<u64>());
    assert_eq!((report.segments_sealed, report.compacted_slabs), (1, 0));
    assert_eq!((report.reclaimed_bytes, report.inventory), (0, None));
    assert_ne!(fabric.active_slab_id(), kept.slab_id);
    // Compaction removes this slab at once: it still counts as sealed.
    let (dead, live) = (fabric.put(&noise(2, 255))?, fabric.put(&noise(3, 64))?);
    fabric.release(&dead)?;
    let report = seal(false)?;
    assert_eq!((report.segments_sealed, report.compacted_slabs), (1, 1));
    assert!(report.reclaimed_bytes > 0 && report.inventory.is_none());
    dry_run_matches_the_source();
    assert!(fabric.directory().slab_stripes(dead.slab_id).is_empty());
    // Beside automatic sealing each written slab is sealed exactly once.
    for seed in 4..10 {
        let ptr = fabric.put(&noise(seed, 255))?;
        let total = stats().sealed_segments_total + 1;
        let sealed = thread::scope(|s| {
            let auto = s.spawn(|| cluster.try_auto_seal_tick().unwrap());
            let guarded = seal(false).unwrap().segments_sealed;
            guarded + auto.join().unwrap().map_or(0, |r| r.segments_sealed)
        });
        assert_eq!((sealed, stats().sealed_segments_total), (1, total));
        fabric.release(&ptr)?;
    }
    for (ptr, want) in [(kept, noise(1, 255)), (live, noise(3, 64))] {
        assert_eq!(fabric.get_extent_bypass_cache(&ptr)?.as_ref(), want);
    }
    let follower = test_pki().admin(pair.follower().rpc_addr())?;
    let refused = follower.seal_segment(SealSegmentRequest { dry_run: false });
    assert!(matches!(refused, Err(Error::Conflict(_))));
    let dead = fabric.put(&noise(12, 255))?;
    fabric.put(&noise(13, 64))?;
    fabric.release(&dead)?;
    // Compaction fails after the seal: the caller gets the error and the seal still counts.
    let counts = || (stats().sealed_segments_total, stats().errors_total);
    let (sealed, errors) = counts();
    fabric.block_placement();
    assert!(matches!(seal(false), Err(Error::Corruption(_))));
    assert_eq!(counts(), (sealed + 1, errors + 1));
    pair.shutdown()
}
