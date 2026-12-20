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

    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);
    assert_eq!(
        node.microstore_shard_for_key(b"k").shard_id,
        router.shard_for_key(b"k").shard_id
    );
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "nvme-1".into(),
        control_path: dir.path().join("nvme1"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: None,
    })?;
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
    let lim = Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_self_contained_image(&img, 32 << 20, lim)?);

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
        },
    ];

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
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "disk-2".into(),
        control_path: dir.path().join("disk-2.img"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: Some(1),
    })?;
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

    node.shutdown()
}

#[test]
fn storage_profiles_4node_mixed_inventory_transitions_and_fault_recovery() -> Result<()> {
    use contracts::{
        containers::{Directory, Kind as ContainerKind},
        controller::{AgentRecord, DiskInventoryRecord},
        ops::{
            BucketProfileBinding, ColdRf1RiskAcknowledgement, StorageProfile,
            StorageProtectionPolicy, StorageTier,
        },
        replication::ErasureScheme,
    };
    use gamja_agent::lifecycle::StorageProfileRegistry;
    use model::ChunkId;
    use placement::{
        MediaClass, PlacementPolicy,
        replication::{AgentTargetOptions, assign_unique_target_pools, replica_targets_from_agent},
    };
    use replication::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
    use std::{collections::BTreeSet, sync::Arc};
    use volume::block_container::BlockContainer;

    let dir = tempfile::tempdir()?;
    let mk_disk = |id: &str, rep: u8, media: MediaClass, class: &str, role: &str, cap: u64| {
        let p = dir.path().join(format!("{id}.img"));
        let pool = Pool::create_self_contained_image(&p, cap, Limits::default()).unwrap();
        let store = pool.raw_store();
        let bc: Arc<BlockContainer> = Arc::clone(store.block_container());
        let rec = DiskInventoryRecord {
            disk_id: id.into(),
            replica_id: ReplicaId([rep; 16]),
            pool_id: model::hex::encode(&store.id()),
            media_class: media,
            disk_class: Some(class.into()),
            tier_role: Some(role.into()),
            labels: [("disk_class".into(), class.into())].into_iter().collect(),
            backing_devices: vec![format!("dev-{rep}")],
            capacity_bytes: cap,
            unavailable_bytes: 0,
            healthy: true,
            generation: 1,
        };
        (rec, bc, store)
    };
    let cap = 128 << 20;
    let disks = vec![
        (
            "n1",
            mk_disk("n1-hot", 1, MediaClass::Nvme, "nvme-hot", "hot", cap),
        ),
        (
            "n1",
            mk_disk("n1-cold", 11, MediaClass::Hdd, "hdd-cold", "cold", cap),
        ),
        (
            "n2",
            mk_disk("n2-hot", 2, MediaClass::Nvme, "nvme-hot", "hot", cap),
        ),
        (
            "n2",
            mk_disk("n2-cold", 12, MediaClass::Hdd, "hdd-cold", "cold", cap),
        ),
        (
            "n3",
            mk_disk("n3-hot", 3, MediaClass::Nvme, "nvme-hot", "hot", cap),
        ),
        (
            "n3",
            mk_disk("n3-cold", 13, MediaClass::Hdd, "hdd-cold", "cold", cap),
        ),
        (
            "n4",
            mk_disk("n4-hot", 4, MediaClass::Nvme, "nvme-hot", "hot", cap),
        ),
        (
            "n4",
            mk_disk(
                "n4-extra-cold",
                14,
                MediaClass::Hdd,
                "hdd-cold",
                "cold",
                cap,
            ),
        ),
    ];
    let bt = Arc::new(BlockTransport::new());
    let mut by_node: std::collections::BTreeMap<&str, Vec<DiskInventoryRecord>> =
        Default::default();
    let mut stores = std::collections::BTreeMap::new();
    for (node_name, (rec, bc, store)) in &disks {
        bt.register_container(rec.replica_id, bc);
        by_node.entry(*node_name).or_default().push(rec.clone());
        stores.insert(rec.disk_id.clone(), Arc::clone(store));
    }
    let mut targets = Vec::new();
    for (node_name, node_disks) in by_node {
        let rep0 = node_disks[0].replica_id;
        let agent = AgentRecord {
            replica_id: rep0,
            pool_id: node_disks[0].pool_id.clone(),
            node_id: node_name.into(),
            rack: "r1".into(),
            rpc_addr: "127.0.0.1:7000".into(),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: contracts::agent::NodeState::Active,
            last_heartbeat_ms: 1,
            last_status: None,
            zone: None,
            media_class: Some("nvme".into()),
            tier_role: Some("hot".into()),
            labels: Default::default(),
            primary_affinity: None,
            disks: node_disks.clone(),
        };
        let expanded = replica_targets_from_agent(&agent, AgentTargetOptions::default())?;
        // Remote target metadata must match local inventory verbatim.
        for (rec, tgt) in node_disks.iter().zip(&expanded) {
            assert_eq!(tgt.disk_id.as_deref(), Some(rec.disk_id.as_str()));
            assert_eq!(tgt.disk_class.as_deref(), rec.disk_class.as_deref());
            assert_eq!(tgt.media_class, rec.media_class);
            assert_eq!(tgt.inventory_generation, rec.generation);
        }
        targets.extend(expanded);
    }
    assign_unique_target_pools(&mut targets)?;
    // Use d0's MetaWal ring so profile bindings survive SlabFabric reopen (and older logs without
    // OP_BIND_SLAB_PROFILE / OP_PIN_PROFILE_EXTENT still replay cleanly).
    let meta_store = Arc::clone(&stores["n1-hot"]);
    let mk_fabric = |tgts: Vec<placement::replication::ReplicaTarget>,
                     transport: Arc<dyn ShardTransport>|
     -> Result<Arc<SlabFabric>> {
        let mut cfg = SlabConfig::new(tgts);
        cfg.meta_ring = Some(Arc::clone(
            meta_store
                .block_container()
                .ring_wal(volume::block_container::RingLane::MetaWal),
        ));
        Ok(Arc::new(SlabFabric::new(cfg, transport)?))
    };
    let fabric = mk_fabric(targets.clone(), Arc::clone(&bt) as Arc<dyn ShardTransport>)?;
    // Backward-compat: plain non-profile extent written without tags 21/22 replays on reopen.
    let legacy_ptr = {
        use contracts::slab::SlabPort;
        fabric.put(&vec![0x7Eu8; 16 * 1024])?
    };

    // Default hot/hybrid placement must NEVER spill into dedicated Cold disks.
    let def_plan = replication::slab::plan_placement_with_policy(
        contracts::slab::SlabId(1),
        &targets,
        None,
        None,
        1,
        &PlacementPolicy::default(),
    )?;
    assert!(
        def_plan
            .targets
            .iter()
            .all(|t| t.tier_role != placement::TierRole::Cold)
    );

    let mk_prof = |id: &str,
                   class: &str,
                   tier: StorageTier,
                   prot: StorageProtectionPolicy,
                   ack: Option<ColdRf1RiskAcknowledgement>| StorageProfile {
        profile_id: id.into(),
        revision: 1,
        disk_class: class.into(),
        required_tags: Default::default(),
        strict_tier: true,
        tier_role: tier,
        protection: prot,
        rf1_risk_ack: ack,
        min_distinct_nodes: None,
        updated_at_ms: 0,
    };
    let rf3 = mk_prof(
        "hot-rf3",
        "nvme-hot",
        StorageTier::Hot,
        StorageProtectionPolicy::Replicated {
            factor: 3,
            write_quorum: 2,
        },
        None,
    );
    let ec21 = mk_prof(
        "cold-ec21",
        "hdd-cold",
        StorageTier::Cold,
        StorageProtectionPolicy::Erasure {
            scheme: ErasureScheme::RS_2_1,
            write_quorum: 3,
        },
        None,
    );
    let rf1 = mk_prof(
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

    // Write RF3, EC 2+1, and acknowledged Cold RF1 through real ObjectService (single physical write).
    use contracts::slab::SlabPort;
    use gamja_agent::runtime::microstore_routing::MicroStoreObjectRouter;
    let obj_img = dir.path().join("obj-agent.img");
    drop(Pool::create_self_contained_image(
        &obj_img,
        64 << 20,
        Limits::default(),
    )?);
    let bucket_containers = [
        ("b-rf3", 101u64, &rf3),
        ("b-ec21", 102u64, &ec21),
        ("b-rf1", 103u64, &rf1),
    ];
    let cat_obj = Arc::new(contracts_test_support::MemCatalog::new(
        bucket_containers
            .iter()
            .enumerate()
            .map(|(slot, (name, ds, _))| {
                contracts_test_support::MemCatalog::container(
                    ContainerKind::Bucket,
                    name,
                    *ds,
                    slot as u32 + 1,
                )
            })
            .collect(),
    ));
    let obj_reg = Arc::new(StorageProfileRegistry::new());
    let bindings: Vec<_> = bucket_containers
        .iter()
        .enumerate()
        .map(|(idx, (bname, ds, prof))| {
            let c = cat_obj
                .containers(ContainerKind::Bucket)
                .unwrap()
                .into_iter()
                .nth(idx)
                .unwrap();
            let inst = c.bucket_instance();
            BucketProfileBinding {
                bucket_name: (*bname).into(),
                bucket_incarnation: inst.id(),
                dataset_id: *ds,
                owner_generation: inst.owner_generation,
                profile_id: prof.profile_id.clone(),
                profile_revision: prof.revision,
                binding_revision: 1,
                updated_at_ms: 0,
            }
        })
        .collect();
    obj_reg.replace(&[rf3.clone(), ec21.clone(), rf1.clone()], &bindings)?;
    let bucket_ds: Vec<_> = bucket_containers
        .iter()
        .map(|(_, ds, prof)| (DatasetId(*ds), *prof))
        .collect();

    let open_obj_stack = |fab: Arc<SlabFabric>,
                          reg: Arc<StorageProfileRegistry>|
     -> Result<(
        Arc<pool::approval::Owner>,
        gamja_agent::lifecycle::ApprovalWorkers,
        Arc<pool::MicroStoreRouter>,
        Arc<MicroStoreObjectRouter>,
    )> {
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
                image_capacity: 64 << 20,
                fabric: Some(Arc::clone(&fab)),
            },
        )?);
        let obj_router = Arc::new(
            MicroStoreObjectRouter::new(Arc::clone(&router)).with_storage_profiles(
                Arc::clone(&cat_obj) as Arc<dyn contracts::containers::Directory>,
                reg,
                fab,
            ),
        );
        Ok((owner, workers, router, obj_router))
    };

    let (owner, workers, router, obj_router) =
        open_obj_stack(Arc::clone(&fabric), Arc::clone(&obj_reg))?;

    let payload = vec![0x5Au8; 128 * 1024];
    let want_sum = model::hex::encode(&ChunkId::from_bytes(&payload).0);
    let mut written_slabs = Vec::new();
    let mut rf1_node = String::new();
    for ((ds, prof), want_hosts, want_class) in [
        (bucket_ds[0], 3usize, "nvme-hot"),
        (bucket_ds[1], 3, "hdd-cold"),
        (bucket_ds[2], 1, "hdd-cold"),
    ] {
        let info = obj_router
            .put_object_bytes(ds, "obj.bin", &payload, ObjectCondition::Missing, &[])?
            .info()
            .clone();
        let mut got = Vec::new();
        obj_router.get_range(&info, 0, info.size, &mut got)?;
        assert_eq!(got, payload, "{}", prof.profile_id);
        let sp = contracts::object_meta::decode_object(&info)?
            .storage_profile
            .expect("storage_profile persisted on object");
        let hosts: BTreeSet<&str> = sp.shard_nodes.iter().map(String::as_str).collect();
        assert_eq!(hosts.len(), want_hosts, "{}", prof.profile_id);
        assert_eq!(sp.disk_class, want_class);
        assert_eq!(sp.verified_checksum.as_deref(), Some(want_sum.as_str()));
        let sid = contracts::slab::SlabId(sp.slab_ids[0]);
        assert_eq!(fabric.slab_storage_profile(sid).as_ref(), Some(prof));
        if prof.profile_id == "cold-rf1" {
            rf1_node = sp.shard_nodes[0].clone();
        }
        written_slabs.push(sid);
    }

    // Overwrite + delete on hot-rf3 must release old profile slab with zero leak on compact().
    let gc_ds = bucket_ds[0].0;
    let gc_info = obj_router
        .put_object_bytes(gc_ds, "gc.bin", &payload, ObjectCondition::Missing, &[])?
        .info()
        .clone();
    let gc_old_slab = contracts::slab::SlabId(
        contracts::object_meta::decode_object(&gc_info)?
            .storage_profile
            .unwrap()
            .slab_ids[0],
    );
    let _ = obj_router.put_object_bytes(gc_ds, "gc.bin", b"new", ObjectCondition::Any, &[])?;
    obj_router.delete_object(gc_ds, "gc.bin", ObjectCondition::Any)?;
    let gc_engine = pool::gc::OnlineGcEngine::for_runtime(
        Arc::clone(router.primary_shard().runtime()),
        pool::gc::OnlineGcConfig::default(),
    )?;
    for _ in 0..3 {
        let _ = gc_engine.run_once(contracts::agent::OnlineGcRequest::default())?;
    }
    let _ = fabric.compact()?;
    assert_eq!(
        fabric
            .cas_index()
            .slab_live_extents(gc_old_slab)
            .unwrap_or(0),
        0,
        "overwritten/deleted profile slab must have zero live extents"
    );

    // Bounded streaming proof (Blocker 3): >1 MiB object reads in <= 1 MiB windows and
    // cross-profile clone/compose/put_object_once stream cleanly onto cold-ec21.
    struct BoundedReader {
        rem: usize,
        byte: u8,
        max_buf: usize,
    }
    impl std::io::Read for BoundedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.max_buf = self.max_buf.max(buf.len());
            if self.rem == 0 {
                return Ok(0);
            }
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
            bucket_ds[0].0,
            "big.bin",
            &mut br,
            ObjectCondition::Missing,
            &[],
        )?
        .info()
        .clone();
    assert!(
        br.max_buf <= 1024 * 1024,
        "streamed put buffer exceeded 1 MiB window: {}",
        br.max_buf
    );
    assert_eq!(big_info.size, big_len as u64);
    let mut big_tail = Vec::new();
    obj_router.get_range(&big_info, (big_len - 4096) as u64, 4096, &mut big_tail)?;
    assert_eq!(big_tail, vec![0x3Cu8; 4096]);
    {
        use contracts::{ObjectCloning, ObjectPublication};
        let cloned = obj_router.clone_object(
            obj_router.domain_id(),
            &obj_router.head_object(bucket_ds[0].0, "obj.bin")?,
            "cloned.bin",
            ObjectCondition::Missing,
            &[],
        )?;
        assert_eq!(cloned.size, payload.len() as u64);
        let composed = obj_router.compose_objects(
            obj_router.domain_id(),
            &[
                obj_router.head_object(bucket_ds[0].0, "obj.bin")?,
                obj_router.head_object(bucket_ds[0].0, "cloned.bin")?,
            ],
            "composed.bin",
            ObjectCondition::Missing,
            &[],
        )?;
        assert_eq!(composed.size, (payload.len() * 2) as u64);
        let once_req = model::PublicationRequest {
            request_id: ChunkId::from_bytes(b"once-prof-1"),
            signature: ChunkId::from_bytes(&vec![0x6Du8; 128 * 1024]),
            dataset_id: bucket_ds[1].0,
            key: "once.bin".into(),
            condition: ObjectCondition::Missing,
            application_metadata: Vec::new(),
        };
        let mut br2 = BoundedReader {
            rem: 128 * 1024,
            byte: 0x6D,
            max_buf: 0,
        };
        let once_info = obj_router
            .put_object_once(&once_req, &mut br2)?
            .info()
            .clone();
        assert!(br2.max_buf <= 1024 * 1024);
        let sp = contracts::object_meta::decode_object(&once_info)?
            .storage_profile
            .unwrap();
        assert_eq!(sp.disk_class, "hdd-cold");
    }

    // Reopen SlabFabric + ObjectService with Cold RF1 node removed:
    // - Blocker 2: MetaWal replay preserves slab_profiles; compact() does not repack live slabs.
    // - Blocker 1: ObjectService reads HA (RF3 & EC 2+1) succeed; Cold RF1 fails closed.
    drop(gc_engine);
    drop(obj_router);
    drop(router);
    drop(workers);
    drop(owner);
    drop(fabric);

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
    for (_, (rec, bc, _)) in &disks {
        if !degraded
            .iter()
            .any(|t| t.replica == rec.replica_id && t.unhealthy)
        {
            bt_down.register_container(rec.replica_id, bc);
        }
    }
    let fabric_reopened = mk_fabric(degraded, Arc::clone(&bt_down) as Arc<dyn ShardTransport>)?;
    assert_eq!(
        fabric_reopened
            .slab_storage_profile(written_slabs[0])
            .as_ref(),
        Some(&rf3),
        "slab profile must survive reopen via MetaWal"
    );
    assert_eq!(
        fabric_reopened
            .slab_storage_profile(written_slabs[1])
            .as_ref(),
        Some(&ec21)
    );
    let _ = fabric_reopened.compact();
    assert_eq!(
        fabric_reopened
            .slab_storage_profile(written_slabs[0])
            .as_ref(),
        Some(&rf3),
        "compaction must not repack live profile-bound slab after reopen"
    );
    {
        use contracts::slab::SlabPort;
        assert_eq!(
            fabric_reopened.get(&legacy_ptr)?.as_ref(),
            vec![0x7Eu8; 16 * 1024].as_slice()
        );
    }

    let (owner2, workers2, router2, obj_router2) =
        open_obj_stack(Arc::clone(&fabric_reopened), Arc::clone(&obj_reg))?;
    for (ds, should_ok) in [
        (bucket_ds[0].0, true),
        (bucket_ds[1].0, true),
        (bucket_ds[2].0, false),
    ] {
        let info = obj_router2.head_object(ds, "obj.bin")?;
        let mut got = Vec::new();
        let res = obj_router2.get_range(&info, 0, info.size, &mut got);
        if should_ok {
            res?;
            assert_eq!(got, payload);
        } else {
            assert!(
                res.is_err(),
                "RF1 ObjectService read on removed node must fail closed"
            );
        }
    }
    drop(obj_router2);
    drop(router2);
    drop(workers2);
    drop(owner2);
    drop(fabric_reopened);

    // End-to-end live agent bucket delete/recreate incarnation isolation via real RPC + profile registry.
    let agent_dir = dir.path().join("agent");
    let img = agent_dir.join("pool.img");
    fs::create_dir_all(&agent_dir)?;
    drop(Pool::create_self_contained_image(
        &img,
        64 << 20,
        Limits::default(),
    )?);
    let mut cfg = base_cfg(&img, false);
    cfg.identity.node_id = "n-ilm".into();
    cfg.datasets.buckets_enabled = true;
    let node = AgentNode::start(cfg)?;
    let cat = test_pki().catalog(node.rpc_addr())?;
    let b1 = cat.create(contracts::containers::Create {
        kind: ContainerKind::Bucket,
        name: "ilm-b".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let b1_inst = b1.bucket_instance();
    let reg = Arc::new(StorageProfileRegistry::new());
    reg.replace(
        &[rf3.clone(), ec21.clone(), rf1.clone()],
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
    let b2 = cat.create(contracts::containers::Create {
        kind: ContainerKind::Bucket,
        name: "ilm-b".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    assert_ne!(b2.bucket_instance().id(), b1_inst.id());
    assert!(reg.resolve_for_bucket(b2.bucket_instance())?.is_none());
    let _ = (stores, base_cfg, test_pki);
    node.shutdown()
}
