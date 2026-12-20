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
    let cap = 32 << 20;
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
    let fabric = Arc::new(SlabFabric::new(
        SlabConfig::new(targets.clone()),
        Arc::clone(&bt) as Arc<dyn ShardTransport>,
    )?);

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

    // Write RF3, EC 2+1, and acknowledged Cold RF1; verify distinct hosts, classes, byte deltas, and checksums.
    let payload = vec![0x5Au8; 128 * 1024];
    let want_sum = model::hex::encode(&ChunkId::from_bytes(&payload).0);
    let mut receipts = Vec::new();
    for (prof, want_hosts, want_class) in [
        (&rf3, 3usize, "nvme-hot"),
        (&ec21, 3, "hdd-cold"),
        (&rf1, 1, "hdd-cold"),
    ] {
        let before: std::collections::BTreeMap<String, u64> = disks
            .iter()
            .map(|(_, (r, bc, _))| (r.disk_id.clone(), bc.slab_region().slot_count() as u64))
            .collect();
        let rcpt = fabric.write_bytes_for_profile(&payload, prof)?;
        let hosts: BTreeSet<&str> = rcpt.plan.targets.iter().map(|t| t.node.as_str()).collect();
        assert_eq!(hosts.len(), want_hosts, "{}", prof.profile_id);
        assert!(
            rcpt.plan
                .targets
                .iter()
                .all(|t| t.disk_class.as_deref() == Some(want_class))
        );
        assert_eq!(rcpt.verified_checksum, want_sum);
        for t in &rcpt.plan.targets {
            let did = t.disk_id.as_ref().unwrap();
            let (_, bc, _) = &disks
                .iter()
                .find(|(_, (r, _, _))| &r.disk_id == did)
                .unwrap()
                .1;
            assert!(
                bc.slab_region().slot_count() as u64 >= before[did],
                "disk {did} must hold shard"
            );
        }
        assert_eq!(
            fabric.read_verified_profile_bytes(&rcpt.extents, Some(&want_sum))?,
            payload
        );
        receipts.push(rcpt);
    }

    // Node removal: HA (RF3 & EC 2+1) recover; explicit Cold RF1 becomes unavailable with no silent reroute.
    let rf1_node = receipts[2].plan.targets[0].node.clone();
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
    let fabric_reopened = SlabFabric::new(
        SlabConfig::new(degraded),
        Arc::clone(&bt_down) as Arc<dyn ShardTransport>,
    )?;
    assert_eq!(
        fabric_reopened.read_verified_profile_bytes(&receipts[0].extents, Some(&want_sum))?,
        payload
    );
    assert_eq!(
        fabric_reopened.read_verified_profile_bytes(&receipts[1].extents, Some(&want_sum))?,
        payload
    );
    assert!(
        fabric_reopened
            .read_verified_profile_bytes(&receipts[2].extents, Some(&want_sum))
            .is_err(),
        "RF1 on removed node must fail closed"
    );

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
