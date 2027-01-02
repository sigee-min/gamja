//! Consolidated `apps/agent` runtime feature tests:
//! zero-knob tuning, telemetry ring, MicroStore, scrubber, parallel RPO=0 promotion,
//! Object/Table/Block CoW branches, Ransomware Shield, and P2 Auto-RAG.

use super::{base_cfg, bind_ephemeral_listeners, test_pki};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, MaintenanceKind},
    block::{BlockOwner, SECTOR_BYTES},
    controller::ClusterMapEpoch,
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
};
use contracts_test_support::test_slab;
use gamja_agent::{
    AgentNode,
    config::{MemoryLimits, MicroStoreDiskSettings, resolve_zero_knob_limits_from},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use pool::{Pool, TELEMETRY_RING_CAPACITY_BYTES};
use std::{
    fs, thread,
    time::{Duration, Instant},
};
use volume::Limits;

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
    use super::asymmetric_replication::{acc, prep_node};
    let wid = test_pki().csi_writer_id();
    let acc1 = acc(wid);
    let listeners = bind_ephemeral_listeners(3);
    let endpoints: Vec<_> = listeners
        .iter()
        .enumerate()
        .map(|(i, l)| (i + 1, l.addr()))
        .collect();
    let mut ns = Vec::new();
    for ((i, addr), listener) in endpoints.iter().copied().zip(listeners) {
        let peers: Vec<_> = endpoints.iter().copied().filter(|(n, _)| *n != i).collect();
        let role = if i == 1 { "primary" } else { "follower" };
        let mut cfg = prep_node(dir.path(), i, role, addr, wid, &peers, 64 << 20).config;
        // Two lanes on two disks: their stores differ, their members do not.
        let image = cfg.datasets.devices[0].clone();
        let disks = ["img", "lane"].map(|name| {
            serde_json::from_value(serde_json::json!({"disk_id": name,
                "control_path": image.with_extension(name), "shards_override": 1,
                "backing_devices": [format!("phys-{i}-{name}")]}))
        });
        let disks: std::result::Result<_, _> = disks.into_iter().collect();
        cfg.storage.microstore_disks = disks.map_err(Error::backend)?;
        gamja_agent::test_support::create_storage_images(&cfg, 64 << 20)?;
        ns.push((AgentNode::start_with_listener(cfg.clone(), listener)?, cfg));
    }
    let ready = |n: &AgentNode| n.replication_cluster().unwrap().ready();
    assert!(wait_for(20, || ns.iter().all(|(n, _)| ready(n))));
    let (cli, p) = (
        test_pki().block(ns[0].0.rpc_addr())?,
        vec![0xA5; SECTOR_BYTES],
    );
    cli.write(acc1, 0, &p)?;
    cli.write(acc1, SECTOR_BYTES as u64, &p)?;
    cli.flush(acc1)?;
    let status = |n: &AgentNode| n.agent_admin().status().unwrap();
    assert!(wait_for(3, || ns[1..]
        .iter()
        .all(|(n, _)| status(n).applied_order >= 2)));
    let node = &ns[0].0;
    let router = node.microstore_router();
    let active = router.shard_for_key(&acc1.volume.0);
    let other = router.shard_by_id(1 - active.shard_id).unwrap();
    let leader = other.runtime().quorum().unwrap();
    node.fence_microstore_disk(&other.disk_id, "maintenance")?;
    assert!(leader.is_stepped_down());
    assert_eq!(status(node).role, ReplicaRole::Primary);
    assert!(ready(node));
    cli.write(acc1, 0, &p)?;
    drop((router, active, other, leader, cli));
    let (mut old1, restart) = ns.remove(0);
    let named = |n: &AgentNode| {
        let group = n.agent_admin().status()?.group_id.unwrap();
        let (min_required_order, peers) = (0, vec![]);
        n.agent_admin()
            .promote_term(contracts::agent::PromoteTermRequest {
                group,
                min_required_order,
                peers,
            })
    };
    for _ in 0..2 {
        let term = old1.agent_admin().status()?.last_term;
        old1.shutdown()?;
        old1 = AgentNode::start(restart.clone())?;
        // Barrier confirmation precedes the new primary's recovery writes.
        let positions = |n: &AgentNode| {
            let router = n.microstore_router();
            [0, 1].map(|id| router.shard_by_id(id).unwrap().runtime().last_order())
        };
        let installed = |n: &AgentNode| {
            status(n).role == ReplicaRole::Primary && positions(n) == positions(&old1)
        };
        assert!(wait_for(20, || ready(&old1)
            && status(&old1).last_term > term
            && [&old1, &ns[0].0, &ns[1].0].into_iter().any(installed)));
        named(&old1)?;
    }
    let cli = test_pki().block(old1.rpc_addr())?;
    let epoch = ClusterMapEpoch {
        epoch: 2,
        revision: 10,
        min_term: 2,
        decision_group: None,
        unavailable_replicas: vec![old1.replica_id()],
        replica_groups: vec![],
        agents: vec![],
    };
    let promote = |node: &AgentNode| {
        node.replication_cluster()
            .unwrap()
            .promote_from_cluster_epoch(&epoch)
    };
    assert!(promote(&old1).is_err());
    assert!(matches!(
        cli.write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x5A; SECTOR_BYTES]),
        Err(Error::Conflict(_))
    ));
    old1.shutdown()?;

    thread::scope(|s| {
        let first = s.spawn(|| promote(&ns[0].0));
        let second = promote(&ns[1].0);
        for won in [first.join().unwrap(), second]
            .into_iter()
            .flatten()
            .flatten()
        {
            assert!(won.term > AuthorityTerm(epoch.min_term) && won.durable_order >= 2);
        }
    });
    // The observation that ends the wait names the primary: asked again, it may differ.
    let sole = |members: &[&AgentNode]| {
        let mut seen = vec![];
        type Seen = (Result<(ReplicaRole, AuthorityTerm, bool)>, bool);
        let led = |s: &Seen| matches!(s, (Ok((ReplicaRole::Primary, ..)), true));
        let settled = wait_for(20, || {
            let state = |n: &&AgentNode| {
                let report = n.replication_cluster().unwrap().status();
                (report.map(|r| (r.role, r.term, r.fenced)), ready(n))
            };
            seen = members.iter().map(state).collect();
            seen.iter().filter(|s| led(s)).count() == 1 && seen.iter().all(|s| s.1)
        });
        assert!(settled, "no single primary with ready followers: {seen:?}");
        seen.iter().position(led).unwrap()
    };
    let members = [&ns[0].0, &ns[1].0];
    let at = sole(&members);
    let (lead, idle) = (members[at], members[1 - at]);
    let ncli = test_pki().block(lead.rpc_addr())?;
    let mut got = vec![0u8; SECTOR_BYTES];
    ncli.read(acc1, 0, &mut got)?;
    assert_eq!(got, vec![0xA5; SECTOR_BYTES]);
    ncli.write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x7E; SECTOR_BYTES])?;
    ncli.flush(acc1)?;
    let cordoned = |node: &AgentNode, revision: u64, state: &str| -> Result<ClusterMapEpoch> {
        let agent = serde_json::json!({"replica_id": node.replica_id(), "pool_id": "p",
            "node_id": "n", "rack": "r", "rpc_addr": "127.0.0.1:1", "role": "follower",
            "node_state": state, "last_heartbeat_ms": 1, "labels": {}});
        let view = serde_json::json!({"epoch": 1, "revision": revision, "min_term": 1,
            "unavailable_replicas": [], "replica_groups": [], "agents": [agent]});
        serde_json::from_value(view).map_err(Error::backend)
    };
    // A trigger alone takes nothing from a leader the member still hears.
    let mut gone = epoch.clone();
    gone.unavailable_replicas = vec![lead.replica_id()];
    // Twice: the first call may only take note of a newer heartbeat.
    for _ in 0..2 {
        let stood = idle.replication_cluster().unwrap();
        assert!(stood.promote_from_cluster_epoch(&gone).is_err());
    }
    // A cordoned leader keeps leading. Standing follows the view without an epoch.
    // The cordon is lifted again, or this member could not stand in the last election.
    let leader = lead.replication_cluster().unwrap();
    for (revision, state) in [(1, "cordoned"), (2, "active")] {
        let view = cordoned(lead, revision, state)?;
        assert!(leader.promote_from_cluster_epoch(&view)?.is_some());
        assert!(leader.ready());
    }
    let view = transport::SharedClusterMap::default();
    idle.replication_cluster()
        .unwrap()
        .attach_cluster_map(view.clone());
    let show = |revision, state| {
        let reply = contracts::controller::WatchTopologyDeltaReply {
            revision,
            epoch: 1,
            leader_id: idle.replica_id(),
            leader_addr: String::new(),
            delta: None,
            full_snapshot: Some(cordoned(idle, revision, state)?),
            active_features: None,
            next_snapshot_cursor: None,
        };
        view.apply_if_current(revision - 1, reply)
    };
    show(1, "cordoned")?;
    assert!(matches!(named(idle), Err(Error::Conflict(m)) if m.contains("ineligible")));
    show(2, "active")?;
    named(idle)?;
    // A fenced lane ends the leadership of its member, and the healthy ones elect.
    let old1 = AgentNode::start(restart)?;
    let members = [&old1, &ns[0].0, &ns[1].0];
    let at = sole(&members);
    let faulty = members[at];
    test_pki().block(faulty.rpc_addr())?.write(acc1, 0, &p)?;
    // The commit meets the fault at once; a block write leaves it to a later job.
    let store = faulty.microstore_router().shards()[0].raw_store();
    store.inject_overlay_wal_sync_failure_after_write()?;
    let put = volume::KvOp::Put(b"fault", b"x");
    assert!(store.commit_kv_ops(&[put], Duration::from_secs(5)).is_err());
    sole(&[members[(at + 1) % 3], members[(at + 2) % 3]]);
    let report = faulty.agent_admin().status()?;
    assert!(report.role == ReplicaRole::Follower && report.replication.unwrap().fenced);
    for n in [old1].into_iter().chain(ns.into_iter().map(|n| n.0)) {
        // The faulted store may refuse to close cleanly.
        let _ = n.shutdown();
    }
    Ok(())
}

#[test]
fn self_contained_multidisk_7000_routing_and_per_disk_fencing_isolation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("primary.img");
    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    cfg.storage.microstore_disks = (0..3)
        .map(|i| MicroStoreDiskSettings {
            disk_id: format!("disk-{i}"),
            control_path: dir.path().join(format!("disk-{i}.img")),
            devices: vec![],
            media_class: MediaClass::Nvme,
            disk_class: None,
            tier_role: None,
            labels: Default::default(),
            shards_override: Some(1),
            backing_devices: vec![format!("phys-{i}")],
        })
        .collect();

    gamja_agent::test_support::create_storage_images(&cfg, 64 << 20)?;
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 3);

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

    // All three MicroStoreShards share the node-wide SlabFabric and have mandatory BlockContainers.
    for shard in router.shards().iter() {
        assert!(shard.block_container().superblock().capacity > 0);
        assert!(node.local_backend().owns_replica(shard.replica_id));
    }

    // :7000 ObjectClient routes writes & reads across mounted shards.
    let mut bucket_ids = Vec::with_capacity(8);
    for i in 1u64..=8 {
        let c = test_pki().create(
            node.rpc_addr(),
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

    // Keep the existing policy service connected while isolating a data disk.
    let tables = contracts::table::PlatformTableClient::from_unified(std::sync::Arc::new(
        test_pki().platform_table(node.rpc_addr())?,
    ));
    let auth = tables.ensure_table(&contracts::table::platform_specs::auth_policies_spec())?;
    let authority = router.shard_for_key(&auth.0.to_be_bytes()).shard_id;
    let root = router.primary_shard();
    let isolated = (0..3)
        .find(|id| *id != authority && *id != root.shard_id)
        .unwrap();
    let &healthy = bucket_ids
        .iter()
        .find(|&&id| router.shard_for_dataset(id).shard_id != isolated)
        .unwrap();
    let fenced = node.fence_microstore_disk(&format!("disk-{isolated}"), "simulated EIO")?;
    assert_eq!(fenced, vec![router.shards()[isolated as usize].replica_id]);
    for shard in router.shards().iter() {
        assert_eq!(
            node.local_backend().is_disk_fenced(shard.replica_id),
            shard.shard_id == isolated
        );
    }
    assert_eq!(router.healthy_shards().len(), 2);
    let registry = node.s3_event_dispatcher().unwrap().registry().clone();
    registry.refresh_periodic(&root)?;

    obj_client
        .put_object_bytes(
            healthy,
            "after-fence",
            b"healthy-disks-serving",
            ObjectCondition::Missing,
            &[],
        )
        .map_err(|e| Error::backend_message(format!("existing bucket write after fence: {e}")))?;
    let info = obj_client.head_object(healthy, "after-fence")?;
    let mut after = Vec::new();
    obj_client.get_range(&info, 0, info.size, &mut after)?;
    assert_eq!(after, b"healthy-disks-serving");

    use contracts::containers::Directory;
    // The existing authority can still reserve a new name after the fault.
    let catalog = test_pki().catalog(node.rpc_addr())?;
    let request = super::outbox_fixture::create_bucket_req("bkt-unpinned-after-fence");
    let unpinned_bucket = catalog.create(super::replicated_pair::reserved(&tables, request)?)?;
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

    // Existing buckets pinned to the fenced disk must fail closed instead of redirecting.
    if let Some(&fenced_ds) = bucket_ids
        .iter()
        .find(|&&ds| router.shard_for_dataset(ds).shard_id == isolated)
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
            "existing dataset pinned to the fenced shard must not redirect"
        );
    }

    let request = super::outbox_fixture::create_bucket_req("catalog-offline");
    let claimed = super::replicated_pair::reserved(&tables, request)?;
    node.fence_microstore_disk(&root.disk_id, "catalog route lost")?;
    registry.refresh_periodic(&root)?;
    drop((root, registry));
    assert!(matches!(catalog.create(claimed), Err(Error::Conflict(_))));
    node.fence_microstore_disk(&format!("disk-{authority}"), "policy route lost")?;
    let request = super::outbox_fixture::create_bucket_req("unknown-authority");
    assert!(super::replicated_pair::reserved(&tables, request).is_err());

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
        slab::{SlabPort, SlabRef},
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
        let container = meta_store.block_container();
        c.meta_ring = Some((
            Arc::clone(container.ring_wal(volume::block_container::RingLane::MetaWal)),
            container.store_id(),
        ));
        Ok(Arc::new(SlabFabric::new(c, tr)?))
    };
    let fabric = mk_fabric(targets.clone(), bt as Arc<dyn ShardTransport>)?;
    let legacy_ptr = fabric.put(&vec![0x7Eu8; 16 * 1024])?;
    assert!(
        replication::slab::plan_placement_with_policy(
            test_slab(1),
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
                test_slab(9),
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
            test_slab(9),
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
            let inst = cat_obj.containers(ContainerKind::Bucket).unwrap()[i]
                .bucket_instance()
                .unwrap();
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
        let sid = sp.slab_ids[0];
        assert_eq!(fabric.slab_storage_profile(sid).as_ref(), Some(prof));
        if prof.profile_id == "cold-rf1" {
            rf1_node = sp.shard_nodes[0].clone();
        }
        written_slabs.push(sid);
    }
    let gc_old = contracts::object_meta::decode_object(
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
    .slab_ids[0];
    let _ =
        obj_router.put_object_bytes(DatasetId(101), "gc.bin", b"new", ObjectCondition::Any, &[])?;
    obj_router.delete_object(DatasetId(101), "gc.bin", ObjectCondition::Any)?;
    let gc_engine = pool::gc::OnlineGcEngine::for_runtime(
        Arc::clone(router.primary_shard().runtime()),
        pool::gc::OnlineGcConfig::default(),
    )?;
    let collect = || gc_engine.run_once(Default::default());
    for _ in 0..3 {
        collect()?;
    }
    assert_eq!(fabric.cas_index().slab_live_extents(gc_old).unwrap_or(0), 0);

    // A general and a bound slab, both < 50% live: one pass moves both, the bound
    // one only into a slab with its own profile and placement.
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
    let stripe_shards = |fab: &SlabFabric, sid: SlabRef| -> Vec<Vec<(u8, [u8; 16], String)>> {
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
    collect()?;
    for slab in [pos_slab, frag_slab] {
        assert!(fabric.directory().slab_stripes(slab).is_empty(), "{slab:?}");
    }
    assert_eq!(fabric.get(&pos_keep)?.as_ref(), pos_keep_bytes.as_slice());
    let moved_ptr = fabric.resolve(&kept_ptr);
    let moved_slab = moved_ptr.slab_id;
    let frag_shards = stripe_shards(&fabric, moved_slab);
    let nodes: BTreeSet<_> = frag_shards[0].iter().map(|(_, _, node)| node).collect();
    assert_eq!((frag_shards.len(), nodes.len()), (1, 3));
    assert_ne!(fabric.resolve(&pos_keep).slab_id, moved_slab);
    assert!(
        fabric.slab_storage_profile(moved_slab).as_ref() == Some(&rf3)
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

    // 4. Reopen with Cold RF1 node removed: bindings, compact, legacy extent, HA OK / RF1 fail closed.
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
    let (owner2, workers2, router2, obj2) = open_stack(Arc::clone(&fab2))?;
    pool::gc::OnlineGcEngine::for_runtime(
        Arc::clone(router2.primary_shard().runtime()),
        pool::gc::OnlineGcConfig::default(),
    )?
    .run_once(Default::default())?;
    assert!(
        fab2.slab_storage_profile(moved_slab).as_ref() == Some(&rf3)
            && stripe_shards(&fab2, moved_slab) == frag_shards
            && fab2.read_verified_profile_bytes(&[moved_ptr], Some(&kept_sum))? == kept_chunk
            && fab2.slab_storage_profile(written_slabs[0]).as_ref() == Some(&rf3)
            && fab2.get(&legacy_ptr)?.as_ref() == vec![0x7Eu8; 16 * 1024].as_slice()
    );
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
            membership: None,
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
        test_pki().create(
            node.rpc_addr(),
            contracts::containers::Create {
                kind: ContainerKind::Bucket,
                name: name.into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            },
        )
    };
    let b1 = mk_bucket("ilm-b")?;
    let b1_inst = b1.bucket_instance()?;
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
        b2.bucket_instance()?.id() != b1_inst.id()
            && reg.resolve_for_bucket(b2.bucket_instance()?)?.is_none()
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

use contracts::slab::forward::{CLOSED_KEY, MoveLedger, Plan, Write, closed_with, retired_after};

/// Stands in for a lane: one that does not lead, one whose leader moved after
/// the plan, or a first whose order lands an earlier decision.
struct Lane(
    Option<std::sync::Arc<pool::approval::Runtime>>,
    /// A body in the slab being moved, written while the move is undecided.
    Option<(std::sync::Arc<replication::slab::SlabFabric>, Vec<u8>)>,
);

impl MoveLedger for Lane {
    fn visit_owners(
        &self,
        emit: &mut dyn FnMut(contracts::slab::ExtentPtr) -> Result<()>,
    ) -> Result<()> {
        self.0.as_ref().unwrap().visit_owners(emit)
    }

    fn plan(&self) -> Result<Option<Plan>> {
        self.0.as_ref().map_or(Ok(None), |order| order.plan())
    }

    fn closed(&self) -> Result<Option<Vec<u8>>> {
        self.0.as_ref().map_or(Ok(None), |order| order.closed())
    }

    fn decide(&self, plan: &Plan, rows: &[Write]) -> Result<()> {
        let Some((fabric, body)) = &self.1 else {
            return Err(Error::Conflict("leadership moved".into()));
        };
        let order = self.0.as_ref().unwrap();
        if rows
            .iter()
            .any(|r| contracts::slab::forward::row_forward_key(&r.key))
        {
            use contracts::slab::SlabPort;
            assert!(matches!(fabric.put(body), Err(Error::Conflict(_))));
            let listed = rows.last().unwrap();
            let before = listed.before.clone();
            let held = before.as_deref().unwrap_or_default();
            let after = Some(retired_after(held));
            let key = listed.key.clone();
            order.decide(plan, &[Write { key, before, after }])?;
        }
        order.decide(plan, rows)
    }
}

#[test]
fn guarded_seal_takes_the_active_slab_once_under_the_configured_policy() -> Result<()> {
    use contracts::{
        agent::{SealSegmentReport, SealSegmentRequest},
        slab::SlabPort,
    };
    use replication::slab::ShardTransport;
    let mut pair = super::replicated_pair::K4ReplicatedAgentPair::start("guarded-seal", 84)?;
    let cluster = pair.primary().replication_cluster().unwrap();
    let fabric = std::sync::Arc::clone(pair.primary().slab_fabric());
    let twin = std::sync::Arc::clone(pair.follower().slab_fabric());
    let orders = [pair.primary(), pair.follower()].map(|node| node.pool_runtime().unwrap());
    // A follower projects, and frees its own slots, after the writer returns.
    let caught_up = || {
        while orders[1].projected_order() < orders[0].projected_order() {
            thread::sleep(Duration::from_millis(5));
        }
    };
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
    assert_eq!((report.segments_sealed, report.inventory), (1, None));
    assert_ne!(fabric.active_slab_id(), kept.slab_id);
    // Compaction removes this slab at once: it still counts as sealed.
    let (dead, live) = (fabric.put(&noise(2, 255))?, fabric.put(&noise(3, 64))?);
    fabric.release(&dead)?;
    // A lane that does not lead, or is gone, lets nothing move. A lane whose
    // leader moves after the plan refuses the closing, so nothing is decided. An
    // earlier decision landing after a pass was planned refuses it: the bytes
    // stay, the stripes it wrote have no owner, and the next pass retires them.
    let lanes = |node: &gamja_agent::AgentNode| {
        [0, 1].map(|shard| {
            let shard = node.microstore_router().shard_by_id(shard).unwrap();
            shard.runtime().clone()
        })
    };
    let real = lanes(pair.primary());
    let install =
        |fabric: &replication::slab::SlabFabric, shard, lane: std::sync::Arc<dyn MoveLedger>| {
            fabric.install_ledger(shard, std::sync::Arc::downgrade(&lane));
            lane
        };
    let stand_in = |shard, order| install(&fabric, shard, std::sync::Arc::new(Lane(order, None)));
    let restore = |shard: u32| {
        install(&fabric, shard, real[shard as usize].clone());
    };
    let collect = || admin.trigger_online_gc(Default::default());
    // Every shard collects the shared fabric: add up what each of them moved.
    let compact = || {
        collect().map(|report| {
            let moved = report.detail.split("compacted_slabs=").skip(1);
            moved
                .filter_map(|rest| rest.split(' ').next()?.parse::<u64>().ok())
                .sum::<u64>()
        })
    };
    let refused = |result: Result<u64>| {
        assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
        assert_eq!(
            fabric.get_extent_bypass_cache(&live).unwrap().as_ref(),
            noise(3, 64)
        );
    };
    let lane = stand_in(1, None);
    assert_eq!(seal(false)?.segments_sealed, 1);
    assert_eq!(compact()?, 0);
    drop(lane);
    assert_eq!(compact()?, 0);
    let lane = stand_in(1, Some(real[1].clone()));
    refused(compact());
    drop(lane);
    restore(1);
    // The leader of lane 0 moves too, so the pass is not given up: a member that
    // does not lead every lane neither deduplicates into the source nor clones it.
    let moved_on =
        |order| std::sync::Arc::new(Lane(Some(order), None)) as std::sync::Arc<dyn MoveLedger>;
    let lane = install(&fabric, 0, moved_on(real[0].clone()));
    refused(compact());
    let second = stand_in(1, None);
    assert!(matches!(fabric.put(&noise(3, 64)), Err(Error::Conflict(_))));
    assert!(matches!(fabric.pin(&live), Err(Error::Conflict(_))));
    drop(lane);
    // Whoever leads lane 0 next ends it without leading the other lane, and both
    // members read what is written afterwards.
    restore(0);
    cluster.try_reclaim_tick()?;
    let written = fabric.put(&noise(3, 64))?;
    let cloned = fabric.pin(&live)?;
    caught_up();
    for ptr in [&written, &cloned] {
        for member in [&fabric, &twin] {
            let read = member.get_extent_bypass_cache(ptr)?;
            assert_eq!(read.as_ref(), noise(3, 64));
        }
    }
    fabric.release(&written)?;
    fabric.release(&cloned)?;
    drop(second);
    restore(1);
    let writing = Some((fabric.clone(), noise(3, 64)));
    let overtaken = Lane(Some(real[0].clone()), writing);
    let lane = install(&fabric, 0, std::sync::Arc::new(overtaken));
    refused(compact());
    drop(lane);
    restore(0);
    assert_eq!(compact()?, 2);
    dry_run_matches_the_source();
    assert!(fabric.directory().slab_stripes(dead.slab_id).is_empty());
    // One stripe each. A replicated decision holds at most 127 writes (16384
    // pages, 128 for each), so a move cannot take a row per stripe.
    let spare = [30, 31].map(|seed| fabric.put(&noise(seed, 255)).unwrap());
    let many: Vec<_> = (0..128)
        .map(|i| fabric.put(&block(32, i)).unwrap())
        .collect();
    for ptr in &spare {
        fabric.release(ptr)?;
    }
    seal(false)?;
    assert_eq!(compact()?, 1);
    for (i, ptr) in (0..).zip(&many) {
        assert_eq!(fabric.get_extent_bypass_cache(ptr)?.as_ref(), block(32, i));
    }
    fabric.release_batch(&many)?;
    compact()?;
    // It does not pack into a closed slab either.
    let open = fabric.active_slab_id();
    let closing = Some(closed_with(&[], open, u64::MAX));
    fabric.project_moves(&[(CLOSED_KEY.to_vec(), closing)])?;
    let lane = stand_in(1, None);
    let elsewhere = fabric.put(&noise(30, 1))?;
    assert_ne!(elsewhere.slab_id, open);
    drop(lane);
    restore(1);
    fabric.release(&elsewhere)?;
    // Beside automatic sealing each written slab is sealed exactly once.
    for seed in 4..10 {
        caught_up();
        let ptr = fabric.put(&noise(seed, 255))?;
        let total = stats().sealed_segments_total + 1;
        let sealed = thread::scope(|s| {
            let auto = s.spawn(|| cluster.try_auto_seal_tick().unwrap());
            let guarded = seal(false).unwrap().segments_sealed;
            guarded + auto.join().unwrap().map_or(0, |r| r.segments_sealed)
        });
        assert_eq!((sealed, stats().sealed_segments_total), (1, total));
        fabric.release(&ptr)?;
        compact()?;
    }
    for (ptr, want) in [(kept, noise(1, 255)), (live, noise(3, 64))] {
        assert_eq!(fabric.get_extent_bypass_cache(&ptr)?.as_ref(), want);
    }
    let follower = test_pki().admin(pair.follower().rpc_addr())?;
    let refused = follower.seal_segment(SealSegmentRequest { dry_run: false });
    assert!(matches!(refused, Err(Error::Conflict(_))));
    // A move is one decision: each member resolves an old pointer to the newest
    // place in one step, and a clone of the old pointer pins the moved bytes.
    // A follower keeps a slab while a reference of its own names it, as after a
    // release another lane has yet to apply; a tick frees what the list names.
    let holds = |slab| {
        let local = pair.follower().local_backend().list_local_shards();
        local.unwrap().iter().any(|shard| shard.slab_id == slab)
    };
    // These images hold four slabs: give one back first.
    fabric.release(&kept)?;
    caught_up();
    let puts = [(20, 255), (21, 255), (22, 255), (23, 64), (24, 255)].map(|(seed, n)| {
        let bytes = noise(seed, n);
        (fabric.put(&bytes).unwrap(), bytes)
    });
    let [dead @ .., (old, bytes), (other, _)] = &puts;
    let moved = || {
        seal(false).unwrap();
        compact().unwrap();
        caught_up();
        assert_eq!(twin.resolve(old), fabric.resolve(old));
        assert_eq!(twin.get_extent_bypass_cache(old).unwrap().as_ref(), bytes);
        fabric.resolve(old)
    };
    twin.pin(&dead[0].0)?;
    for (ptr, _) in dead {
        fabric.release(ptr)?;
    }
    let first = moved();
    assert_ne!(first.slab_id, old.slab_id);
    assert_eq!(fabric.pin(old)?, first);
    fabric.release(old)?;
    fabric.release(other)?;
    let second = moved();
    assert_ne!(second.slab_id, first.slab_id);
    assert_eq!(fabric.resolve(&first), second);
    // Still listed after a later decision replaced what the list last added.
    assert!(holds(old.slab_id));
    // A pin alone keeps it too.
    let theirs = fabric.targets_snapshot();
    let others = theirs.iter().map(|target| target.replica).collect();
    let mut proof = twin.member_proof(Default::default(), others)?;
    proof.prove(dead[0].0)?;
    twin.release(&dead[0].0)?;
    let follower_tick = || {
        let cluster = pair.follower().replication_cluster().unwrap();
        cluster.try_reclaim_tick().unwrap();
        holds(old.slab_id)
    };
    assert!(follower_tick());
    drop(proof);
    assert!(!follower_tick());
    let mut plan = orders[0].plan()?.unwrap();
    plan.configuration = Some(vec![0]);
    assert!(matches!(
        orders[0].decide(&plan, &[]),
        Err(Error::Conflict(_))
    ));
    assert!(orders[1].plan()?.is_none());
    // The row leaves with the last reference.
    fabric.release(old)?;
    seal(false)?;
    compact()?;
    caught_up();
    assert_eq!((fabric.resolve(old), twin.resolve(old)), (*old, *old));
    let dead = fabric.put(&noise(12, 255))?;
    let shared = fabric.put(&noise(13, 64))?;
    twin.pin(&shared)?;
    fabric.release(&dead)?;
    // Without room for a move the seal still counts, and the slab stays open to all.
    let counts = || (stats().sealed_segments_total, stats().errors_total);
    let (sealed, errors) = counts();
    let targets = fabric.targets_snapshot();
    fabric.block_placement();
    assert_eq!(seal(false)?.segments_sealed, 1);
    assert_eq!(compact()?, 0);
    assert_eq!(counts(), (sealed + 1, errors));
    let lane = stand_in(1, None);
    fabric.release(&fabric.pin(&shared)?)?;
    drop(lane);
    restore(1);
    // A pass whose lane 0 leader moved on cannot give itself up.
    fabric.update_targets(targets, None)?;
    let lane = install(&fabric, 0, moved_on(real[0].clone()));
    assert!(matches!(compact(), Err(Error::Conflict(_))));
    drop(lane);
    // A restarted member, here the promoted one, finds moved bytes by the rows.
    drop((cluster, fabric, twin, orders, real));
    pair.restart(true)?;
    let promoted = pair.primary().slab_fabric();
    let first = pair.primary().microstore_router().shard_by_id(0).unwrap();
    let lane = (
        install(promoted, 0, moved_on(first.runtime().clone())),
        install(promoted, 1, std::sync::Arc::new(Lane(None, None))),
    );
    assert!(matches!(
        promoted.put(&noise(13, 64)),
        Err(Error::Conflict(_))
    ));
    drop(lane);
    assert_ne!(promoted.resolve(&live), live);
    assert_eq!(
        promoted.get_extent_bypass_cache(&live)?.as_ref(),
        noise(3, 64)
    );
    pair.shutdown()
}
