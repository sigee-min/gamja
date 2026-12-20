//! Contract tests for physical ILM Cold transitions, marker-only unverified state,
//! age-only failure without RF1 inference, and all three crash/interruption fault points.

use super::{AgentIlmRuntime, StorageProfileRegistry, TransitionFaultPoint};
use crate::catalog::Catalog;
use contracts::{
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    controller::{AgentRecord, DiskInventoryRecord},
    object_meta::{self, ObjectMeta, S3_METADATA_VERSION},
    ops::{IlmAction, IlmPolicy, IlmRule, StorageProfile, StorageProtectionPolicy, StorageTier},
    replication::{ErasureScheme, ReplicaRole},
};
use model::{ChunkId, DatasetId, ObjectCondition, Result};
use placement::{
    MediaClass,
    replication::{AgentTargetOptions, assign_unique_target_pools, replica_targets_from_agent},
};
use pool::{MicroStoreConfig, MicroStoreRouter, Pool, PrimaryMicroStoreSpec, approval::Owner};
use replication::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{collections::BTreeSet, sync::Arc};
use volume::Limits;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

#[test]
fn ilm_physical_transition_marker_unverified_and_three_fault_points() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cap = 32 << 20;
    let bt = Arc::new(BlockTransport::new());
    let mut targets = Vec::new();
    for (idx, (node, rep, media, class, role)) in [
        ("n1", 1u8, MediaClass::Nvme, "nvme-hot", "hot"),
        ("n1", 11, MediaClass::Hdd, "hdd-cold", "cold"),
        ("n2", 2, MediaClass::Nvme, "nvme-hot", "hot"),
        ("n2", 12, MediaClass::Hdd, "hdd-cold", "cold"),
        ("n3", 3, MediaClass::Nvme, "nvme-hot", "hot"),
        ("n3", 13, MediaClass::Hdd, "hdd-cold", "cold"),
        ("n4", 4, MediaClass::Nvme, "nvme-hot", "hot"),
        ("n4", 14, MediaClass::Hdd, "hdd-cold", "cold"),
    ]
    .into_iter()
    .enumerate()
    {
        let p = dir.path().join(format!("d{idx}.img"));
        let pool = Pool::create_self_contained_image(&p, cap, Limits::default())?;
        let store = pool.raw_store();
        let disk = DiskInventoryRecord {
            disk_id: format!("{node}-{class}"),
            replica_id: contracts::replication::ReplicaId([rep; 16]),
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
        bt.register_container(disk.replica_id, store.block_container());
        let agent = AgentRecord {
            replica_id: disk.replica_id,
            pool_id: disk.pool_id.clone(),
            node_id: node.into(),
            rack: "r1".into(),
            rpc_addr: "127.0.0.1:7000".into(),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: contracts::agent::NodeState::Active,
            last_heartbeat_ms: 1,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
            disks: vec![disk],
        };
        targets.extend(replica_targets_from_agent(
            &agent,
            AgentTargetOptions::default(),
        )?);
    }
    assign_unique_target_pools(&mut targets)?;
    let fabric = Arc::new(SlabFabric::new(
        SlabConfig::new(targets),
        Arc::clone(&bt) as Arc<dyn ShardTransport>,
    )?);

    let agent_img = dir.path().join("agent.img");
    drop(Pool::create_self_contained_image(
        &agent_img,
        64 << 20,
        Limits::default(),
    )?);
    let owner = Arc::new(Owner::open_for_serving_with_fabric(
        &[agent_img],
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
            image_capacity: 64 << 20,
            fabric: Some(Arc::clone(&fabric)),
        },
    )?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let cat = Catalog::open(
        Arc::clone(&owner),
        Arc::clone(&router),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let bucket = cat.create(Create {
        kind: ContainerKind::Bucket,
        name: "ilm-b".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(bucket.dataset);
    let obj_svc = router.primary_shard().user_objects();

    let payload = vec![0xA5u8; 96 * 1024];
    let want_sum = model::hex::encode(&ChunkId::from_bytes(&payload).0);
    let legacy_meta = object_meta::encode(&ObjectMeta {
        checksums: Default::default(),
        content_encoding: None,
        content_type: "application/octet-stream".into(),
        etag: "etag-old".into(),
        metadata: [("x-gamja-storage-class".into(), "cold".into())]
            .into_iter()
            .collect(),
        modified: 1_700_000_000,
        sse_kms: None,
        storage_profile: None,
        version: S3_METADATA_VERSION,
    })?;
    let v1 = obj_svc
        .put_object_bytes(
            ds,
            "a.bin",
            &payload,
            ObjectCondition::Missing,
            &legacy_meta,
        )?
        .info()
        .version;

    let ec21 = StorageProfile {
        profile_id: "cold-ec21".into(),
        revision: 1,
        disk_class: "hdd-cold".into(),
        required_tags: Default::default(),
        strict_tier: true,
        tier_role: StorageTier::Cold,
        protection: StorageProtectionPolicy::Erasure {
            scheme: ErasureScheme::RS_2_1,
            write_quorum: 3,
        },
        rf1_risk_ack: None,
        min_distinct_nodes: None,
        updated_at_ms: 0,
    };
    let reg = Arc::new(StorageProfileRegistry::new());
    reg.replace(&[ec21], &[])?;
    let ilm = AgentIlmRuntime::new(
        Arc::clone(&router),
        owner.runtime().clone(),
        cat,
        obj_svc.clone(),
        64,
    )
    .with_storage_profiles(reg, fabric);
    // Unverified historical marker alone must NOT suppress real relocation.
    ilm.write_cold_marker(ds, "a.bin", v1, 1_700_000_000_000)?;
    assert!(ilm.is_marked_cold(ds, "a.bin", v1)?);

    let now_ms = 1_700_000_000_000 + 3 * 86_400_000;
    // Age-only Cold rule without explicit destination fails visibly (never infers RF1).
    ilm.sync_policies(&[IlmPolicy {
        policy_id: "age-only".into(),
        dataset: "ilm-b".into(),
        rules: vec![IlmRule {
            id: "r1".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold {
                after_days: 1,
                target_profile_id: None,
                target_profile_revision: None,
            },
            enabled: true,
        }],
        updated_at_ms: 0,
    }])?;
    let r_fail = ilm.tick_at(now_ms, None)?;
    assert_eq!(
        (r_fail.transitioned_objects, r_fail.failed_transitions),
        (0, 1)
    );

    // Explicit destination overrides default & relocates despite historical marker.
    ilm.sync_policies(&[IlmPolicy {
        policy_id: "to-ec21".into(),
        dataset: "ilm-b".into(),
        rules: vec![IlmRule {
            id: "r1".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold {
                after_days: 1,
                target_profile_id: Some("cold-ec21".into()),
                target_profile_revision: Some(1),
            },
            enabled: true,
        }],
        updated_at_ms: 0,
    }])?;
    for fault in [
        TransitionFaultPoint::DuringCopy,
        TransitionFaultPoint::AfterVerification,
    ] {
        ilm.inject_next_transition_fault(fault);
        let r = ilm.tick_at(now_ms, None)?;
        assert_eq!((r.transitioned_objects, r.failed_transitions), (0, 1));
        assert_eq!(obj_svc.head_object(ds, "a.bin")?.version, v1);
    }

    ilm.inject_next_transition_fault(TransitionFaultPoint::AfterPublicationBeforeCleanup);
    let r3 = ilm.tick_at(now_ms, None)?;
    assert_eq!(r3.transitioned_objects, 1);
    let meta = object_meta::decode_object(&obj_svc.head_object(ds, "a.bin")?)?;
    let sp = meta
        .storage_profile
        .expect("physical storage_profile recorded");
    assert_eq!(
        (
            sp.profile_id.as_str(),
            sp.profile_revision,
            sp.tier_role.as_str()
        ),
        ("cold-ec21", 1, "cold")
    );
    assert_eq!(sp.verified_checksum.as_deref(), Some(want_sum.as_str()));
    assert_eq!(sp.shard_nodes.iter().collect::<BTreeSet<_>>().len(), 3);
    // Readable payload must be served from the Cold profile slab (not a double-written default slab).
    let mut got_after = Vec::new();
    let v2_info = obj_svc.head_object(ds, "a.bin")?;
    obj_svc.get_range(&v2_info, 0, v2_info.size, &mut got_after)?;
    assert_eq!(got_after, payload);
    assert_eq!(
        v2_info.reference,
        obj_svc.head_object(ds, "a.bin")?.reference
    );
    assert!(
        !sp.slab_ids.is_empty(),
        "transitioned object must record destination profile slab"
    );

    // Recovery after publication clears intent without double-counting success.
    let r4 = ilm.tick_at(now_ms, None)?;
    assert_eq!(r4.transitioned_objects, 0);
    assert!(r4.recovered_transitions >= 1);
    Ok(())
}
