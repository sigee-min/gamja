//! Contract tests for physical ILM Cold transitions and all three fault points.

use super::{AgentIlmRuntime, StorageProfileRegistry, TransitionFaultPoint};
use crate::catalog::Catalog;
use contracts::{
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    controller::{AgentRecord, DiskInventoryRecord},
    object_meta::{self, ObjectMeta, S3_METADATA_VERSION},
    ops::{IlmAction, IlmPolicy, IlmRule, StorageProfile, StorageProtectionPolicy, StorageTier},
    replication::{ErasureScheme, ReplicaId},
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
    let (dir, cap, bt) = (
        tempfile::tempdir()?,
        32 << 20,
        Arc::new(BlockTransport::new()),
    );
    let mut targets = Vec::new();
    for n in 1u8..=4 {
        for (r, m, c, role) in [
            (n, MediaClass::Nvme, "nvme-hot", "hot"),
            (n + 10, MediaClass::Hdd, "hdd-cold", "cold"),
        ] {
            let store = Pool::create_self_contained_image(
                dir.path().join(format!("d{r}.img")),
                cap,
                Limits::default(),
            )?
            .raw_store();
            let disk = DiskInventoryRecord {
                disk_id: format!("n{n}-{c}"),
                replica_id: ReplicaId([r; 16]),
                pool_id: model::hex::encode(&store.id()),
                media_class: m,
                disk_class: Some(c.into()),
                tier_role: Some(role.into()),
                labels: [("disk_class".into(), c.into())].into_iter().collect(),
                backing_devices: vec![format!("dev-{r}")],
                capacity_bytes: cap,
                unavailable_bytes: 0,
                healthy: true,
                generation: 1,
            };
            bt.register_container(disk.replica_id, store.block_container());
            let agent = serde_json::from_value::<AgentRecord>(serde_json::json!({
                "replica_id": disk.replica_id, "pool_id": disk.pool_id, "node_id": format!("n{n}"), "rack": "r1",
                "rpc_addr": "127.0.0.1:7000", "role": "primary", "node_state": "active", "last_heartbeat_ms": 1, "labels": {},
                "disks": [disk],
            }))
            .unwrap();
            targets.extend(replica_targets_from_agent(
                &agent,
                AgentTargetOptions::default(),
            )?);
        }
    }
    assign_unique_target_pools(&mut targets)?;
    let fabric = Arc::new(SlabFabric::new(
        SlabConfig::new(targets),
        bt as Arc<dyn ShardTransport>,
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
    let ds = DatasetId(
        cat.create(Create {
            kind: ContainerKind::Bucket,
            name: "ilm-b".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?
        .dataset,
    );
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
    let reg = Arc::new(StorageProfileRegistry::new());
    reg.replace(
        &[StorageProfile {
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
        }],
        &[],
    )?;
    let ilm = AgentIlmRuntime::new(
        Arc::clone(&router),
        owner.runtime().clone(),
        cat,
        obj_svc.clone(),
        64,
    )
    .with_storage_profiles(reg, fabric);
    ilm.write_cold_marker(ds, "a.bin", v1, 1_700_000_000_000)?;
    assert!(ilm.is_marked_cold(ds, "a.bin", v1)?);
    let (now_ms, mk_pol) = (
        1_700_000_000_000 + 3 * 86_400_000,
        |pid: Option<&str>, rev| IlmPolicy {
            policy_id: "p".into(),
            dataset: "ilm-b".into(),
            updated_at_ms: 0,
            rules: vec![IlmRule {
                id: "r1".into(),
                prefix: "".into(),
                enabled: true,
                action: IlmAction::TransitionCold {
                    after_days: 1,
                    target_profile_id: pid.map(Into::into),
                    target_profile_revision: rev,
                },
            }],
        },
    );
    // Age-only Cold fails visibly without inferring RF1; explicit EC 2+1 fails closed at DuringCopy/AfterVerification.
    ilm.sync_policies(&[mk_pol(None, None)])?;
    let rf = ilm.tick_at(now_ms, None)?;
    assert_eq!((rf.transitioned_objects, rf.failed_transitions), (0, 1));
    ilm.sync_policies(&[mk_pol(Some("cold-ec21"), Some(1))])?;
    for fault in [
        TransitionFaultPoint::DuringCopy,
        TransitionFaultPoint::AfterVerification,
    ] {
        ilm.inject_next_transition_fault(fault);
        let r = ilm.tick_at(now_ms, None)?;
        assert!(
            (r.transitioned_objects, r.failed_transitions) == (0, 1)
                && obj_svc.head_object(ds, "a.bin")?.version == v1
        );
    }
    ilm.inject_next_transition_fault(TransitionFaultPoint::AfterPublicationBeforeCleanup);
    assert_eq!(ilm.tick_at(now_ms, None)?.transitioned_objects, 1);
    let v2 = obj_svc.head_object(ds, "a.bin")?;
    let sp = object_meta::decode_object(&v2)?
        .storage_profile
        .expect("physical storage_profile recorded");
    assert!(
        (
            sp.profile_id.as_str(),
            sp.profile_revision,
            sp.tier_role.as_str()
        ) == ("cold-ec21", 1, "cold")
            && sp.verified_checksum.as_deref() == Some(want_sum.as_str())
            && sp.shard_nodes.iter().collect::<BTreeSet<_>>().len() == 3
            && !sp.slab_ids.is_empty()
    );
    let mut got = Vec::new();
    obj_svc.get_range(&v2, 0, v2.size, &mut got)?;
    let r4 = ilm.tick_at(now_ms, None)?;
    assert!(got == payload && r4.transitioned_objects == 0 && r4.recovered_transitions >= 1);

    // Empty and non-empty all-zero payloads transition with no invented slabs and converge idempotently.
    for (key, body) in [
        ("empty.bin", Vec::new()),
        ("zero.bin", vec![0u8; 128 * 1024]),
    ] {
        let _ = obj_svc.put_object_bytes(ds, key, &body, ObjectCondition::Missing, &legacy_meta)?;
        let t = ilm.tick_at(now_ms, None)?;
        assert_eq!(t.transitioned_objects, 1, "{key}");
        let moved = obj_svc.head_object(ds, key)?;
        let zsp = object_meta::decode_object(&moved)?.storage_profile.unwrap();
        let want = model::hex::encode(&ChunkId::from_bytes(&body).0);
        assert!(
            zsp.slab_ids.is_empty()
                && zsp.disk_ids.is_empty()
                && zsp.shard_nodes.is_empty()
                && zsp.shard_replicas.is_empty()
                && (zsp.profile_id.as_str(), zsp.tier_role.as_str()) == ("cold-ec21", "cold")
                && zsp.verified_checksum.as_deref() == Some(want.as_str()),
            "{key}: {zsp:?}"
        );
        let t2 = ilm.tick_at(now_ms, None)?;
        assert_eq!(
            t2.transitioned_objects, 0,
            "{key} must converge idempotently"
        );
    }
    Ok(())
}
