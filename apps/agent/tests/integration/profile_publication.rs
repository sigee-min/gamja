//! Contract proofs for immutable publication identity and actual physical layout (#3718).

use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    containers::{Container, Directory, Kind as ContainerKind},
    controller::{AgentRecord, DiskInventoryRecord},
    object_meta,
    ops::{BucketProfileBinding, StorageProfile, StorageProtectionPolicy, StorageTier},
    replication::{ErasureScheme, ReplicaId},
    slab::SlabId,
};
use gamja_agent::{
    lifecycle::StorageProfileRegistry, runtime::microstore_routing::MicroStoreObjectRouter,
};
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, PublicationRequest, PutOutcome, Result,
};
use placement::{
    MediaClass,
    replication::{AgentTargetOptions, assign_unique_target_pools, replica_targets_from_agent},
};
use pool::{MicroStoreConfig, MicroStoreRouter, Pool, PrimaryMicroStoreSpec, approval::Owner};
use replication::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{
    collections::BTreeSet,
    io::{self, Cursor, Read},
    sync::Arc,
};
use volume::Limits;

struct PatternReader {
    rem: usize,
    state: u64,
    fail_after: Option<usize>,
    read_so_far: usize,
    max_buf: usize,
}
impl Read for PatternReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.max_buf = self.max_buf.max(buf.len());
        if let Some(limit) = self.fail_after
            && self.read_so_far >= limit
        {
            return Err(io::Error::other("injected stream interruption"));
        }
        let n = buf.len().min(self.rem).min(256 * 1024);
        let n = self
            .fail_after
            .map_or(n, |limit| n.min(limit.saturating_sub(self.read_so_far)));
        for b in &mut buf[..n] {
            self.state = self
                .state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.state >> 33) as u8;
        }
        self.rem -= n;
        self.read_so_far += n;
        Ok(n)
    }
}

struct FailRead;
impl Read for FailRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("input must not be read on replay"))
    }
}

fn assert_layout(
    fabric: &SlabFabric,
    obj: &ObjectInfo,
    profile: &StorageProfile,
    expect_slabs: bool,
    expect_sum: Option<&str>,
) -> Result<object_meta::EffectiveObjectStorage> {
    let sp = object_meta::decode_object(obj)?
        .storage_profile
        .expect("effective storage_profile");
    assert_eq!(
        (
            sp.profile_id.as_str(),
            sp.profile_revision,
            sp.disk_class.as_str(),
            sp.tier_role.as_str(),
            sp.coding.as_str(),
            sp.verified_checksum.as_deref(),
        ),
        (
            profile.profile_id.as_str(),
            profile.revision,
            profile.disk_class.as_str(),
            profile.tier_role.as_str(),
            profile.protection.coding_label().as_str(),
            expect_sum,
        )
    );
    if !expect_slabs {
        assert!(
            sp.slab_ids.is_empty()
                && sp.disk_ids.is_empty()
                && sp.shard_nodes.is_empty()
                && sp.shard_replicas.is_empty(),
            "empty/zero-only object must not invent storage: {sp:?}"
        );
        return Ok(sp);
    }
    assert!(!sp.slab_ids.is_empty(), "expected physical slab IDs");
    let (mut dir_nodes, mut dir_reps) = (BTreeSet::new(), BTreeSet::new());
    for &raw_sid in &sp.slab_ids {
        let sid = SlabId(raw_sid);
        assert_eq!(fabric.slab_storage_profile(sid).as_ref(), Some(profile));
        let stripes = fabric.directory().slab_stripes(sid);
        assert!(!stripes.is_empty(), "recorded slab {sid:?} missing in dir");
        for r in stripes {
            for s in &r.location.shards {
                dir_nodes.insert(s.node.clone());
                dir_reps.insert(model::hex::encode(&s.replica));
            }
        }
    }
    assert_eq!(
        sp.shard_nodes.iter().cloned().collect::<BTreeSet<_>>(),
        dir_nodes
    );
    assert_eq!(
        sp.shard_replicas.iter().cloned().collect::<BTreeSet<_>>(),
        dir_reps
    );
    Ok(sp)
}

#[test]
fn profile_publication_identity_actual_layouts_rotation_and_recovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let bt = Arc::new(BlockTransport::new());
    let mut targets = Vec::new();
    let mut meta_store = None;
    for n in 1u8..=3 {
        for (r, media, cls, role, cap) in [
            (n, MediaClass::Nvme, "nvme-hot", "hot", 64u64 << 20),
            (n + 10, MediaClass::Hdd, "hdd-cold", "cold", 1u64 << 30),
        ] {
            let store = Pool::create_self_contained_image(
                dir.path().join(format!("d{r}.img")),
                cap,
                Limits::default(),
            )?
            .raw_store();
            if n == 1 && cls == "nvme-hot" {
                meta_store = Some(Arc::clone(&store));
            }
            let disk = DiskInventoryRecord {
                disk_id: format!("n{n}-{cls}"),
                replica_id: ReplicaId([r; 16]),
                pool_id: model::hex::encode(&store.id()),
                media_class: media,
                disk_class: Some(cls.into()),
                tier_role: Some(role.into()),
                labels: [("disk_class".into(), cls.into())].into_iter().collect(),
                backing_devices: vec![format!("dev-{r}")],
                capacity_bytes: cap,
                unavailable_bytes: 0,
                healthy: true,
                generation: 1,
            };
            bt.register_container(disk.replica_id, store.block_container());
            let agent: AgentRecord = serde_json::from_value(serde_json::json!({
                "replica_id": disk.replica_id, "pool_id": disk.pool_id, "node_id": format!("n{n}"),
                "rack": "r1", "rpc_addr": "127.0.0.1:7000", "role": "primary", "node_state": "active",
                "last_heartbeat_ms": 1, "labels": {}, "disks": [disk],
            }))
            .unwrap();
            targets.extend(replica_targets_from_agent(
                &agent,
                AgentTargetOptions::default(),
            )?);
        }
    }
    assign_unique_target_pools(&mut targets)?;
    let meta_store = meta_store.unwrap();
    let mut cfg = SlabConfig::new(targets);
    cfg.meta_ring = Some(Arc::clone(
        meta_store
            .block_container()
            .ring_wal(volume::block_container::RingLane::MetaWal),
    ));
    let fabric = Arc::new(SlabFabric::new(
        cfg.clone(),
        bt.clone() as Arc<dyn ShardTransport>,
    )?);
    let img = dir.path().join("agent.img");
    drop(Pool::create_self_contained_image(
        &img,
        64 << 20,
        Limits::default(),
    )?);
    let container: Container =
        contracts_test_support::MemCatalog::container(ContainerKind::Bucket, "b", 201, 1);
    let inst = container.bucket_instance();
    let catalog: Arc<dyn Directory> =
        Arc::new(contracts_test_support::MemCatalog::new(vec![container]));
    let hot = StorageProfile {
        profile_id: "hot-rf3".into(),
        revision: 1,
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
        updated_at_ms: 0,
    };
    let cold = StorageProfile {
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
    let bind = |p: &StorageProfile, rev| BucketProfileBinding {
        bucket_name: "b".into(),
        bucket_incarnation: inst.id(),
        dataset_id: 201,
        owner_generation: inst.owner_generation,
        profile_id: p.profile_id.clone(),
        profile_revision: p.revision,
        binding_revision: rev,
        updated_at_ms: 0,
    };
    let reg = Arc::new(StorageProfileRegistry::new());
    reg.replace(&[hot.clone(), cold.clone()], &[bind(&hot, 1)])?;
    let open = |fab: Arc<SlabFabric>| -> Result<_> {
        let owner = Arc::new(Owner::open_for_serving_with_fabric(
            std::slice::from_ref(&img),
            Limits::default(),
            Some(Arc::clone(&fab)),
        )?);
        let workers = gamja_agent::lifecycle::ApprovalWorkers::start(&[(&owner, 1)])?;
        let router = Arc::new(MicroStoreRouter::open_with_primary_and_fabric(
            PrimaryMicroStoreSpec {
                config: MicroStoreConfig::default(),
                primary_owner: Arc::clone(&owner),
                primary_disk_id: "disk-0".into(),
                primary_media_class: MediaClass::Nvme,
                extra_disks: Vec::new(),
                image_capacity: 64 << 20,
                fabric: Some(Arc::clone(&fab)),
            },
        )?);
        let obj = Arc::new(
            MicroStoreObjectRouter::new(Arc::clone(&router)).with_storage_profiles(
                Arc::clone(&catalog),
                Arc::clone(&reg),
                fab,
            ),
        );
        Ok((owner, workers, router, obj))
    };

    let (owner, workers, router, obj) = open(Arc::clone(&fabric))?;
    let ds = DatasetId(201);
    let ordinary = vec![0x5Au8; 128 * 1024];
    let ord_sum = model::hex::encode(&ChunkId::from_bytes(&ordinary).0);
    let req = PublicationRequest {
        dataset_id: ds,
        key: "p.bin".into(),
        request_id: ChunkId::from_bytes(b"pub-id-1"),
        signature: ChunkId::from_bytes(&ordinary),
        condition: ObjectCondition::Missing,
        application_metadata: Vec::new(),
    };
    let orig = obj
        .put_object_once(&req, &mut Cursor::new(&ordinary))?
        .into_info();
    let orig_sp = assert_layout(&fabric, &orig, &hot, true, Some(&ord_sum))?;
    assert_eq!(obj.lookup_publication(&req)?.as_ref(), Some(&orig));

    // Empty, non-empty all-zero, and forced 64 MiB rotation multi-slab inputs.
    let zero_buf = vec![0u8; 128 * 1024];
    let zero_sum = model::hex::encode(&ChunkId::from_bytes(&zero_buf).0);
    let empty_sum = model::hex::encode(&ChunkId::from_bytes(&[]).0);
    let empty_obj = obj
        .put_object_bytes(ds, "empty.bin", &[], ObjectCondition::Missing, &[])?
        .into_info();
    let zero_obj = obj
        .put_object_bytes(ds, "zero.bin", &zero_buf, ObjectCondition::Missing, &[])?
        .into_info();
    assert_layout(&fabric, &empty_obj, &hot, false, Some(&empty_sum))?;
    assert_layout(&fabric, &zero_obj, &hot, false, Some(&zero_sum))?;

    let mut rot_reader = PatternReader {
        rem: 66 * 1024 * 1024,
        state: 0xDEAD_BEEF_CAFE_BABEu64,
        fail_after: None,
        read_so_far: 0,
        max_buf: 0,
    };
    let rot_meta = object_meta::encode(&object_meta::ObjectMeta {
        checksums: Default::default(),
        content_encoding: None,
        content_type: "application/octet-stream".into(),
        etag: String::new(),
        metadata: Default::default(),
        modified: 1_700_000_000,
        sse_kms: None,
        storage_profile: Some(object_meta::EffectiveObjectStorage {
            coding: cold.protection.coding_label(),
            disk_class: cold.disk_class.clone(),
            disk_ids: Vec::new(),
            profile_id: cold.profile_id.clone(),
            profile_revision: cold.revision,
            rf1_risk_ack: false,
            shard_nodes: Vec::new(),
            shard_replicas: Vec::new(),
            slab_ids: Vec::new(),
            tier_role: cold.tier_role.as_str().into(),
            transitioned_from_version: None,
            verified_checksum: None,
            write_quorum: 0,
        }),
        version: object_meta::S3_METADATA_VERSION,
    })?;
    let rot_obj = obj
        .put_object(
            ds,
            "rot.bin",
            &mut rot_reader,
            ObjectCondition::Missing,
            &rot_meta,
        )?
        .into_info();
    let rot_sum = rot_obj.content_hash.map(|h| model::hex::encode(&h.0));
    let rot_sp = assert_layout(&fabric, &rot_obj, &cold, true, rot_sum.as_deref())?;
    assert!(
        rot_reader.max_buf <= 1024 * 1024
            && rot_sp.slab_ids.len() >= 2
            && rot_sp.verified_checksum.is_some(),
        "expected bounded multi-slab rotation: max_buf={} slabs={:?}",
        rot_reader.max_buf,
        rot_sp.slab_ids
    );

    // Native same-profile reuse (clone & compose).
    let cloned = obj.clone_object(
        obj.domain_id(),
        &orig,
        "cloned.bin",
        ObjectCondition::Missing,
        &[],
    )?;
    let cloned_sp = assert_layout(&fabric, &cloned, &hot, true, Some(&ord_sum))?;
    assert_eq!(cloned_sp.slab_ids, orig_sp.slab_ids);
    let composed = obj.compose_objects(
        obj.domain_id(),
        &[orig.clone(), cloned.clone()],
        "composed.bin",
        ObjectCondition::Missing,
        &[],
    )?;
    let composed_sp = assert_layout(&fabric, &composed, &hot, true, None)?;
    assert_eq!(composed_sp.slab_ids, orig_sp.slab_ids);
    let (dom, mut bad_sum) = (obj.domain_id(), cloned.clone());
    let s1 = obj.compose_objects(
        dom,
        std::slice::from_ref(&orig),
        "s1",
        ObjectCondition::Missing,
        &[],
    )?;
    assert_eq!(
        assert_layout(&fabric, &s1, &hot, true, Some(&ord_sum))?.slab_ids,
        orig_sp.slab_ids
    );
    let mut bm = object_meta::decode_object(&bad_sum)?;
    bm.storage_profile.as_mut().unwrap().verified_checksum = Some("00".repeat(32));
    bad_sum.application_metadata = object_meta::encode(&bm)?;
    let self_cl = obj.clone_object(dom, &orig, &orig.key, ObjectCondition::Any, &[]);
    let bad_co = obj.compose_objects(
        dom,
        std::slice::from_ref(&bad_sum),
        "bs",
        ObjectCondition::Missing,
        &[],
    );
    assert!(matches!(
        (self_cl, bad_co),
        (Err(Error::InvalidArgument(_)), Err(Error::Corruption(_)))
    ));
    assert!(matches!(obj.head_object(ds, "bs"), Err(Error::NotFound)));

    // Interruption after >= 1 physical write and before publication: no partial result; retry succeeds once.
    let mid_req = PublicationRequest {
        dataset_id: ds,
        key: "mid.bin".into(),
        request_id: ChunkId::from_bytes(b"pub-mid-1"),
        signature: ChunkId::from_bytes(b"mid-sig"),
        condition: ObjectCondition::Missing,
        application_metadata: Vec::new(),
    };
    let mut interrupted = PatternReader {
        rem: 2 * 1024 * 1024,
        state: 42,
        fail_after: Some(1536 * 1024),
        read_so_far: 0,
        max_buf: 0,
    };
    assert!(obj.put_object_once(&mid_req, &mut interrupted).is_err());
    assert!(matches!(
        obj.head_object(ds, "mid.bin"),
        Err(Error::NotFound)
    ));
    assert_eq!(obj.lookup_publication(&mid_req)?, None);
    let mut retry_reader = PatternReader {
        rem: 2 * 1024 * 1024,
        state: 42,
        fail_after: None,
        read_so_far: 0,
        max_buf: 0,
    };
    let mid_ok = obj
        .put_object_once(&mid_req, &mut retry_reader)?
        .into_info();
    assert!(matches!(
        obj.put_object_once(&mid_req, &mut FailRead)?,
        PutOutcome::Replayed { ref info } if info.version == mid_ok.version && info.application_metadata == mid_ok.application_metadata
    ));

    // Overwrite and delete target, restart, and change bucket default to cold-ec21.
    let _ = obj.put_object_bytes(ds, "p.bin", b"overwritten", ObjectCondition::Any, &[])?;
    obj.delete_object(ds, "p.bin", ObjectCondition::Any)?;
    drop((obj, router, workers, owner, fabric));
    reg.replace(&[hot.clone(), cold.clone()], &[bind(&cold, 2)])?;

    let fab2 = Arc::new(SlabFabric::new(
        cfg.clone(),
        bt.clone() as Arc<dyn ShardTransport>,
    )?);
    let (_owner2, _workers2, _router2, obj2) = open(Arc::clone(&fab2))?;
    assert_eq!(obj2.lookup_publication(&req)?.as_ref(), Some(&orig));
    assert!(matches!(
        obj2.put_object_once(&req, &mut FailRead)?,
        PutOutcome::Replayed { ref info }
            if info.version == orig.version
                && info.reference == orig.reference
                && info.application_metadata == orig.application_metadata
    ));
    let mut bad_meta = req.clone();
    bad_meta.application_metadata = b"changed".to_vec();
    let mut bad_sig = req.clone();
    bad_sig.signature = ChunkId::from_bytes(b"other");
    let mut bad_cond = req.clone();
    bad_cond.condition = ObjectCondition::Any;
    for bad in [bad_meta, bad_sig, bad_cond] {
        assert!(matches!(
            obj2.lookup_publication(&bad),
            Err(Error::Conflict(_))
        ));
    }
    // Reopened layout checks & cross-profile streaming compose onto cold-ec21.
    assert_layout(
        &fab2,
        &obj2.head_object(ds, "empty.bin")?,
        &hot,
        false,
        Some(&empty_sum),
    )?;
    assert_layout(
        &fab2,
        &obj2.head_object(ds, "zero.bin")?,
        &hot,
        false,
        Some(&zero_sum),
    )?;
    let rot_reopened = obj2.head_object(ds, "rot.bin")?;
    assert_eq!(
        rot_reopened.application_metadata,
        rot_obj.application_metadata
    );
    assert_layout(
        &fab2,
        &rot_reopened,
        &cold,
        true,
        rot_sp.verified_checksum.as_deref(),
    )?;
    let x_req = PublicationRequest {
        dataset_id: ds,
        key: "xcold.bin".into(),
        request_id: ChunkId::from_bytes(b"pub-xcold-1"),
        signature: ChunkId::from_bytes(b"xcold-sig"),
        condition: ObjectCondition::Missing,
        application_metadata: Vec::new(),
    };
    let x_info =
        obj2.put_composed_once(&x_req, obj2.domain_id(), &[cloned.clone(), cloned.clone()])?;
    let mut expected_x = ordinary.clone();
    expected_x.extend_from_slice(&ordinary);
    let x_sum = model::hex::encode(&ChunkId::from_bytes(&expected_x).0);
    assert_layout(&fab2, &x_info, &cold, true, Some(&x_sum))?;
    assert_eq!(obj2.lookup_publication(&x_req)?.as_ref(), Some(&x_info));
    assert_eq!(
        obj2.put_composed_once(&x_req, [0; 16], &[cloned.clone(), cloned.clone()])?,
        x_info.clone().replayed()
    );
    let (d2, mut wds, mut big) = (obj2.domain_id(), cloned.clone(), cloned.clone());
    (wds.dataset_id, big.size) = (DatasetId(ds.0 + 1), u64::MAX);
    let mut bad_r = x_req.clone();
    bad_r.request_id = ChunkId::from_bytes(b"pub-bad-src");
    for s in [vec![], vec![wds]] {
        assert_eq!(
            obj2.put_composed_once(&x_req, [0; 16], &s)?,
            x_info.clone().replayed()
        );
        assert!(matches!(
            obj2.put_composed_once(&bad_r, d2, &s),
            Err(Error::InvalidArgument(_))
        ));
    }
    let ovf = obj2.compose_objects(
        d2,
        &[big.clone(), big],
        "ovf",
        ObjectCondition::Missing,
        &[],
    );
    let xbs = obj2.clone_object(d2, &bad_sum, "xbs", ObjectCondition::Missing, &[]);
    assert!(matches!(
        (ovf, xbs),
        (Err(Error::InvalidArgument(_)), Err(Error::Corruption(_)))
    ));
    assert!(matches!(obj2.head_object(ds, "xbs"), Err(Error::NotFound)));
    // Reject zero/unrelated domains before native reuse or streamed relocation.
    let mut unrelated = obj2.domain_id();
    unrelated[0] ^= 1;
    let snap = || {
        (
            fab2.cas_index().total_bytes(),
            fab2.cas_index().live_bytes(),
            fab2.meta_wal_used_bytes(),
        )
    };
    let before = snap();
    let src = std::slice::from_ref(&cloned);
    let mut i = 0;
    for dom in [[0; 16], unrelated] {
        for meta in [cloned.application_metadata.as_slice(), &[]] {
            let (k_cl, k_co, k_pc) = (
                format!("bd-{i}-cl"),
                format!("bd-{i}-co"),
                format!("bd-{i}-pc"),
            );
            i += 1;
            let mut bad_req = x_req.clone();
            bad_req.key = k_pc.clone();
            bad_req.request_id = ChunkId::from_bytes(k_pc.as_bytes());
            bad_req.application_metadata = meta.to_vec();
            for res in [
                obj2.clone_object(dom, &cloned, &k_cl, ObjectCondition::Missing, meta),
                obj2.compose_objects(dom, src, &k_co, ObjectCondition::Missing, meta),
                obj2.put_composed_once(&bad_req, dom, src),
            ] {
                assert!(matches!(res, Err(Error::InvalidArgument(_))));
            }
            for k in [&k_cl, &k_co, &k_pc] {
                assert!(matches!(obj2.head_object(ds, k), Err(Error::NotFound)));
            }
            assert_eq!(obj2.lookup_publication(&bad_req)?, None);
            assert_eq!(snap(), before);
        }
    }
    drop((obj2, _router2, _workers2, _owner2, fab2));
    let fab3 = Arc::new(SlabFabric::new(cfg, bt as Arc<dyn ShardTransport>)?);
    let (_owner3, _workers3, _router3, obj3) = open(Arc::clone(&fab3))?;
    assert_layout(
        &fab3,
        &obj3.head_object(ds, "xcold.bin")?,
        &cold,
        true,
        Some(&x_sum),
    )?;
    assert_eq!(
        obj3.put_composed_once(&x_req, obj3.domain_id(), &[cloned.clone(), cloned])?,
        x_info.replayed()
    );
    Ok(())
}
