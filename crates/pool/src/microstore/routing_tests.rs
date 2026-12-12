//! Regression tests for MicroStore cold expansion, stable shard identities, untruncated
//! backfill, and per-disk failure isolation when Shard 0 is fenced.
#![forbid(unsafe_code)]

use super::{
    DiskSpec, MicroStoreConfig, MicroStoreRouter, PrimaryDiskMicroStoreSpec,
    routing::{self, MAX_PINNED_ROUTES, RouterTopology},
};
use crate::test_support::DispatchWorkers;
use contracts::{
    block::{BlockAdmin, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use std::sync::Arc;
use tempfile::TempDir;

fn write_inline_object(
    shard: &super::MicroStoreShard,
    ds: DatasetId,
    key: &str,
    body: &[u8],
) -> Result<()> {
    let w = DispatchWorkers::start(shard.runtime(), 1);
    let res = shard.pool().default_user_objects.put_object_bytes(
        ds,
        key,
        body,
        ObjectCondition::Missing,
        &[],
    );
    w.shutdown()?;
    res?;
    Ok(())
}

fn read_inline_object(shard: &super::MicroStoreShard, ds: DatasetId, key: &str) -> Result<Vec<u8>> {
    let info = shard.pool().default_user_objects.head_object(ds, key)?;
    let mut buf = Vec::new();
    shard
        .pool()
        .default_user_objects
        .get_range(&info, 0, info.size, &mut buf)?;
    Ok(buf)
}

fn find_dataset_changing_owner(old_ids: &[u32], new_ids: &[u32], start: u64) -> DatasetId {
    let score = |sid: u32, ds: DatasetId| -> (u64, u32) {
        let mut h = blake3::Hasher::new();
        h.update(routing::DATASET_ROUTE_DOMAIN);
        h.update(&sid.to_be_bytes());
        h.update(&ds.0.to_be_bytes());
        let d = h.finalize();
        let b = d.as_bytes();
        (
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            sid,
        )
    };
    let winner = |ids: &[u32], ds: DatasetId| -> u32 {
        *ids.iter().max_by_key(|&&sid| score(sid, ds)).unwrap()
    };
    for raw in start..start + 10_000 {
        let ds = DatasetId(raw);
        if winner(old_ids, ds) != winner(new_ids, ds) {
            return ds;
        }
    }
    panic!("no dataset changed rendezvous winner");
}

#[test]
fn cold_expansion_recovers_legacy_inline_objects_in_both_constructors() -> Result<()> {
    let legacy_ds = find_dataset_changing_owner(&[0], &[0, 1], 100);

    // 1. `open_with_fabric` cold expansion without prior live `add_disk`.
    {
        let dir = TempDir::new()?;
        let d0_path = dir.path().join("disk-0.img");
        let d1_path = dir.path().join("disk-1.img");

        // Write legacy inline object directly onto a single-disk store (no route pins, no shard self key).
        {
            let lim = volume::Limits::default();
            drop(crate::Pool::create_image(&d0_path, 32 << 20, lim.clone())?);
            let owner = Arc::new(crate::approval::Owner::open_for_serving(
                std::slice::from_ref(&d0_path),
                lim,
            )?);
            let w = DispatchWorkers::start(owner.runtime(), 1);
            owner.pool().default_user_objects.put_object_bytes(
                legacy_ds,
                "legacy/key",
                b"legacy-fabric-payload",
                ObjectCondition::Missing,
                &[],
            )?;
            w.shutdown()?;
        }

        // Cold restart with expanded disk list `[disk-0, disk-1]` — must recover legacy route before serving.
        let router = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            vec![
                DiskSpec {
                    disk_id: "disk-0".into(),
                    control_path: d0_path.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
                DiskSpec {
                    disk_id: "disk-1".into(),
                    control_path: d1_path,
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
            ],
            32 << 20,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        let owner_shard = router.shard_for_dataset_healthy(legacy_ds)?;
        assert_eq!(owner_shard.shard_id, 0);
        assert_eq!(
            read_inline_object(&owner_shard, legacy_ds, "legacy/key")?,
            b"legacy-fabric-payload"
        );
    }

    // 2. `open_with_primary_disk` cold expansion without prior live `add_disk`.
    {
        let dir = TempDir::new()?;
        let primary_path = dir.path().join("primary.img");
        let extra_path = dir.path().join("extra-1.img");
        let lim = volume::Limits::default();
        drop(crate::Pool::create_image(
            &primary_path,
            32 << 20,
            lim.clone(),
        )?);
        {
            let owner = Arc::new(crate::approval::Owner::open_for_serving(
                std::slice::from_ref(&primary_path),
                lim.clone(),
            )?);
            let w = DispatchWorkers::start(owner.runtime(), 1);
            owner.pool().default_user_objects.put_object_bytes(
                legacy_ds,
                "legacy/primary",
                b"legacy-primary-payload",
                ObjectCondition::Missing,
                &[],
            )?;
            w.shutdown()?;
        }

        let primary_owner = Arc::new(crate::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_path),
            lim.clone(),
        )?);
        let budget = Arc::new(volume::budget::MemoryBudget::new(lim)?);
        let router = MicroStoreRouter::open_with_primary_disk(PrimaryDiskMicroStoreSpec {
            config: MicroStoreConfig::default(),
            primary_owner,
            primary_disk: DiskSpec {
                disk_id: "disk-0".into(),
                control_path: primary_path,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            primary_replica_id: None,
            extra_disks: vec![DiskSpec {
                disk_id: "disk-1".into(),
                control_path: extra_path,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            }],
            image_capacity: 32 << 20,
            fabric: None,
            memory_budget: budget,
            branch_frame_format: contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        })?;
        let owner_shard = router.shard_for_dataset_healthy(legacy_ds)?;
        assert_eq!(owner_shard.shard_id, 0);
        assert_eq!(
            read_inline_object(&owner_shard, legacy_ds, "legacy/primary")?,
            b"legacy-primary-payload"
        );
    }
    Ok(())
}

#[test]
fn inserting_disk_before_secondary_preserves_persisted_shard_ids_and_pins() -> Result<()> {
    let dir = TempDir::new()?;
    let d0 = dir.path().join("disk-0.img");
    let d1 = dir.path().join("disk-1.img");
    let d_new = dir.path().join("disk-new.img");

    let pinned_ds = {
        let router = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            vec![
                DiskSpec {
                    disk_id: "disk-0".into(),
                    control_path: d0.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
                DiskSpec {
                    disk_id: "disk-1".into(),
                    control_path: d1.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
            ],
            32 << 20,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        // Pick a dataset that hashes to shard 1 (`disk-1`).
        let mut target_ds = None;
        for id in 1u64..1000 {
            let ds = DatasetId(id);
            if router.shard_for_dataset_healthy(ds)?.shard_id == 1 {
                target_ds = Some(ds);
                break;
            }
        }
        let ds = target_ds.expect("dataset hashing to shard 1");
        let s1 = router.pin_dataset_healthy(ds)?;
        assert_eq!(s1.shard_id, 1);
        assert_eq!(s1.disk_id, "disk-1");
        write_inline_object(&s1, ds, "k", b"on-disk-1")?;
        ds
    };

    // Reopen with `disk-new` inserted BEFORE `disk-1`.
    let reopened = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            DiskSpec {
                disk_id: "disk-0".into(),
                control_path: d0,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            DiskSpec {
                disk_id: "disk-new".into(),
                control_path: d_new,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            DiskSpec {
                disk_id: "disk-1".into(),
                control_path: d1,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
        ],
        32 << 20,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;

    let s1 = reopened.shard_for_dataset_healthy(pinned_ds)?;
    assert_eq!(s1.shard_id, 1);
    assert_eq!(s1.disk_id, "disk-1");
    assert_eq!(read_inline_object(&s1, pinned_ds, "k")?, b"on-disk-1");

    let shards = reopened.shards();
    let s_new = shards
        .iter()
        .find(|s| s.disk_id == "disk-new")
        .expect("disk-new mounted");
    assert_eq!(s_new.shard_id, 2);
    Ok(())
}

#[test]
fn backfill_counts_only_new_pins_and_rejects_when_capacity_exceeded() -> Result<()> {
    let dir = TempDir::new()?;
    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![DiskSpec {
            disk_id: "disk-0".into(),
            control_path: dir.path().join("disk-0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            shards_override: Some(1),
        }],
        32 << 20,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let s0 = router.primary_shard();

    // Write 3 datasets on shard 0: ds 1 and 2 are already pinned; ds 3 is an unpinned legacy dataset.
    for id in 1u64..=3 {
        write_inline_object(&s0, DatasetId(id), "k", b"v")?;
    }

    // Build a topology with `MAX_PINNED_ROUTES - 1` existing pins (including ds 1 and ds 2) -> budget = 1.
    // Even though ds 1 and ds 2 appear before ds 3 in OBJECTS, ds 3 MUST still be discovered!
    let mut existing_ds = std::collections::HashMap::new();
    existing_ds.insert(DatasetId(1), 0);
    existing_ds.insert(DatasetId(2), 0);
    let mut existing_keys = std::collections::HashMap::new();
    for i in 0..(MAX_PINNED_ROUTES - 3) {
        existing_keys.insert(format!("pad-{i}").into_bytes(), 0);
    }
    let topo_one_slot = RouterTopology::new(
        vec![Arc::clone(&s0)],
        existing_ds.clone(),
        existing_keys.clone(),
    );
    let discovered = routing::discover_unpinned_routes(&topo_one_slot)?;
    assert_eq!(discovered.datasets.len(), 1);
    assert_eq!(discovered.datasets.get(&DatasetId(3)), Some(&0));

    // With 0 remaining slots, ds 3 behind already-pinned ds 1 & ds 2 MUST fail with ResourceExhausted.
    existing_keys.insert(b"pad-last".to_vec(), 0);
    let topo_full = RouterTopology::new(vec![Arc::clone(&s0)], existing_ds, existing_keys);
    let err = routing::discover_unpinned_routes(&topo_full)
        .err()
        .expect("full route table must reject expansion when unpinned legacy dataset exists");
    assert!(matches!(err, Error::ResourceExhausted(_)), "got {err:?}");
    Ok(())
}

#[test]
fn backfill_enumerates_more_than_1024_block_volumes_without_truncation() -> Result<()> {
    let dir = TempDir::new()?;
    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![DiskSpec {
            disk_id: "disk-0".into(),
            control_path: dir.path().join("disk-0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            shards_override: Some(1),
        }],
        64 << 20,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let s0 = router.primary_shard();
    let w = DispatchWorkers::start(s0.runtime(), 1);
    let admin = crate::block::NativeBlockShard::new_for_test(s0.store.clone(), ShardId(0));

    // Create 1,030 distinct block volumes (> MAX_LIST_BLOCK_VOLUMES = 1,024) without pinning.
    let mut volumes = Vec::with_capacity(1_030);
    for i in 1u128..=1_030 {
        let vol = VolumeId(i.to_be_bytes());
        admin.create(vol, OwnerEpoch(1), 4096)?;
        volumes.push(vol);
    }
    w.shutdown()?;

    // Add a second disk: backfill MUST discover and pin ALL 1,030 volumes (not just 1,024).
    router.add_disk(DiskSpec {
        disk_id: "disk-1".into(),
        control_path: dir.path().join("disk-1.img"),
        devices: vec![],
        media_class: MediaClass::Hdd,
        shards_override: Some(1),
    })?;

    for vol in &volumes {
        assert_eq!(
            router.shard_for_key_healthy(&vol.0)?.shard_id,
            0,
            "volume {:?} was truncated during backfill",
            vol
        );
    }
    Ok(())
}

#[test]
fn fencing_shard_zero_still_allows_unpinned_writes_on_healthy_siblings() -> Result<()> {
    let dir = TempDir::new()?;
    let d0 = dir.path().join("disk-0.img");
    let d1 = dir.path().join("disk-1.img");

    let (pinned_on_zero, unpinned_after_fence_ds, unpinned_after_fence_key) = {
        let router = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            vec![
                DiskSpec {
                    disk_id: "disk-0".into(),
                    control_path: d0.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
                DiskSpec {
                    disk_id: "disk-1".into(),
                    control_path: d1.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
            ],
            32 << 20,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;

        // Pin one dataset on shard 0 before fencing.
        let mut ds_zero = None;
        for id in 1u64..1000 {
            let ds = DatasetId(id);
            if router.shard_for_dataset_healthy(ds)?.shard_id == 0 {
                ds_zero = Some(ds);
                break;
            }
        }
        let ds_zero = ds_zero.expect("dataset hashing to shard 0");
        assert_eq!(router.pin_dataset_healthy(ds_zero)?.shard_id, 0);

        // Fence shard 0 (`disk-0`).
        let _ = router.fence_disk("disk-0", "simulated EIO");

        // Existing dataset pinned to shard 0 MUST fail closed (never redirected).
        assert!(matches!(
            router.pin_dataset_healthy(ds_zero),
            Err(Error::Conflict(_))
        ));

        // Unpinned dataset and unpinned key MUST succeed on healthy shard 1 even while shard 0 is fenced.
        let new_ds = DatasetId(90_001);
        let s_ds = router.pin_dataset_healthy(new_ds)?;
        assert_eq!(s_ds.shard_id, 1);
        write_inline_object(&s_ds, new_ds, "after-fence", b"ok-on-shard-1")?;

        let new_key = b"unpinned-key-after-fence".to_vec();
        let s_key = router.pin_key_healthy(&new_key)?;
        assert_eq!(s_key.shard_id, 1);

        (ds_zero, new_ds, new_key)
    };

    // Reopen with both disks healthy: pins committed on shard 1 while shard 0 was fenced MUST survive.
    let reopened = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            DiskSpec {
                disk_id: "disk-0".into(),
                control_path: d0,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            DiskSpec {
                disk_id: "disk-1".into(),
                control_path: d1,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
        ],
        32 << 20,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(
        reopened.shard_for_dataset_healthy(pinned_on_zero)?.shard_id,
        0
    );
    let s1 = reopened.shard_for_dataset_healthy(unpinned_after_fence_ds)?;
    assert_eq!(s1.shard_id, 1);
    assert_eq!(
        read_inline_object(&s1, unpinned_after_fence_ds, "after-fence")?,
        b"ok-on-shard-1"
    );
    assert_eq!(
        reopened
            .shard_for_key_healthy(&unpinned_after_fence_key)?
            .shard_id,
        1
    );
    Ok(())
}

#[test]
fn interrupted_migration_persists_identities_before_pins_and_survives_reordered_mounts()
-> Result<()> {
    let tmp = TempDir::new()?;
    let d0 = tmp.path().join("disk-0");
    let d1 = tmp.path().join("disk-1");
    let d2 = tmp.path().join("disk-2");
    let cap = 32 << 20;
    let ds1 = DatasetId(81_001);
    let ds2 = DatasetId(81_002);

    let make_spec = |id: &str, path: &std::path::Path| DiskSpec {
        disk_id: id.into(),
        control_path: path.to_path_buf(),
        devices: vec![],
        media_class: MediaClass::Hdd,
        shards_override: Some(1),
    };

    // Provision 3 legacy disks (no SHARD_SELF_KEY, no ROUTE_PREFIX pins) and write unpinned data.
    {
        let cfg = MicroStoreConfig::default();
        let budget = Arc::new(super::MemoryBudget::new(cfg.limits.clone())?);
        let mut next = 0u32;
        let mut shards = Vec::new();
        for (id, path) in [("disk-0", &d0), ("disk-1", &d1), ("disk-2", &d2)] {
            shards.extend(super::provision::open_disk_shards(
                &cfg,
                make_spec(id, path),
                cap,
                None,
                &budget,
                &mut next,
                super::provision::OpenDiskMode::for_format(
                    contracts::branch::BranchFrameFormatSource::new_gjbr02(),
                ),
            )?);
        }
        write_inline_object(&shards[1], ds1, "k1", b"legacy-on-disk-1")?;
        write_inline_object(&shards[2], ds2, "k2", b"legacy-on-disk-2")?;

        // Simulate startup interrupted during route backfill by fencing disk-2 before bootstrap.
        shards[2].fence("simulated crash during route backfill");
        assert!(matches!(
            routing::bootstrap_topology_and_routes(shards, false),
            Err(Error::Conflict(_))
        ));
    }

    // Reopen with reordered mounts [disk-0, disk-2, disk-1]: disk-1 already persisted shard_id=1
    // before route backfill failed, so disk-2 receives shard_id=2 and both datasets recover cleanly.
    let reopened = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            make_spec("disk-0", &d0),
            make_spec("disk-2", &d2),
            make_spec("disk-1", &d1),
        ],
        cap,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let s1 = reopened.shard_for_dataset_healthy(ds1)?;
    let s2 = reopened.shard_for_dataset_healthy(ds2)?;
    assert_eq!(s1.shard_id, 1);
    assert_eq!(s1.disk_id, "disk-1");
    assert_eq!(read_inline_object(&s1, ds1, "k1")?, b"legacy-on-disk-1");
    assert_eq!(s2.shard_id, 2);
    assert_eq!(s2.disk_id, "disk-2");
    assert_eq!(read_inline_object(&s2, ds2, "k2")?, b"legacy-on-disk-2");
    Ok(())
}

#[test]
fn load_persisted_routes_rejects_mismatched_pin_ownership_and_unmarked_pinned_shard() -> Result<()>
{
    let tmp = TempDir::new()?;
    let d0 = tmp.path().join("disk-0");
    let d1 = tmp.path().join("disk-1");
    let d2 = tmp.path().join("disk-2");
    let cap = 32 << 20;

    let make_spec = |id: &str, path: &std::path::Path| DiskSpec {
        disk_id: id.into(),
        control_path: path.to_path_buf(),
        devices: vec![],
        media_class: MediaClass::Hdd,
        shards_override: Some(1),
    };

    // Open 3 disks, pin one dataset on shard 1, then remove SHARD_SELF_KEY from disk-1 and disk-2
    // to simulate an interrupted pre-fix migration that committed pins before shard identities.
    let pinned_on_one = {
        let router = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            vec![
                make_spec("disk-0", &d0),
                make_spec("disk-1", &d1),
                make_spec("disk-2", &d2),
            ],
            cap,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        let ds1 = (1u64..10_000)
            .map(DatasetId)
            .find(|&ds| router.shard_for_dataset_healthy(ds).unwrap().shard_id == 1)
            .expect("dataset hashing to shard 1");
        let s1 = router.pin_dataset_healthy(ds1)?;
        assert_eq!(s1.shard_id, 1);
        write_inline_object(&s1, ds1, "k", b"pinned-on-1")?;
        for sid in [1u32, 2u32] {
            let shard = router.topology.load().shard_by_id(sid).unwrap();
            shard.store.commit_kv_ops(
                &[volume::KvOp::Delete(routing::SHARD_SELF_KEY)],
                routing::ROUTE_COMMIT_WAIT,
            )?;
        }
        ds1
    };

    // Reopening with reordered mounts [disk-0, disk-2, disk-1] must fail closed.
    let reordered = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            make_spec("disk-0", &d0),
            make_spec("disk-2", &d2),
            make_spec("disk-1", &d1),
        ],
        cap,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert!(matches!(reordered, Err(Error::Corruption(_))));

    // Reopening in the original order while SHARD_SELF_KEY is absent on a pinned shard must also fail closed.
    let same_order = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            make_spec("disk-0", &d0),
            make_spec("disk-1", &d1),
            make_spec("disk-2", &d2),
        ],
        cap,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert!(matches!(same_order, Err(Error::Corruption(_))));

    // Restore SHARD_SELF_KEY on disk-1 (as 1) and disk-2 (as 2), then forge a pin on disk-1 targeting shard 2.
    {
        let cfg = MicroStoreConfig::default();
        let budget = Arc::new(super::MemoryBudget::new(cfg.limits.clone())?);
        let mut next = 1u32;
        let s1 = super::provision::open_disk_shards(
            &cfg,
            make_spec("disk-1", &d1),
            cap,
            None,
            &budget,
            &mut next,
            super::provision::OpenDiskMode::for_format(
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            ),
        )?
        .pop()
        .unwrap();
        let s2 = super::provision::open_disk_shards(
            &cfg,
            make_spec("disk-2", &d2),
            cap,
            None,
            &budget,
            &mut next,
            super::provision::OpenDiskMode::for_format(
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            ),
        )?
        .pop()
        .unwrap();
        let id1 = routing::encode_route_entry(1)?;
        let id2 = routing::encode_route_entry(2)?;
        let forged_key = routing::dataset_route_kv_key(DatasetId(pinned_on_one.0 + 1));
        s1.store.commit_kv_ops(
            &[
                volume::KvOp::Put(routing::SHARD_SELF_KEY, &id1),
                volume::KvOp::Put(&forged_key, &id2),
            ],
            routing::ROUTE_COMMIT_WAIT,
        )?;
        s2.store.commit_kv_ops(
            &[volume::KvOp::Put(routing::SHARD_SELF_KEY, &id2)],
            routing::ROUTE_COMMIT_WAIT,
        )?;
    }

    let forged = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            make_spec("disk-0", &d0),
            make_spec("disk-1", &d1),
            make_spec("disk-2", &d2),
        ],
        cap,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert!(matches!(forged, Err(Error::Corruption(_))));
    Ok(())
}

#[test]
fn backfill_skips_confirmed_reclaimed_projections_even_with_zero_spare_capacity() -> Result<()> {
    use contracts::unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRbacScope, ProjectionSource,
    };
    use std::collections::HashMap;

    let dir = TempDir::new()?;
    let make_disk = |idx: usize| DiskSpec {
        disk_id: format!("disk-{idx}"),
        control_path: dir.path().join(format!("disk-{idx}")),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: Some(1),
    };
    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        (0..4).map(make_disk).collect(),
        32 << 20,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;

    let make_req = |id: &str| {
        CreateProjectionReq::new(MountProjectionSpec {
            export_path: format!("/exports/{id}"),
            projection_id: ProjectionId::parse(id).expect("valid projection id"),
            source: ProjectionSource::OciRepositoryTag {
                repository: "repo/app".into(),
                reference: "v1".into(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "root".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        })
    };

    let owner = router.shard_by_id(2).expect("shard 2 mounted");
    let proj_store = owner.projection_store();

    // 1. Confirmed empty reclaimed marker: created, deleted (writes reclaimed marker, 0 inodes),
    //    and route unpinned — simulating an interrupted marker release.
    let reclaimed_empty = ProjectionId::parse("proj-reclaimed-empty")?;
    let reclaimed_empty_rk = routing::projection_route_key(reclaimed_empty.as_bytes());
    proj_store.create_projection(&make_req(reclaimed_empty.as_str()))?;
    proj_store.delete_projection(&DeleteProjectionReq {
        projection_id: reclaimed_empty.clone(),
    })?;
    assert!(proj_store.is_deletion_reclaimed(&reclaimed_empty)?);
    assert!(!router.is_key_pinned(&reclaimed_empty_rk));

    // Startup/backfill with ZERO spare route capacity (`total_pins == MAX_PINNED_ROUTES`) must
    // still succeed when only a confirmed empty reclaimed marker is present.
    let mut full_keys = HashMap::with_capacity(MAX_PINNED_ROUTES);
    for i in 0..MAX_PINNED_ROUTES {
        full_keys.insert(format!("pad-{i}").into_bytes(), 0);
    }
    let topo_full = RouterTopology::new(
        router.shards().iter().cloned().collect(),
        HashMap::new(),
        full_keys,
    );
    let discovered = routing::discover_unpinned_routes(&topo_full)?;
    assert!(
        discovered.keys.is_empty(),
        "confirmed empty reclaimed marker must not consume a route slot or fail startup"
    );

    // 2. Add mounted, deleting, and reclaimed-with-staging projections on the same shard.
    let mounted = ProjectionId::parse("proj-mounted")?;
    proj_store.create_projection(&make_req(mounted.as_str()))?;

    let deleting = ProjectionId::parse("proj-deleting")?;
    proj_store.create_projection(&make_req(deleting.as_str()))?;
    owner.store.commit_kv_ops(
        &[volume::KvOp::Put(
            &crate::projection::keys::proj_meta_key(&deleting),
            &[],
        )],
        routing::ROUTE_COMMIT_WAIT,
    )?;

    let reclaimed_staged = ProjectionId::parse("proj-reclaimed-staged")?;
    proj_store.create_projection(&make_req(reclaimed_staged.as_str()))?;
    proj_store.delete_projection(&DeleteProjectionReq {
        projection_id: reclaimed_staged.clone(),
    })?;
    // Simulate an indeterminate create that staged an inode row over the reclaimed marker.
    owner.store.commit_kv_ops(
        &[volume::KvOp::Put(
            &crate::projection::keys::proj_inode_key(&reclaimed_staged, 1, 1),
            b"staged-inode",
        )],
        routing::ROUTE_COMMIT_WAIT,
    )?;
    assert!(!proj_store.is_deletion_reclaimed(&reclaimed_staged)?);

    // With budget == 3 (exact room for mounted, deleting, and staged, 0 spare for the confirmed
    // empty reclaimed marker), discovery succeeds and pins only the 3 active/staged states.
    let mut three_slot_keys = HashMap::with_capacity(MAX_PINNED_ROUTES - 3);
    for i in 0..(MAX_PINNED_ROUTES - 3) {
        three_slot_keys.insert(format!("pad-{i}").into_bytes(), 0);
    }
    let topo_three_slots = RouterTopology::new(
        router.shards().iter().cloned().collect(),
        HashMap::new(),
        three_slot_keys.clone(),
    );
    let discovered = routing::discover_unpinned_routes(&topo_three_slots)?;
    assert_eq!(discovered.keys.len(), 3);
    for id in [&mounted, &deleting, &reclaimed_staged] {
        assert_eq!(
            discovered
                .keys
                .get(&routing::projection_route_key(id.as_bytes())),
            Some(&owner.shard_id),
            "{id} must be discovered and pinned"
        );
    }
    assert!(
        !discovered.keys.contains_key(&reclaimed_empty_rk),
        "confirmed empty reclaimed marker must not be discovered"
    );

    // With budget == 2 (one short of the 3 active/staged states), discovery still fails closed.
    three_slot_keys.insert(b"pad-extra".to_vec(), 0);
    let topo_two_slots = RouterTopology::new(
        router.shards().iter().cloned().collect(),
        HashMap::new(),
        three_slot_keys,
    );
    let err = routing::discover_unpinned_routes(&topo_two_slots)
        .err()
        .expect("mounted/deleting/staged projections must still enforce route capacity");
    assert!(matches!(err, Error::ResourceExhausted(_)), "got {err:?}");

    // Live disk expansion between unpin and marker release must pin the 3 active/staged states
    // while leaving the confirmed empty reclaimed marker unpinned.
    let added = router.add_disk(make_disk(4))?;
    assert_eq!(added.len(), 1);
    assert!(!router.is_key_pinned(&reclaimed_empty_rk));
    for id in [&mounted, &deleting, &reclaimed_staged] {
        let rk = routing::projection_route_key(id.as_bytes());
        assert!(
            router.is_key_pinned(&rk),
            "{id} must be pinned by expansion"
        );
        assert_eq!(router.shard_for_key_healthy(&rk)?.shard_id, owner.shard_id);
    }

    // Releasing the confirmed empty reclaimed marker removes it cleanly with no pin left behind.
    assert!(proj_store.release_reclaimed_projection(&reclaimed_empty)?);
    assert!(!router.is_key_pinned(&reclaimed_empty_rk));
    Ok(())
}
