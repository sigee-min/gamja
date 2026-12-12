use super::*;
use crate::test_support::DispatchWorkers;
use model::ObjectCondition;
use std::{fs, thread, time::Instant};

fn spec(id: &str, path: PathBuf, media_class: MediaClass, shards: Option<usize>) -> DiskSpec {
    DiskSpec {
        disk_id: id.into(),
        control_path: path,
        devices: vec![],
        media_class,
        shards_override: shards,
    }
}

fn put(shard: &MicroStoreShard, ds: DatasetId, key: &str, data: &[u8]) -> Result<()> {
    shard
        .user_objects()
        .put_object_bytes(ds, key, data, ObjectCondition::Missing, &[])?;
    Ok(())
}

fn check_obj(shard: &MicroStoreShard, ds: DatasetId, key: &str, expected: &[u8]) -> Result<()> {
    let objs = shard.user_objects();
    let info = objs.head_object(ds, key)?;
    let mut out = Vec::new();
    objs.get_range(&info, 0, info.size, &mut out)?;
    assert_eq!(out, expected);
    Ok(())
}

#[test]
fn hdd_enforces_single_shard_and_nvme_scales_single_and_multi_shard() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();

    let hdd_router = MicroStoreRouter::open(
        MicroStoreConfig {
            nvme_shards_per_disk: 4,
            ssd_shards_per_disk: 2,
            ..Default::default()
        },
        vec![spec("hdd-0", p.join("hdd0.img"), MediaClass::Hdd, Some(4))],
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(
        (
            hdd_router.shards().len(),
            hdd_router.shards()[0].media_class,
            p.join("hdd0.img").is_file()
        ),
        (1, MediaClass::Hdd, true)
    );
    drop(hdd_router);

    let single_path = p.join("nvme-single.img");
    let make_single = || DiskSpec {
        devices: vec![single_path.clone()],
        ..spec("nvme-1x", single_path.clone(), MediaClass::Nvme, Some(1))
    };
    let single = MicroStoreRouter::open(
        MicroStoreConfig::default(),
        vec![make_single()],
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(single.shards().len(), 1);
    let w = DispatchWorkers::start(single.shards()[0].runtime(), 1);
    put(
        &single.shards()[0],
        DatasetId(7),
        "parity-key",
        b"single-path-ok",
    )?;
    w.shutdown()?;
    drop(single);
    let reopened = MicroStoreRouter::open(
        MicroStoreConfig::default(),
        vec![make_single()],
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(reopened.shards().len(), 1);
    check_obj(
        &reopened.shards()[0],
        DatasetId(7),
        "parity-key",
        b"single-path-ok",
    )?;
    drop(reopened);

    let multi = MicroStoreRouter::open(
        MicroStoreConfig {
            nvme_shards_per_disk: 4,
            ..Default::default()
        },
        vec![spec(
            "nvme-3x",
            p.join("nvme-3x"),
            MediaClass::Nvme,
            Some(3),
        )],
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let shards = multi.shards();
    assert_eq!(shards.len(), 3);
    assert_eq!(
        shards
            .iter()
            .map(|s| s.store.id())
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    assert_eq!(
        multi.shard_for_key(b"object-alpha").shard_id,
        multi.shard_for_key(b"object-alpha").shard_id
    );
    assert_eq!(
        multi.shard_for_dataset(DatasetId(42)).shard_id,
        multi.shard_for_dataset(DatasetId(42)).shard_id
    );
    Ok(())
}

#[test]
fn every_microstore_uses_runtime_profile_on_provision_and_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut config = MicroStoreConfig::default();
    config.runtime_profile.per_shard_memtable_budget = 7 << 20;
    config.runtime_profile.wal_group_commit_max = 37;
    let disks = vec![spec(
        "nvme-profile",
        dir.path().join("profile"),
        MediaClass::Nvme,
        Some(4),
    )];

    for _ in 0..2 {
        let router = MicroStoreRouter::open(
            config.clone(),
            disks.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        let shards = router.shards();
        assert_eq!(shards.len(), 4);
        for shard in shards.iter() {
            assert_eq!(
                shard.store.overlay_flush_threshold_bytes(),
                config.runtime_profile.per_shard_memtable_budget
            );
            assert_eq!(
                shard.store.wal_group_commit_max(),
                config.runtime_profile.wal_group_commit_max
            );
            assert!(!shard.store.device_io_stats()?.is_empty());
        }
    }
    Ok(())
}

#[test]
fn four_parallel_disk_microstores_scale_writes_and_support_live_hot_disk_add() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let disks: Vec<_> = (0..4u8)
        .map(|i| {
            spec(
                &format!("nvme-{i}"),
                p.join(format!("nvme-{i}.img")),
                MediaClass::Nvme,
                Some(1),
            )
        })
        .collect();
    let router = Arc::new(MicroStoreRouter::open(
        MicroStoreConfig::default(),
        disks,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
    assert_eq!(router.shards().len(), 4);

    let start = Instant::now();
    let shards = router.shards();
    let workers: Vec<_> = shards
        .iter()
        .map(|s| DispatchWorkers::start(s.runtime(), 1))
        .collect();
    thread::scope(|scope| -> Result<()> {
        let handles: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(w, shard)| {
                scope.spawn(move || -> Result<()> {
                    let payload = vec![0xA0u8.wrapping_add(w as u8); 4096];
                    for op in 0..12u32 {
                        put(
                            shard,
                            DatasetId(100 + w as u64),
                            &format!("w{w}/obj-{op:03}"),
                            &payload,
                        )?;
                    }
                    shard.runtime().checkpoint(64)?;
                    Ok(())
                })
            })
            .collect();
        for h in handles {
            h.join().expect("parallel microstore writer panicked")?;
        }
        Ok(())
    })?;
    for w in workers {
        w.shutdown()?;
    }
    assert!(
        start.elapsed().as_secs() < 30,
        "4-shard parallel writes took unexpectedly long"
    );

    let mut pre_counts = std::collections::BTreeMap::<u32, usize>::new();
    for i in 0..400u32 {
        *pre_counts
            .entry(router.shard_for_key(&i.to_be_bytes()).shard_id)
            .or_default() += 1;
    }
    assert_eq!(pre_counts.len(), 4);

    let reader = thread::spawn({
        let r = Arc::clone(&router);
        move || -> Result<()> {
            for i in 0..50u32 {
                assert!(
                    r.shard_for_key(format!("live-{i}").as_bytes())
                        .store
                        .generation()?
                        >= 1
                );
            }
            Ok(())
        }
    });
    let hot_ids = router.add_disk(spec(
        "nvme-hot-4",
        p.join("nvme-hot-4"),
        MediaClass::Nvme,
        Some(2),
    ))?;
    reader.join().expect("reader thread panicked")?;
    assert_eq!(hot_ids, vec![4, 5]);
    let live_shards = router.shards();
    assert_eq!(live_shards.len(), 6);
    check_obj(
        &live_shards[0],
        DatasetId(100),
        "w0/obj-000",
        &[0xA0u8; 4096],
    )?;
    let hot_shard = live_shards.iter().find(|s| s.shard_id == 4).unwrap();
    let hot_w = DispatchWorkers::start(hot_shard.runtime(), 1);
    put(
        hot_shard,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )?;
    check_obj(
        hot_shard,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )?;
    hot_w.shutdown()?;
    Ok(())
}

#[test]
fn self_contained_microstores_have_zero_sidecars_and_share_fabric_and_fence_isolation() -> Result<()>
{
    use replication::slab::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};

    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let img0 = p.join("sc-0.img");
    let img1 = p.join("sc-1.img");

    let transport = Arc::new(BlockTransport::new());
    let tmp_targets = vec![
        placement::replication::ReplicaTarget {
            replica: ReplicaId([0x11; 16]),
            pool: format!("{:032x}", 1u128),
            node: "node-local".into(),
            zone: None,
            rack: None,
            backing_devices: vec![],
            capacity_bytes: 64 << 20,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: placement::TierRole::Hot,
            labels: Default::default(),
            primary_affinity: 100,
            draining: false,
            unhealthy: false,
        },
        placement::replication::ReplicaTarget {
            replica: ReplicaId([0x22; 16]),
            pool: format!("{:032x}", 2u128),
            node: "node-remote".into(),
            zone: None,
            rack: None,
            backing_devices: vec![],
            capacity_bytes: 64 << 20,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: placement::TierRole::Hot,
            labels: Default::default(),
            primary_affinity: 50,
            draining: false,
            unhealthy: false,
        },
    ];
    let mut cfg = SlabConfig::new(tmp_targets);
    cfg.fault_tolerance = 0;
    let shared_fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn ShardTransport>,
    )?);

    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            spec("disk-0", img0.clone(), MediaClass::Nvme, Some(1)),
            spec("disk-1", img1.clone(), MediaClass::Nvme, Some(1)),
        ],
        DEFAULT_SHARD_IMAGE_CAPACITY,
        Some(Arc::clone(&shared_fabric)),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(router.shards().len(), 2);
    for shard in router.shards().iter() {
        assert_eq!(
            shard.store.block_container().replica_id(),
            shard.replica_id.0
        );
        assert!(Arc::ptr_eq(
            shard.pool().blob().inner.fabric.as_ref().unwrap(),
            &shared_fabric
        ));
    }

    // Zero sidecar files anywhere under tempdir.
    for entry in fs::read_dir(p)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            name == "sc-0.img" || name == "sc-1.img",
            "unexpected sidecar {name}"
        );
    }

    let r0 = router.shards()[0].replica_id;
    let r1 = router.shards()[1].replica_id;
    assert_eq!(router.shard_by_replica(r0).unwrap().disk_id, "disk-0");

    // Per-disk fencing isolates disk-0 while disk-1 stays healthy & routable.
    let fenced = router.fence_disk("disk-0", "simulated EIO");
    assert_eq!(fenced, vec![r0]);
    assert!(router.shards()[0].is_fenced());
    assert!(router.shards()[0].check_healthy().is_err());
    assert!(!router.shards()[1].is_fenced());
    assert_eq!(router.healthy_shards().len(), 1);
    assert_eq!(
        router.shard_for_dataset_healthy(DatasetId(99))?.replica_id,
        r1
    );

    assert!(router.fence_replica(r1, "disk-1 fault"));
    assert!(router.shard_for_dataset_healthy(DatasetId(99)).is_err());
    drop(router);

    // Reopen self-contained images cleanly with approval_root == None.
    let reopened = MicroStoreRouter::open(
        MicroStoreConfig::default(),
        vec![
            spec("disk-0", img0, MediaClass::Nvme, Some(1)),
            spec("disk-1", img1, MediaClass::Nvme, Some(1)),
        ],
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(reopened.shards().len(), 2);
    Ok(())
}

fn pure_rendezvous_winner(domain: &[u8], key: &[u8], shard_ids: &[u32]) -> u32 {
    let mut best: Option<(u64, u32)> = None;
    for &sid in shard_ids {
        let mut h = blake3::Hasher::new();
        h.update(domain);
        h.update(&sid.to_be_bytes());
        h.update(key);
        let digest = h.finalize();
        let score = u64::from_be_bytes(digest.as_bytes()[..8].try_into().unwrap());
        let rank = (score, sid);
        if best.is_none_or(|b| rank > b) {
            best = Some(rank);
        }
    }
    best.unwrap().1
}

#[test]
fn add_disk_preserves_existing_datasets_and_keys_across_expansion_and_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let initial_disks = || -> Vec<DiskSpec> {
        (0..4u8)
            .map(|i| {
                spec(
                    &format!("nvme-{i}"),
                    p.join(format!("nvme-{i}.img")),
                    MediaClass::Nvme,
                    Some(1),
                )
            })
            .collect()
    };
    let hot_disk = || {
        spec(
            "nvme-hot-4",
            p.join("nvme-hot-4"),
            MediaClass::Nvme,
            Some(2),
        )
    };

    // Deterministically pick datasets whose pure rendezvous winner flips from 0..4 to 4..6.
    let mut flipping_datasets = Vec::new();
    for raw in 1..2000u64 {
        let key = raw.to_be_bytes();
        let before = pure_rendezvous_winner(b"gamja/microstore/dataset/v1", &key, &[0, 1, 2, 3]);
        let after =
            pure_rendezvous_winner(b"gamja/microstore/dataset/v1", &key, &[0, 1, 2, 3, 4, 5]);
        if after >= 4 && before < 4 {
            flipping_datasets.push((DatasetId(raw), before, after));
            if flipping_datasets.len() == 3 {
                break;
            }
        }
    }
    assert_eq!(flipping_datasets.len(), 3);
    let (pinned_ds, pinned_old, _) = flipping_datasets[0];
    let (backfill_ds, backfill_old, _) = flipping_datasets[1];
    let (new_ds, _, new_expected) = flipping_datasets[2];

    // Pick a key whose pure rendezvous winner also flips from 0..4 to 4..6.
    let (flip_key, flip_key_old) = (1..2000u64)
        .find_map(|raw| {
            let k = raw.to_be_bytes().to_vec();
            let before = pure_rendezvous_winner(b"gamja/microstore/key/v1", &k, &[0, 1, 2, 3]);
            let after = pure_rendezvous_winner(b"gamja/microstore/key/v1", &k, &[0, 1, 2, 3, 4, 5]);
            (after >= 4 && before < 4).then_some((k, before))
        })
        .expect("must find flipping key");

    let concurrent_ds = DatasetId(99_999);
    let concurrent_sid;
    {
        let router = Arc::new(MicroStoreRouter::open(
            MicroStoreConfig::default(),
            initial_disks(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let workers: Vec<_> = router
            .shards()
            .iter()
            .map(|s| DispatchWorkers::start(s.runtime(), 1))
            .collect();

        // 1. Write `pinned_ds` via `pin_dataset_healthy` and `backfill_ds` directly via `shard_for_dataset`
        //    (proving both explicit write-path pinning and `add_disk` backfill discovery work).
        let s_pinned = router.pin_dataset_healthy(pinned_ds)?;
        assert_eq!(s_pinned.shard_id, pinned_old);
        put(&s_pinned, pinned_ds, "obj/pinned", b"pinned-payload-v1")?;

        let s_backfill = router.shard_for_dataset(backfill_ds);
        assert_eq!(s_backfill.shard_id, backfill_old);
        put(&s_backfill, backfill_ds, "obj/backfill", b"backfill-v1")?;

        let s_key = router.pin_key_healthy(&flip_key)?;
        assert_eq!(s_key.shard_id, flip_key_old);

        // 2. Live add_disk (4 -> 6 shards) while another thread concurrently reads & pins.
        let reader_handle = thread::spawn({
            let r = Arc::clone(&router);
            move || -> Result<u32> {
                let s = r.pin_dataset_healthy(concurrent_ds)?;
                for _ in 0..32 {
                    assert_eq!(r.shard_for_dataset_healthy(pinned_ds)?.shard_id, pinned_old);
                }
                Ok(s.shard_id)
            }
        });
        let added = router.add_disk(hot_disk())?;
        assert_eq!(added, vec![4, 5]);
        concurrent_sid = reader_handle.join().expect("concurrent thread panicked")?;

        // Duplicate add_disk must fail closed without mutating topology.
        assert!(router.add_disk(hot_disk()).is_err());
        assert_eq!(router.shards().len(), 6);

        // 3. Pre-existing datasets and keys stay pinned on their original shards with zero NotFound.
        let s_pinned_after = router.shard_for_dataset_healthy(pinned_ds)?;
        assert_eq!(s_pinned_after.shard_id, pinned_old);
        check_obj(
            &s_pinned_after,
            pinned_ds,
            "obj/pinned",
            b"pinned-payload-v1",
        )?;

        let s_backfill_after = router.shard_for_dataset_healthy(backfill_ds)?;
        assert_eq!(s_backfill_after.shard_id, backfill_old);
        check_obj(
            &s_backfill_after,
            backfill_ds,
            "obj/backfill",
            b"backfill-v1",
        )?;

        assert_eq!(
            router.shard_for_key_healthy(&flip_key)?.shard_id,
            flip_key_old
        );
        assert_eq!(
            router.shard_for_dataset_healthy(concurrent_ds)?.shard_id,
            concurrent_sid
        );

        // 4. Brand-new dataset routes to the newly added shard capacity (`>= 4`).
        let s_new = router.pin_dataset_healthy(new_ds)?;
        assert_eq!(s_new.shard_id, new_expected);
        let new_worker = DispatchWorkers::start(s_new.runtime(), 1);
        put(&s_new, new_ds, "obj/new", b"new-capacity-payload")?;
        check_obj(&s_new, new_ds, "obj/new", b"new-capacity-payload")?;
        new_worker.shutdown()?;

        for w in workers {
            w.shutdown()?;
        }
    }

    // 5. Reopen with all 6 shards: durable route pins survive restart cleanly.
    let mut all_disks = initial_disks();
    all_disks.push(hot_disk());
    let reopened = MicroStoreRouter::open(
        MicroStoreConfig::default(),
        all_disks,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(reopened.shards().len(), 6);
    let r_pinned = reopened.shard_for_dataset_healthy(pinned_ds)?;
    assert_eq!(r_pinned.shard_id, pinned_old);
    check_obj(&r_pinned, pinned_ds, "obj/pinned", b"pinned-payload-v1")?;

    let r_backfill = reopened.shard_for_dataset_healthy(backfill_ds)?;
    assert_eq!(r_backfill.shard_id, backfill_old);
    check_obj(&r_backfill, backfill_ds, "obj/backfill", b"backfill-v1")?;

    assert_eq!(
        reopened.shard_for_key_healthy(&flip_key)?.shard_id,
        flip_key_old
    );
    let r_new = reopened.shard_for_dataset_healthy(new_ds)?;
    assert_eq!(r_new.shard_id, new_expected);
    check_obj(&r_new, new_ds, "obj/new", b"new-capacity-payload")?;

    // 6. Unpinning removes durable pins with exact zero residual KV keys.
    reopened.unpin_dataset(pinned_ds)?;
    reopened.unpin_dataset(backfill_ds)?;
    reopened.unpin_dataset(concurrent_ds)?;
    reopened.unpin_dataset(new_ds)?;
    reopened.unpin_key(&flip_key)?;
    for shard in reopened.shards().iter() {
        let snap = shard.snapshot()?;
        let residual: Vec<_> =
            crate::scan::scan_prefix_paged(&snap, b"\x80pool/microstore/route/v1/")
                .collect::<Result<Vec<_>>>()?;
        assert!(
            residual.is_empty(),
            "expected zero residual route pins on shard {} after unpin, found {}",
            shard.shard_id,
            residual.len()
        );
    }
    Ok(())
}
