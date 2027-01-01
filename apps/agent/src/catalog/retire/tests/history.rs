use super::*;

struct RetireFixture {
    catalog: Arc<Catalog>,
    _workers: crate::lifecycle::ApprovalWorkers,
    _slab: Arc<replication::slab::SlabFabric>,
}

impl RetireFixture {
    fn reopen(dir: &std::path::Path) -> Result<Self> {
        Self::open(dir, false)
    }

    fn open(dir: &std::path::Path, expanded: bool) -> Result<Self> {
        let image = dir.join("catalog.img");
        let limits = volume::Limits::default();
        if !image.exists() {
            drop(pool::Pool::create_image(&image, 32 << 20, limits.clone())?);
        }
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            limits.clone(),
        )?);
        let slab = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let disk = |name: &str, count| pool::DiskSpec {
            disk_id: name.into(),
            control_path: dir.join(name),
            devices: Vec::new(),
            media_class: placement::MediaClass::Nvme,
            shards_override: Some(count),
        };
        let mut disks = vec![disk("retire-data", 4)];
        if expanded {
            disks.push(disk("new", 1));
        }
        pool::microstore::create_missing_images(&Default::default(), &disks, 32 << 20)?;
        let router = Arc::new(pool::MicroStoreRouter::open_with_fabric(
            pool::MicroStoreConfig {
                limits,
                ..Default::default()
            },
            disks,
            Some(Arc::clone(&slab)),
        )?);
        let shards = router.shards();
        assert_eq!(shards.len(), if expanded { 5 } else { 4 });
        let owners: Vec<_> = std::iter::once((owner.as_ref(), 1))
            .chain(shards.iter().map(|shard| (shard.owner.as_ref(), 1)))
            .collect();
        let workers = crate::lifecycle::ApprovalWorkers::start(&owners)?;
        drop(shards);
        let catalog = Catalog::open(
            owner,
            router,
            &toml::from_str("devices = []")
                .map_err(|err| Error::InvalidArgument(format!("{err}").into()))?,
            None,
            Arc::new(NoUploads),
        )?;
        Ok(Self {
            catalog,
            _workers: workers,
            _slab: slab,
        })
    }
}

#[test]
fn worm_held_retirement_defers_without_head_of_line_blocking_unrelated_retirement() -> Result<()> {
    use contracts::{
        branch::BranchId,
        branch_cow::pins::{self, HistoryPinKind},
        security_shield::WormLockTarget,
    };

    let dir = tempfile::tempdir()?;
    let fixture = RetireFixture::reopen(dir.path())?;
    let held_bucket = create_bucket(&fixture.catalog, "retire-worm-held")?;
    let free_bucket = create_bucket(&fixture.catalog, "retire-unrelated")?;
    let held_ds = DatasetId(held_bucket.dataset);
    let free_ds = DatasetId(free_bucket.dataset);
    // Ensure the WORM-held record sorts first lexicographically so it sits at head-of-line.
    let held_key = RetireKind::Bucket.record_key(held_ds.0);
    let free_key = RetireKind::Bucket.record_key(free_ds.0);
    assert!(held_key < free_key);

    // Put a blob in each dataset, and pin the held dataset's receipt under a WORM snapshot.
    let held_shard = fixture
        .catalog
        .microstore_router
        .shard_for_dataset_healthy(held_ds)?;
    let held_payload = vec![0x57; 96 * 1024];
    held_shard.user_objects().put_object_bytes(
        held_ds,
        "locked-obj",
        &held_payload,
        model::ObjectCondition::Missing,
        b"",
    )?;
    let info = held_shard
        .user_objects()
        .list_objects(held_ds, "locked-obj", None, 4)?
        .objects
        .into_iter()
        .find(|o| o.key == "locked-obj")
        .expect("locked-obj present");
    let model::ObjectReference::Blob(held_receipt) = info.reference else {
        panic!("expected blob receipt for 96 KiB object");
    };
    let worm = held_shard.worm_lock_store();
    let base_gen = worm.capture_baseline_snapshot()?;
    worm.seal_worm_snapshot(&pool::SealWormSnapshotReq {
        lock_id: "worm-hold-1".into(),
        target: WormLockTarget {
            scope: "bucket:retire-worm-held".into(),
            snapshot_id: "snap-hold-1".into(),
            branch_id: None,
            base_generation: base_gen,
            principal_id: "user:alice".into(),
            reason: "hold".into(),
        },
        sealed_at_ms: 1_000,
        retain_secs: 86_400,
        sealed_by: "test".into(),
        objects: Vec::new(),
        pinned_receipts: vec![held_receipt],
    })?;
    held_shard
        .user_objects()
        .delete_object(held_ds, "locked-obj", model::ObjectCondition::Any)?;

    let free_shard = fixture
        .catalog
        .microstore_router
        .shard_for_dataset_healthy(free_ds)?;
    free_shard.user_objects().put_object_bytes(
        free_ds,
        "ephemeral-obj",
        &vec![0x42; 96 * 1024],
        model::ObjectCondition::Missing,
        b"",
    )?;
    free_shard.user_objects().delete_object(
        free_ds,
        "ephemeral-obj",
        model::ObjectCondition::Any,
    )?;

    // Retire both datasets.
    fixture
        .catalog
        .delete(Kind::Bucket, &held_bucket.name, held_bucket.revision)?;
    fixture
        .catalog
        .delete(Kind::Bucket, &free_bucket.name, free_bucket.revision)?;

    // Reopen and drain: the WORM-held dataset must defer in ReleaseRoute while the unrelated
    // dataset completes to namespace cleanup.
    let tables = fixture.catalog.claim_tables.get().unwrap().clone();
    drop((worm, held_shard, free_shard, fixture));
    let fixture = RetireFixture::reopen(dir.path())?;
    fixture.catalog.claim_tables.get_or_init(|| tables);
    let (steps, finalized) = fixture.catalog.retire_all_with_finalized(64)?;
    assert!(steps > 0);
    assert_eq!(finalized, vec![free_ds]);

    // Unrelated dataset reached namespace cleanup and its retirement record is gone.
    assert!(fixture.catalog.records.load(&free_key)?.is_none());
    for shard in &*fixture.catalog.microstore_router.shards() {
        assert!(shard.pool().dataset_residual_counts(free_ds)?.is_zero());
        let snap = shard.read_snapshot().snapshot()?;
        assert!(
            snap.scan_prefix(&pins::retire_fence_prefix(free_ds), None, 1)?
                .entries
                .is_empty()
        );
    }

    // WORM-held dataset stays pending in ReleaseRoute, unchanged, and fenced across shards.
    let held_raw = fixture
        .catalog
        .records
        .load(&held_key)?
        .expect("WORM-held retirement record must stay pending");
    let held_rec: RetiredRecord = decode(&held_raw)?;
    assert_eq!(held_rec.phase, RetirePhase::ReleaseRoute);
    for shard in &*fixture.catalog.microstore_router.shards() {
        assert!(
            shard
                .snapshot()?
                .get(&pins::retire_fence_key(held_ds, held_rec.kind))?
                .is_some()
        );
    }
    let held_branch = fixture
        .catalog
        .microstore_router
        .primary_shard()
        .branch_store();
    let generation = fixture
        .catalog
        .microstore_router
        .primary_shard()
        .read_snapshot()
        .generation()?;
    assert!(matches!(
        held_branch.pin_history(
            held_ds,
            generation,
            HistoryPinKind::PitSaga,
            &BranchId::parse("blocked-pin")?
        ),
        Err(Error::DatasetRetiring)
    ));
    // Re-running retire_step_with_finalized returns (false, None) without mutating the held record.
    assert_eq!(fixture.catalog.retire_step_with_finalized()?, (false, None));
    assert_eq!(fixture.catalog.records.load(&held_key)?, Some(held_raw));
    Ok(())
}
