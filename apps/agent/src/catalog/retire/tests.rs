use super::*;
use contracts::{
    containers::{Create, Directory, Kind, UploadActivity},
    files::FileKind,
};

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

fn open_catalog(
    img: &std::path::Path,
) -> Result<(
    Arc<pool::approval::Owner>,
    crate::lifecycle::ApprovalWorkers,
    Arc<Catalog>,
)> {
    let owner = Arc::new(pool::approval::Owner::open_for_serving(
        &[img.to_path_buf()],
        volume::Limits::default(),
    )?);
    let approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
    let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(Arc::clone(
        &owner,
    ))?);
    let catalog = Catalog::open(
        Arc::clone(&owner),
        router,
        &toml::from_str("devices = []").unwrap(),
        None,
        Arc::new(NoUploads),
    )?;
    Ok((owner, approval, catalog))
}

#[test]
fn unified_retirement_fsm_reclaims_bucket_registry_and_share_to_exact_zero() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("retire-fsm.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let (owner, approval, catalog) = open_catalog(&img)?;

    use contracts::{
        ownership::{ClaimCatalog, Claims, Settlement},
        table::PlatformTableClient,
    };
    let tables =
        PlatformTableClient::from_unified(Arc::new(contracts_test_support::MemTable::new()));
    let home = owner.id();
    let issue = |kind, name: &str| {
        let req = crate::replicated_pair::reserved(
            &tables,
            Create {
                kind,
                ..crate::test_support::outbox_fixture::create_bucket_req(name)
            },
        )?;
        Claims::open(&tables)?.bind(&req, home)
    };
    let cancelled = issue(Kind::Bucket, "alpha-bucket")?;
    let claims = Claims::open(&tables)?;
    catalog.cancel_claimed(&claims, &cancelled)?;
    claims.release(&cancelled, catalog.as_ref())?;
    let b = issue(Kind::Bucket, "alpha-bucket")?;
    super::super::directory::INTERRUPT_AFTER_INSERT.set(true);
    assert!(catalog.create_claimed(&claims, &b).is_err());
    drop((catalog, approval, owner));
    let (owner, approval, catalog) = open_catalog(&img)?;
    catalog.claim_tables.get_or_init(|| tables.clone());
    let bucket = catalog.create_claimed(&claims, &b)?;
    assert!(catalog.cancel_claimed(&claims, &b).is_err());
    assert_eq!(catalog.verified_owner(&bucket)?, b);
    let b_ds = DatasetId(bucket.dataset);
    let objects = owner.user_objects();
    objects.put_object_bytes(
        b_ds,
        "k1",
        &vec![0x11u8; 128 * 1024],
        model::ObjectCondition::Missing,
        b"meta",
    )?;
    objects.delete_object(b_ds, "k1", model::ObjectCondition::Any)?;
    catalog.delete(Kind::Bucket, "alpha-bucket", bucket.revision)?;
    catalog.delete(Kind::Bucket, "alpha-bucket", bucket.revision)?;
    assert_eq!(claims.count("catalog-tenant")?, 0);
    assert!(catalog.create_claimed(&claims, &b).is_err());
    assert!(matches!(catalog.enter(b_ds), Err(Error::NotFound)));
    let next = issue(Kind::Bucket, "alpha-bucket")?;
    assert_eq!(next.generation.get(), b.generation.get() + 1);
    let recreated = catalog.create_claimed(&claims, &next)?;
    assert_ne!(recreated.dataset, bucket.dataset);
    assert!(
        catalog
            .delete(Kind::Bucket, "alpha-bucket", bucket.revision)
            .is_err()
    );

    // 2. Registry: write objects under a dedicated registry dataset and retire via unified FSM.
    let reg_ds = DatasetId(7777);
    objects.put_object_bytes(
        reg_ds,
        "blobs/sha256/deadbeef",
        &vec![0x22u8; 128 * 1024],
        model::ObjectCondition::Missing,
        b"oci",
    )?;
    assert!(matches!(
        catalog.retire_registry_dataset(reg_ds),
        Err(Error::Conflict(_))
    ));
    objects.delete_object(reg_ds, "blobs/sha256/deadbeef", model::ObjectCondition::Any)?;
    catalog.retire_registry_dataset(reg_ds)?;

    // 3. Share: create share, write file, unlink while open, close, delete share, retire.
    let f = issue(Kind::Share, "gamma-share")?;
    let share = catalog.create_claimed(&claims, &f)?;
    assert_eq!(catalog.verified_owner(&share)?, f);
    let s_ds = DatasetId(share.dataset);
    let fs = catalog.filesystem_by_dataset(s_ds, false)?;
    let ino = fs.create_node(1, "doc.bin", FileKind::File, &Default::default(), None)?;
    fs.write(ino, 0, &vec![0x33u8; 128 * 1024])?;
    fs.remove(1, "doc.bin")?;
    drop(fs);
    catalog.delete(Kind::Share, "gamma-share", share.revision)?;

    // Advance one step, then simulate crash & reopen Catalog to prove crash-resumability!
    assert!(catalog.retire_step_once()?);
    drop(objects);
    drop(catalog);
    drop(approval);
    drop(owner);

    let (owner, _approval, catalog) = open_catalog(&img)?;
    assert_eq!(claims.count("catalog-tenant")?, 1);
    let steps = catalog.retire_all_until_done(256)?;
    assert_eq!(claims.count("catalog-tenant")?, 1);
    assert!(steps > 0);

    // Verify EXACT ZERO residual keys across metadata, blob, filesystem, and catalogue
    // for Bucket, Registry, and Share, plus 0 leaked slab bytes and 0 catalog/retire keys!
    for ds in [b_ds, reg_ds, s_ds] {
        let counts = owner.pool().dataset_residual_counts(ds)?;
        assert!(
            counts.is_zero(),
            "dataset {ds:?} leaked storage residuals: {counts:?}"
        );
    }
    assert_eq!(
        owner
            .pool()
            .blob()
            .fabric()
            .map(|f| f.cas_index().live_bytes())
            .unwrap_or(0),
        0,
        "zero leaked slab refcounts after retiring Bucket, Registry, and Share"
    );
    assert!(
        catalog
            .records
            .list(RETIRE_RECORD_PREFIX, None, 10)?
            .0
            .is_empty()
    );
    assert!(catalog.records.load("share/gamma-share")?.is_none());
    assert!(catalog.settled(&cancelled)?);
    for c in [&b, &f] {
        assert!(catalog.deleting(c)?);
        assert!(catalog.create_claimed(&claims, c).is_err());
    }
    assert!(catalog.create_claimed(&claims, &cancelled).is_err());
    assert_eq!(catalog.verified_owner(&recreated)?, next);
    assert_ne!(next.token(), b.token());
    Ok(())
}

fn create_bucket(catalog: &Catalog, name: &str) -> Result<contracts::containers::Container> {
    catalog.create_fixture(crate::test_support::outbox_fixture::create_bucket_req(name))
}

fn enqueue_deferred_commit(
    owner: &pool::approval::Owner,
    dataset: DatasetId,
    key: &str,
    body: &[u8],
) -> Result<(model::OperationId, model::PreparedReceipt)> {
    use contracts::{BlobPort, MetadataPort, NamespacePort};
    let meta = owner.pool().metadata();
    let blob = owner.pool().blob();
    let req = model::UploadRequest {
        dataset_id: dataset,
        operation_id: meta.allocate_operation(dataset)?,
        key: key.into(),
        expected_generation: 0,
    };
    meta.begin_upload(&req)?;
    let receipt = blob.prepare(dataset, req.operation_id, &mut std::io::Cursor::new(body))?;
    meta.commit_upload(&req, &receipt)?;
    Ok((req.operation_id, receipt))
}

#[test]
fn reopen_still_fails_closed_for_unexplained_missing_live_blob_state() -> Result<()> {
    use contracts::BlobPort;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("missing-live-blob.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let (owner, approval, catalog) = open_catalog(&img)?;

    let live_ds = DatasetId(create_bucket(&catalog, "corrupt-live")?.dataset);
    let (_, receipt) = enqueue_deferred_commit(&owner, live_ds, "k", b"live-missing-stage")?;

    // Simulate unexplained missing blob state on a live (non-retiring) dataset.
    owner.pool().blob().reclaim_receipt(&receipt)?;
    drop(catalog);
    drop(approval);
    drop(owner);

    let reopened = pool::approval::Owner::open_for_serving(&[img], volume::Limits::default());
    assert!(
        matches!(reopened, Err(Error::NotFound)),
        "expected NotFound for unexplained missing live blob state, got {}",
        match reopened {
            Ok(_) => "Ok".to_string(),
            Err(e) => format!("{e:?}"),
        }
    );
    Ok(())
}

mod history;
