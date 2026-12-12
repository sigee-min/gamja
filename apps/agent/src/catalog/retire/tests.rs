use super::*;
use contracts::{
    containers::{Create, Directory, Kind, UploadActivity},
    files::FileKind,
};

static FINALIZE_FAILURES: parking_lot::Mutex<Vec<DatasetId>> = parking_lot::Mutex::new(Vec::new());

pub(super) fn arm_finalize_failure(dataset: DatasetId) {
    FINALIZE_FAILURES.lock().push(dataset);
}

pub(super) fn take_finalize_failure(dataset: DatasetId) -> Result<()> {
    let mut armed = FINALIZE_FAILURES.lock();
    match armed.iter().position(|armed| *armed == dataset) {
        Some(index) => {
            armed.remove(index);
            Err(Error::Io(std::io::Error::other(
                "injected retirement finalize commit failure",
            )))
        }
        None => Ok(()),
    }
}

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
    let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
        Arc::clone(&owner),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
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

    // 1. Bucket: create, put & delete object (leaving OP_COUNTERS/OPERATIONS/retired), delete, retire.
    let bucket = catalog.create(Create {
        kind: Kind::Bucket,
        name: "alpha-bucket".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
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
    // Fenced while phase == "deleting": cannot recreate or enter before retirement finishes.
    assert!(matches!(
        catalog.create(Create {
            kind: Kind::Bucket,
            name: "alpha-bucket".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(catalog.enter(b_ds), Err(Error::NotFound)));

    // 2. Registry: write objects under a dedicated registry dataset and retire via unified FSM.
    let reg_ds = DatasetId(7777);
    objects.put_object_bytes(
        reg_ds,
        "blobs/sha256/deadbeef",
        &vec![0x22u8; 128 * 1024],
        model::ObjectCondition::Missing,
        b"oci",
    )?;
    catalog.retire_registry_dataset(reg_ds)?;

    // 3. Share: create share, write file, unlink while open, close, delete share, retire.
    let share = catalog.create(Create {
        kind: Kind::Share,
        name: "gamma-share".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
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
    let steps = catalog.retire_all_until_done(256)?;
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
    assert!(catalog.records.load("bucket/alpha-bucket")?.is_none());
    assert!(catalog.records.load("share/gamma-share")?.is_none());

    // Container name can be cleanly recreated once retirement completes.
    let recreated = create_bucket(&catalog, "alpha-bucket")?;
    assert_ne!(recreated.dataset, bucket.dataset);
    Ok(())
}

fn create_bucket(catalog: &Catalog, name: &str) -> Result<contracts::containers::Container> {
    catalog.create(Create {
        kind: Kind::Bucket,
        name: name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })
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

fn enqueue_deferred_abort(
    owner: &pool::approval::Owner,
    dataset: DatasetId,
    key: &str,
    body: &[u8],
) -> Result<model::OperationId> {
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
    blob.prepare(dataset, req.operation_id, &mut std::io::Cursor::new(body))?;
    meta.abort_upload(dataset, req.operation_id)?;
    Ok(req.operation_id)
}

#[test]
fn retirement_with_deferred_decisions_reopens_at_every_boundary_and_replays_unrelated() -> Result<()>
{
    use contracts::DecisionOutbox;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("retire-deferred-replay.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let (mut owner, mut approval, mut catalog) = open_catalog(&img)?;

    // 1. Live unrelated bucket that receives fresh deferred decisions at every boundary.
    let live_ds = DatasetId(create_bucket(&catalog, "live-bucket")?.dataset);

    // 2. Retiring bucket: deferred commit (object deleted before bucket delete) + deferred abort.
    let retiring_bucket = create_bucket(&catalog, "retiring-bucket")?;
    let b_ds = DatasetId(retiring_bucket.dataset);
    enqueue_deferred_commit(&owner, b_ds, "deleted-after-deferred", b"bucket-body")?;
    owner.user_objects().delete_object(
        b_ds,
        "deleted-after-deferred",
        model::ObjectCondition::Any,
    )?;
    enqueue_deferred_abort(&owner, b_ds, "aborted-upload", b"aborted-body")?;
    catalog.delete(Kind::Bucket, "retiring-bucket", retiring_bucket.revision)?;

    // 3. Retiring registry dataset: multi-batch (> RETIRE_KV_BATCH) deferred commits + abort.
    let reg_ds = DatasetId(8888);
    for i in 0..(RETIRE_KV_BATCH + 2) {
        enqueue_deferred_commit(&owner, reg_ds, &format!("blob-{i}"), b"reg-body")?;
    }
    enqueue_deferred_abort(&owner, reg_ds, "reg-abort", b"reg-abort-body")?;
    catalog.retire_registry_dataset(reg_ds)?;

    // Step through every retirement boundary, injecting a deferred decision on `live_ds`
    // before each crash/reopen and verifying reopen succeeds and replays `live_ds`.
    let mut step = 0usize;
    loop {
        let live_key = format!("live-step-{step}");
        let (live_op, _) = enqueue_deferred_commit(&owner, live_ds, &live_key, b"live-data")?;

        let advanced = catalog.retire_step_once()?;
        drop(catalog);
        drop(approval);
        drop(owner);

        let (next_owner, next_approval, next_catalog) = open_catalog(&img)?;
        owner = next_owner;
        approval = next_approval;
        catalog = next_catalog;

        // Unrelated live dataset decision MUST have replayed and cleared outbox on reopen.
        assert!(
            owner.pool().metadata().scan_outbox(None, 128)?.is_empty(),
            "outbox must be drained after reopen at boundary {step}"
        );
        let mut cursor = None;
        let mut found_kind = None;
        loop {
            let page = owner.pool().blob().scan_stages(cursor, 128)?;
            if let Some(stage) = page
                .stages
                .iter()
                .find(|s| s.dataset_id == live_ds && s.operation_id == live_op)
            {
                found_kind = Some(stage.kind);
                break;
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(found_kind, Some(pool::blob::StageKind::Committed));

        if !advanced {
            break;
        }
        step += 1;
        assert!(step < 64, "retirement did not converge within 64 steps");
    }

    assert!(step >= 4, "expected multiple retirement boundaries");
    for ds in [b_ds, reg_ds] {
        let counts = owner.pool().dataset_residual_counts(ds)?;
        assert!(
            counts.is_zero(),
            "retiring dataset {ds:?} leaked residuals: {counts:?}"
        );
    }
    assert!(
        catalog
            .records
            .list(RETIRE_RECORD_PREFIX, None, 10)?
            .0
            .is_empty()
    );
    Ok(())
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

#[test]
fn registry_retirement_partial_outbox_drain_preserves_payload_until_empty() -> Result<()> {
    use contracts::DecisionOutbox;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("retire-partial-outbox.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let (owner, approval, catalog) = open_catalog(&img)?;
    let live_ds = DatasetId(create_bucket(&catalog, "live-partial")?.dataset);
    let seed = |owner: &pool::approval::Owner, ds: DatasetId, tag: &str| -> Result<usize> {
        for i in 0..(RETIRE_KV_BATCH + 2) {
            enqueue_deferred_commit(owner, ds, &format!("{tag}-{i}"), b"reg-body")?;
        }
        enqueue_deferred_abort(owner, ds, &format!("{tag}-abort"), b"reg-abort")?;
        owner.pool().blob().dataset_key_count(ds)
    };

    // 1. Partial-drain boundary + reopen: first bounded step leaves 3 retiring + 1 live entry and all blobs intact.
    let reg_reopen = DatasetId(9001);
    let blobs_before = seed(&owner, reg_reopen, "r1")?;
    assert!(blobs_before > 0);
    enqueue_deferred_commit(&owner, live_ds, "live-before-reopen", b"live-body")?;
    catalog.retire_registry_dataset(reg_reopen)?;
    for _ in 0..3 {
        assert!(catalog.retire_step_once()?);
    }
    let rem = owner.pool().metadata().scan_outbox(None, 128)?;
    let ds_of = |d: &model::OperationDecision| match d {
        model::OperationDecision::Pending(u) | model::OperationDecision::Aborted(u) => u.dataset_id,
        model::OperationDecision::Committed(c) => c.dataset_id,
    };
    assert_eq!(rem.iter().filter(|e| ds_of(e) == reg_reopen).count(), 3);
    assert_eq!(rem.iter().filter(|e| ds_of(e) == live_ds).count(), 1);
    assert_eq!(
        owner.pool().blob().dataset_key_count(reg_reopen)?,
        blobs_before
    );
    drop((catalog, approval, owner));
    let (owner, _approval, catalog) = open_catalog(&img)?;
    assert!(owner.pool().metadata().scan_outbox(None, 128)?.is_empty());
    while catalog.retire_step_once()? {}
    assert!(owner.pool().dataset_residual_counts(reg_reopen)?.is_zero());

    // 2. Successive bounded steps without reopening: payload reclamation starts only after outbox is empty.
    let reg_seq = DatasetId(9002);
    let seq_blobs = seed(&owner, reg_seq, "r2")?;
    enqueue_deferred_commit(&owner, live_ds, "live-seq", b"live-body")?;
    catalog.retire_registry_dataset(reg_seq)?;
    for _ in 0..3 {
        assert!(catalog.retire_step_once()?);
    }
    assert_eq!(owner.pool().blob().dataset_key_count(reg_seq)?, seq_blobs);
    assert!(
        owner
            .pool()
            .metadata()
            .has_dataset_outbox_entries(reg_seq)?
    );
    assert!(catalog.retire_step_once()?);
    assert_eq!(owner.pool().blob().dataset_key_count(reg_seq)?, seq_blobs);
    assert!(
        !owner
            .pool()
            .metadata()
            .has_dataset_outbox_entries(reg_seq)?
    );
    assert!(
        owner
            .pool()
            .metadata()
            .has_dataset_outbox_entries(live_ds)?
    );
    while owner.pool().metadata().dataset_key_count(reg_seq)? > 0 {
        assert!(catalog.retire_step_once()?);
        assert_eq!(owner.pool().blob().dataset_key_count(reg_seq)?, seq_blobs);
    }
    while catalog.retire_step_once()? {}
    assert!(owner.pool().dataset_residual_counts(reg_seq)?.is_zero());
    Ok(())
}

mod history;
