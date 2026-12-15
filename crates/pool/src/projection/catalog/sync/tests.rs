//! #992: catalog visibility, interrupted deletion, and same-id lifecycle boundaries.

use super::*;
use contracts::{
    BlobPort,
    storage::{KvBatchOp, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    unified_view::{
        ProjectedChunkSpan, ProjectedSourceObject, ProjectionActor, ProjectionPort,
        ProjectionRbacScope, ProjectionSource,
    },
};
use model::{CommittedObject, DatasetId, OperationDecision, OperationId};
use parking_lot::Mutex;
use std::{
    io::{Cursor, Write},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
use volume::{Limits, Store};

fn mount(id: &str, entries: usize) -> CreateProjectionReq {
    CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse(id).unwrap(),
        export_path: format!("/{id}"),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: String::new(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: (0..entries)
            .map(|i| ProjectedSourceObject {
                logical_path: format!("f{i:05}.bin"),
                size_bytes: 0,
                chunks: Vec::new(),
            })
            .collect(),
    })
}

fn inode_rows(store: &Store, id: &ProjectionId) -> Result<usize> {
    let snap = store.snapshot()?;
    let mut count = 0;
    crate::scan_prefix_paged(&snap, &keys::proj_inode_prefix(id)).visit(|_, _| {
        count += 1;
        Ok(())
    })?;
    Ok(count)
}

fn assert_hidden(proj: &ProjectionStore, id: &ProjectionId) -> Result<()> {
    assert!(matches!(proj.get_projection(id), Err(Error::NotFound)));
    assert!(
        proj.list_projections()?
            .iter()
            .all(|record| &record.projection_id != id)
    );
    assert!(matches!(
        proj.getattr(id, 1, "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        proj.readdir(id, 1, "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        proj.lookup(id, 1, "f00000.bin", "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        proj.readdir_page(id, 1, None, 1, "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        proj.read_range(
            id,
            1,
            0,
            1,
            ProjectionActor::new("alice", &[]),
            &mut Vec::new()
        ),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        proj.create_overlay_file(id, 1, "late", 0o644, "alice", &[]),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interrupt {
    HideLost,
    HideLanded,
    SecondBatchLost,
    FinalizeLost,
    FinalizeLanded,
}

struct BatchPause {
    reached: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}

/// A durability port that observes each approved deletion batch and loses acknowledgement
/// before or after the chosen local WAL commit. The catalog state must already be hidden
/// on every inode delete, and the final reclaimed marker must see an empty inode prefix.
struct DeleteProbe {
    store: Arc<Store>,
    id: ProjectionId,
    interrupt: Interrupt,
    inode_batches: AtomicUsize,
    lose_after_commit: AtomicBool,
    pause: Option<BatchPause>,
}

impl DeleteProbe {
    fn new(store: Arc<Store>, id: &ProjectionId, interrupt: Interrupt) -> Self {
        Self {
            store,
            id: id.clone(),
            interrupt,
            inode_batches: AtomicUsize::new(0),
            lose_after_commit: AtomicBool::new(false),
            pause: None,
        }
    }

    fn interrupted() -> Error {
        Error::outcome_unknown("injected projection deletion interruption")
    }
}

impl KvDurabilityPort for DeleteProbe {
    fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
        let key = keys::proj_meta_key(&self.id);
        let prefix = keys::proj_inode_prefix(&self.id);
        let deleting = self
            .store
            .snapshot()?
            .get_with(&key, |raw| Ok(raw == DELETING_VALUE))?;
        match ops.as_slice() {
            [KvBatchOp::Put(k, value)] if *k == key && *value == RECLAIMED_VALUE => {
                assert_eq!(
                    deleting,
                    Some(true),
                    "marker must survive until cleanup ends"
                );
                assert_eq!(inode_rows(&self.store, &self.id)?, 0);
                if self.interrupt == Interrupt::FinalizeLost {
                    return Err(Self::interrupted());
                }
                if self.interrupt == Interrupt::FinalizeLanded {
                    self.lose_after_commit.store(true, Ordering::SeqCst);
                }
            }
            [KvBatchOp::Put(k, value)] if *k == key => {
                assert_eq!(*value, DELETING_VALUE);
                assert_eq!(deleting, Some(false));
                assert_eq!(self.inode_batches.load(Ordering::SeqCst), 0);
                if self.interrupt == Interrupt::HideLost {
                    return Err(Self::interrupted());
                }
                if self.interrupt == Interrupt::HideLanded {
                    self.lose_after_commit.store(true, Ordering::SeqCst);
                }
            }
            [KvBatchOp::Delete(k)] if *k == key => {
                // Only a confirmed reclaimed marker with no inode rows is ever released.
                assert_eq!(deleting, Some(false));
                assert_eq!(inode_rows(&self.store, &self.id)?, 0);
            }
            _ => {
                assert!(!ops.is_empty());
                assert!(
                    ops.iter()
                        .all(|op| matches!(op, KvBatchOp::Delete(k) if k.starts_with(&prefix)))
                );
                assert_eq!(deleting, Some(true), "never delete while mounted");
                let batch = self.inode_batches.fetch_add(1, Ordering::SeqCst) + 1;
                if batch == 2 && self.interrupt == Interrupt::SecondBatchLost {
                    if let Some(pause) = &self.pause {
                        pause.reached.send(()).expect("reader must be waiting");
                        // Deadlock escape only; ordering is established by channel rendezvous.
                        pause
                            .resume
                            .lock()
                            .recv_timeout(Duration::from_secs(30))
                            .expect("reader must finish while deletion is paused");
                    }
                    return Err(Self::interrupted());
                }
            }
        }
        Ok(false)
    }

    fn after_commit(&self, _scope_id: u64, _generation: u64) -> Result<()> {
        if self.lose_after_commit.swap(false, Ordering::SeqCst) {
            Err(Self::interrupted())
        } else {
            Ok(())
        }
    }
}

fn fenced() -> Arc<dyn KvDurabilityPort> {
    let bridge = Arc::new(contracts::test_support::LocalDurability::default());
    bridge
        .before
        .arm(|| Err(Error::resource_exhausted("injected read-only handle")));
    bridge
}

#[test]
fn deleting_projection_is_hidden_between_batches_and_replayed_on_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("projection-delete.img");
    let id = ProjectionId::parse("delete-many")?;
    let survivor = mount("delete-many-other", 1);
    let survivor_id = &survivor.spec.projection_id;
    let remaining;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let store = pool.raw_store();
        let reader =
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        let files = store.limits().max_write_operations + 64;
        reader.create_projection(&mount(id.as_str(), files))?;
        reader.create_projection(&survivor)?;
        let initial = inode_rows(&store, &id)?;
        assert_eq!(reader.readdir(&id, 1, "alice", &[])?.len(), files);

        let (reached_tx, reached_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let mut probe = DeleteProbe::new(Arc::clone(&store), &id, Interrupt::SecondBatchLost);
        probe.pause = Some(BatchPause {
            reached: reached_tx,
            resume: Mutex::new(resume_rx),
        });
        let probe = Arc::new(probe);
        let deleter = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(probe.clone());
        let req = DeleteProjectionReq {
            projection_id: id.clone(),
        };
        remaining = std::thread::scope(|scope| -> Result<usize> {
            let worker = scope.spawn(|| deleter.delete_projection(&req));
            reached_rx
                .recv_timeout(Duration::from_secs(30))
                .expect("second delete batch reached");
            let remaining = inode_rows(&store, &id)?;
            assert!(
                remaining > 0 && remaining < initial,
                "must observe a partially cleaned tree"
            );
            // A mounted-state read cannot slip between the committed hide and cleanup.
            assert_hidden(&reader, &id)?;
            assert_eq!(reader.get_projection(survivor_id)?.file_count, 1);
            resume_tx.send(()).expect("deletion is paused");
            assert!(matches!(
                worker.join().expect("delete worker panicked"),
                Err(Error::OutcomeUnknown(_))
            ));
            Ok(remaining)
        })?;
        assert_eq!(probe.inode_batches.load(Ordering::SeqCst), 2);
        assert_eq!(reader.catalog_state(&id)?, Some(CatalogState::Deleting));
    }
    // Reopen without flushing. On a fenced handle the deletion stays hidden, but must not
    // bypass the configured durability port to clean up.
    {
        let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
        let store = pool.raw_store();
        let reader = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(fenced());
        assert_eq!(inode_rows(&store, &id)?, remaining);
        assert_hidden(&reader, &id)?;
        assert_eq!(inode_rows(&store, &id)?, remaining);
        assert_eq!(reader.catalog_state(&id)?, Some(CatalogState::Deleting));

        // A catalog list on the writable reopened handle resumes cleanup even without a
        // per-id request, and must not affect an adjacent projection id.
        let writable =
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        assert_eq!(
            writable.list_projections()?,
            vec![writable.get_projection(survivor_id)?]
        );
        assert_eq!(inode_rows(&store, &id)?, 0);
        assert_eq!(writable.catalog_state(&id)?, Some(CatalogState::Reclaimed));
        assert!(inode_rows(&store, survivor_id)? > 0);
    }
    // The reclaimed marker survives reopen as route-release evidence until released.
    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    assert_hidden(&proj, &id)?;
    assert_eq!(inode_rows(&pool.raw_store(), &id)?, 0);
    assert_eq!(proj.catalog_state(&id)?, Some(CatalogState::Reclaimed));
    assert_eq!(proj.list_projections_with_reclaimed()?.1, vec![id.clone()]);
    assert!(proj.is_deletion_reclaimed(&id)?);
    assert!(proj.release_reclaimed_projection(&id)?);
    assert_eq!(proj.catalog_state(&id)?, None);
    assert!(!proj.release_reclaimed_projection(&id)?);
    Ok(())
}

#[test]
fn deletion_ack_loss_at_visibility_and_finalization_boundaries_converges() -> Result<()> {
    for interrupt in [
        Interrupt::HideLost,
        Interrupt::HideLanded,
        Interrupt::FinalizeLost,
        Interrupt::FinalizeLanded,
    ] {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("delete-boundary.img");
        let req = mount("delete-boundary", 4);
        let id = &req.spec.projection_id;
        let delete = DeleteProjectionReq {
            projection_id: id.clone(),
        };
        let initial;
        {
            let pool = Pool::create_image(&img, 64 << 20, Limits::default())?;
            let store = pool.raw_store();
            let proj =
                pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
            proj.create_projection(&req)?;
            initial = inode_rows(&store, id)?;
            let probe = Arc::new(DeleteProbe::new(Arc::clone(&store), id, interrupt));
            let deleter = pool
                .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
                .with_durability(probe.clone());
            assert!(matches!(
                deleter.delete_projection(&delete),
                Err(Error::OutcomeUnknown(_))
            ));
            match interrupt {
                Interrupt::HideLost | Interrupt::HideLanded => {
                    assert_eq!(probe.inode_batches.load(Ordering::SeqCst), 0);
                    assert_eq!(inode_rows(&store, id)?, initial);
                }
                Interrupt::FinalizeLost | Interrupt::FinalizeLanded => {
                    assert_eq!(inode_rows(&store, id)?, 0);
                }
                Interrupt::SecondBatchLost => unreachable!(),
            }
        }
        let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
        let store = pool.raw_store();
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        match interrupt {
            Interrupt::HideLost => {
                assert_eq!(proj.catalog_state(id)?, Some(CatalogState::Mounted));
                assert_eq!(proj.readdir(id, 1, "alice", &[])?.len(), 4);
                assert_eq!(inode_rows(&store, id)?, initial);
                proj.delete_projection(&delete)?;
            }
            Interrupt::HideLanded => {
                assert_eq!(proj.catalog_state(id)?, Some(CatalogState::Deleting));
                // A delete retry resumes an already hidden projection and reports success.
                proj.delete_projection(&delete)?;
            }
            Interrupt::FinalizeLost => {
                assert_eq!(proj.catalog_state(id)?, Some(CatalogState::Deleting));
                // Point lookup on reopen replays a marker even when no inodes remain.
                assert!(matches!(proj.get_projection(id), Err(Error::NotFound)));
            }
            Interrupt::FinalizeLanded => {}
            Interrupt::SecondBatchLost => unreachable!(),
        }
        assert_eq!(
            proj.catalog_state(id)?,
            Some(CatalogState::Reclaimed),
            "{interrupt:?}"
        );
        assert_eq!(inode_rows(&store, id)?, 0, "{interrupt:?}");
        // A completed deletion is `NotFound` to retries, yet keeps its durable evidence.
        assert!(matches!(
            proj.delete_projection(&delete),
            Err(Error::NotFound)
        ));
        assert_eq!(proj.list_projections_with_reclaimed()?.1, vec![id.clone()]);
        assert!(proj.release_reclaimed_projection(id)?, "{interrupt:?}");
        assert_eq!(proj.catalog_state(id)?, None, "{interrupt:?}");
    }
    Ok(())
}

#[test]
fn same_id_create_cannot_publish_until_pending_deletion_finishes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("delete-recreate.img");
    let id = ProjectionId::parse("same-id")?;
    let pool = Pool::create_image(&img, 64 << 20, Limits::default())?;
    let store = pool.raw_store();
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    proj.create_projection(&mount(id.as_str(), 5))?;
    let probe = Arc::new(DeleteProbe::new(
        Arc::clone(&store),
        &id,
        Interrupt::HideLanded,
    ));
    let deleter = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .with_durability(probe);
    let delete = DeleteProjectionReq {
        projection_id: id.clone(),
    };
    assert!(matches!(
        deleter.delete_projection(&delete),
        Err(Error::OutcomeUnknown(_))
    ));
    let replacement = mount(id.as_str(), 1);
    let fenced = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .with_durability(fenced());
    assert!(matches!(
        fenced.create_projection(&replacement),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(proj.catalog_state(&id)?, Some(CatalogState::Deleting));
    let created = proj.create_projection(&replacement)?;
    assert_eq!(created.file_count, 1);
    assert_eq!(proj.readdir(&id, 1, "alice", &[])?.len(), 1);
    assert_eq!(inode_rows(&store, &id)?, 4); // root + file + dentry + next_inode
    assert!(matches!(
        proj.lookup(&id, 1, "f00004.bin", "alice", &[]),
        Err(Error::NotFound)
    ));
    proj.delete_projection(&delete)?;
    assert_eq!(inode_rows(&store, &id)?, 0);
    assert!(proj.release_reclaimed_projection(&id)?);
    assert_eq!(proj.catalog_state(&id)?, None);
    Ok(())
}

/// Only a reclaimed marker with zero inode rows is a confirmed completed deletion. Catalog
/// absence, and a create staged over the marker whose publish never landed, are not: they
/// keep their evidence until a same-id retry or an explicit delete reconciles the staging.
#[test]
fn reclaimed_marker_is_confirmed_only_without_unpublished_staging() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("reclaimed-staging.img"),
        64 << 20,
        Limits::default(),
    )?;
    let store = pool.raw_store();
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let absent = ProjectionId::parse("never-created")?;
    assert!(!proj.is_deletion_reclaimed(&absent)?);
    assert!(!proj.release_reclaimed_projection(&absent)?);

    let req = mount("reclaimed-staging", 3);
    let id = &req.spec.projection_id;
    let delete = DeleteProjectionReq {
        projection_id: id.clone(),
    };
    proj.create_projection(&req)?;
    proj.delete_projection(&delete)?;
    assert!(proj.is_deletion_reclaimed(id)?);

    // An unpublished create's staged rows over the marker make it unconfirmed.
    let staged = [keys::proj_inode_prefix(id), b"staged".to_vec()].concat();
    store.commit_kv_ops(&[KvOp::Put(&staged, b"row")], Duration::from_secs(5))?;
    assert_eq!(proj.catalog_state(id)?, Some(CatalogState::Reclaimed));
    assert!(!proj.is_deletion_reclaimed(id)?);
    assert!(!proj.release_reclaimed_projection(id)?);
    assert_eq!(proj.list_projections_with_reclaimed()?.1, vec![id.clone()]);
    assert_eq!(inode_rows(&store, id)?, 1);
    assert!(matches!(proj.get_projection(id), Err(Error::NotFound)));
    assert_eq!(inode_rows(&store, id)?, 1);

    // A same-id retry discards the staging and publishes over the marker.
    let recreated = proj.create_projection(&req)?;
    assert_eq!(proj.get_projection(id)?, recreated);
    assert!(!proj.release_reclaimed_projection(id)?);
    proj.delete_projection(&delete)?;

    // An explicit delete of an already reclaimed id also discards stray staging.
    store.commit_kv_ops(&[KvOp::Put(&staged, b"row")], Duration::from_secs(5))?;
    assert!(matches!(
        proj.delete_projection(&delete),
        Err(Error::NotFound)
    ));
    assert_eq!(inode_rows(&store, id)?, 0);
    assert!(proj.release_reclaimed_projection(id)?);

    // So does a delete with no catalog row at all, reporting `NotFound`.
    store.commit_kv_ops(&[KvOp::Put(&staged, b"row")], Duration::from_secs(5))?;
    assert!(matches!(
        proj.delete_projection(&delete),
        Err(Error::NotFound)
    ));
    assert_eq!(inode_rows(&store, id)?, 0);
    assert_eq!(proj.catalog_state(id)?, None);
    Ok(())
}

/// The read-side lease must outlive catalog lookup and inode resolution, including the
/// actual streaming operation. Check it at the output boundary without relying on a sleep.
#[test]
fn range_read_pins_mounted_lifetime_until_stream_completion() -> Result<()> {
    struct CheckedWriter<'a> {
        id: &'a ProjectionId,
        bytes: Vec<u8>,
    }

    impl Write for CheckedWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            // An exclusive lifecycle operation cannot hide or remove the tree mid-read.
            assert!(catalog_lock(self.id).try_write().is_none());
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("read-lease.img"),
        64 << 20,
        Limits::default(),
    )?;
    let payload = b"projection source bytes";
    let dataset_id = DatasetId(19);
    let receipt = pool
        .blob()
        .prepare(dataset_id, OperationId(0x992), &mut Cursor::new(payload))?;
    pool.blob()
        .apply_decision(&OperationDecision::Committed(CommittedObject {
            dataset_id,
            key: "source/file".into(),
            generation: 1,
            receipt: receipt.clone(),
        }))?;
    let mut req = mount("read-lease", 0);
    req.spec.entries.push(ProjectedSourceObject {
        logical_path: "file.bin".into(),
        size_bytes: payload.len() as u64,
        chunks: vec![ProjectedChunkSpan::from_receipt(
            0,
            payload.len() as u64,
            &receipt,
        )],
    });
    let id = &req.spec.projection_id;
    let reader = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let deleter = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    reader.create_projection(&req)?;
    let inode = reader.lookup(id, 1, "file.bin", "alice", &[])?.inode;
    let mut writer = CheckedWriter {
        id,
        bytes: Vec::new(),
    };
    assert_eq!(
        reader.read_range(
            id,
            inode,
            0,
            payload.len() as u64,
            ProjectionActor::new("alice", &[]),
            &mut writer
        )?,
        payload.len() as u64
    );
    assert_eq!(writer.bytes, payload);
    deleter.delete_projection(&DeleteProjectionReq {
        projection_id: id.clone(),
    })?;
    assert_hidden(&reader, id)?;
    assert_eq!(inode_rows(&pool.raw_store(), id)?, 0);
    assert!(reader.release_reclaimed_projection(id)?);
    assert_eq!(reader.catalog_state(id)?, None);

    // Unmount only removes projection-owned reference rows; the source object still reads.
    let mut source = Vec::new();
    pool.blob()
        .read_range(&receipt, 0, payload.len() as u64, &mut source)?;
    assert_eq!(source, payload);
    Ok(())
}

/// On a readable follower, `ReplicaApplier` projects committed hide + inode-deletion batches
/// directly into `volume::Store` without taking `catalog_lock`. Catalog admission and inode
/// traversal must share one pinned snapshot so an admitted read never sees missing children
/// or a partial directory across the replicated hide/cleanup boundary.
#[test]
fn replicated_hide_and_inode_delete_cannot_tear_admitted_read() -> Result<()> {
    use contracts::branch::BranchId;

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("replicated-hide-read.img"),
        128 << 20,
        Limits::default(),
    )?;
    let store = pool.raw_store();
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let files = store.limits().max_write_operations + 64;

    let cases = [
        ("repl-hide-ro", ProjectionMode::ReadOnly),
        (
            "repl-hide-cow",
            ProjectionMode::CowBranchOverlay {
                branch_id: BranchId::parse("repl-hide-cow-b1")?,
            },
        ),
    ];

    for (name, mode) in cases {
        let mut req = mount(name, files);
        req.spec.mode = mode;
        let id = req.spec.projection_id.clone();
        proj.create_projection(&req)?;

        // Admit mounted reads before replicated deletion arrives (one snapshot per operation).
        let (g_dir, rec_dir, snap_dir) = proj.read_projection(&id)?;
        let (g_page, rec_page, snap_page) = proj.read_projection(&id)?;
        let (g_lookup, rec_lookup, snap_lookup) = proj.read_projection(&id)?;
        let (g_inode, rec_inode, snap_inode) = proj.read_projection(&id)?;

        // Simulate follower ReplicaApplier applying hide + all inode deletion batches +
        // final catalog delete directly to `volume::Store` without acquiring `catalog_lock`.
        let meta_key = keys::proj_meta_key(&id);
        store.commit_kv_ops(
            &[KvOp::Put(&meta_key, DELETING_VALUE)],
            Duration::from_secs(5),
        )?;
        let prefix = keys::proj_inode_prefix(&id);
        let batch_limit = store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .clamp(1, SCAN_PAGE);
        loop {
            let snap = store.snapshot()?;
            let page = snap.scan_prefix(&prefix, None, batch_limit)?;
            let keys_to_delete: Vec<Vec<u8>> = page
                .entries
                .iter()
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(k, _)| k.clone())
                .collect();
            drop(snap);
            if keys_to_delete.is_empty() {
                break;
            }
            let ops: Vec<KvOp<'_>> = keys_to_delete
                .iter()
                .map(|k| KvOp::Delete(k.as_slice()))
                .collect();
            store.commit_kv_ops(&ops, Duration::from_secs(5))?;
        }
        store.commit_kv_ops(
            &[KvOp::Put(&meta_key, RECLAIMED_VALUE)],
            Duration::from_secs(5),
        )?;
        assert!(proj.is_deletion_reclaimed(&id)?);
        store.commit_kv_ops(&[KvOp::Delete(&meta_key)], Duration::from_secs(5))?;

        // Latest store state has zero catalog and inode rows; new reads see NotFound.
        assert_eq!(inode_rows(&store, &id)?, 0);
        assert_eq!(proj.catalog_state(&id)?, None);
        assert!(matches!(
            proj.readdir(&id, 1, "alice", &[]),
            Err(Error::NotFound)
        ));

        // Every read admitted before the replicated hide still traverses the complete tree.
        let entries = overlay::list_dir(snap_dir, &rec_dir, 1)?;
        assert_eq!(entries.len(), files);
        let first_page = overlay::list_dir_page(snap_page, &rec_page, 1, None, 32)?;
        assert_eq!(first_page.entries.len(), 32);
        assert!(!first_page.eof);
        let child = overlay::lookup_child(
            snap_lookup,
            &rec_lookup,
            1,
            &format!("f{:05}.bin", files - 1),
        )?;
        assert_eq!(child.name, format!("f{:05}.bin", files - 1));
        let root = overlay::load_inode(snap_inode, &rec_inode, 1)?;
        assert_eq!(root.inode, 1);

        drop((g_dir, g_page, g_lookup, g_inode));
    }
    assert_eq!(store.activity().read_views, 0);
    Ok(())
}
