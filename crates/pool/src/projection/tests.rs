#![allow(clippy::disallowed_types)]
use super::*;
use crate::{
    Pool,
    branch::BranchStore,
    gc::{OnlineGcConfig, OnlineGcEngine},
    test_support::pattern_bytes,
};
use contracts::{
    BlobPort, OperationAllocator,
    agent::OnlineGcRequest,
    branch::BranchId,
    frames::VerifiedBlobSource,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedInodeKind, ProjectedSourceObject, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionSource,
    },
};
use model::{
    CommittedObject, DatasetId, Error, ObjectCondition, ObjectReference, OperationDecision,
    OperationId, PreparedReceipt, Result,
};
use std::{
    io::{Cursor, Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use volume::Limits;

mod publish_order;

fn prepare_span(
    pool: &Pool,
    dataset: DatasetId,
    op: u128,
    offset: u64,
    bytes: &[u8],
) -> Result<ProjectedChunkSpan> {
    let receipt = pool
        .blob()
        .prepare(dataset, OperationId(op), &mut Cursor::new(bytes))?;
    pool.blob()
        .apply_decision(&OperationDecision::Committed(CommittedObject {
            dataset_id: dataset,
            key: format!("src/{op}"),
            generation: 1,
            receipt: receipt.clone(),
        }))?;
    Ok(ProjectedChunkSpan::from_receipt(
        offset,
        bytes.len() as u64,
        &receipt,
    ))
}

fn owner_rbac(ro: bool) -> ProjectionRbacScope {
    ProjectionRbacScope {
        owner_principal: "alice".into(),
        allowed_principals: vec!["bob".into()],
        allow_read_roles: vec!["analyst".into()],
        allow_write_roles: vec!["ml-writer".into()],
        read_only_for_non_owners: ro,
    }
}

fn mount_spec(
    id: &str,
    export: &str,
    mode: ProjectionMode,
    ro_rbac: bool,
    entries: Vec<ProjectedSourceObject>,
) -> CreateProjectionReq {
    CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse(id).unwrap(),
        export_path: export.into(),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: "".into(),
        },
        mode,
        rbac: owner_rbac(ro_rbac),
        entries,
    })
}

fn entry(path: &str, bytes: usize, chunks: Vec<ProjectedChunkSpan>) -> ProjectedSourceObject {
    ProjectedSourceObject {
        logical_path: path.into(),
        size_bytes: bytes as u64,
        chunks,
    }
}

struct SpyBlob {
    inner: Arc<crate::blob::NativeBlob>,
    calls: Arc<Mutex<Vec<(u128, u64, u64)>>>,
}
impl VerifiedBlobSource for SpyBlob {
    fn read_range_frames(
        &self,
        r: &PreparedReceipt,
        off: u64,
        len: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push((r.operation_id.0, off, len));
        self.inner
            .verified_frames()
            .unwrap()
            .read_range_frames(r, off, len, sink)
    }
}
impl BlobPort for SpyBlob {
    fn verified_frames(&self) -> Option<&dyn VerifiedBlobSource> {
        Some(self)
    }
    fn prepare_with_size(
        &self,
        d: DatasetId,
        o: OperationId,
        i: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        self.inner.prepare_with_size(d, o, i)
    }
    fn read_range(
        &self,
        r: &PreparedReceipt,
        off: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push((r.operation_id.0, off, len));
        self.inner.read_range(r, off, len, out)
    }
    fn apply_decision(&self, d: &OperationDecision) -> Result<()> {
        self.inner.apply_decision(d)
    }
}

#[test]
fn zero_copy_mount_is_o1_with_virtual_posix_tree() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("mount.img"), 128 << 20, Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let (pa, pb) = (
        pattern_bytes(1024 * 1024, 11),
        pattern_bytes(1024 * 1024, 22),
    );
    let (sa, sb) = (
        prepare_span(&pool, DatasetId(1), 1001, 0, &pa)?,
        prepare_span(&pool, DatasetId(1), 1002, 0, &pb)?,
    );

    let before_tel = pool.raw_store().telemetry();
    let started = Instant::now();
    let pref = proj.create_projection(&mount_spec(
        "lake-mount-1",
        "/lake/analytics",
        ProjectionMode::ReadOnly,
        true,
        vec![
            entry("2026/11/part-000.parquet", pa.len(), vec![sa]),
            entry("2026/11/part-001.parquet", pb.len(), vec![sb]),
        ],
    ))?;
    let elapsed = started.elapsed();
    let logical_delta = pool
        .raw_store()
        .telemetry()
        .write_bytes
        .saturating_sub(before_tel.write_bytes);
    assert_eq!(
        (
            pref.copied_bytes,
            pref.file_count,
            pref.dir_count,
            pref.total_bytes
        ),
        (0, 2, 3, (pa.len() + pb.len()) as u64)
    );
    assert!(logical_delta < 4096);
    if std::env::var_os("GAMJA_TEST_FAST_SYNC").is_some_and(|v| v == "1") {
        assert!(elapsed.as_millis() < 100);
    }

    let pid = &pref.projection_id;
    let root = proj.getattr(pid, 1, "alice", &[])?;
    assert_eq!(
        (root.kind, root.full_path.as_str()),
        (ProjectedInodeKind::Directory, "/")
    );
    let d2026 = &proj.readdir(pid, 1, "alice", &[])?[0];
    assert_eq!(d2026.name, "2026");
    let d11 = proj.lookup(pid, d2026.inode, "11", "alice", &[])?;
    assert_eq!(d11.full_path, "/2026/11");
    let files = proj.readdir(pid, d11.inode, "alice", &[])?;
    assert_eq!(
        (
            files.len(),
            files[0].name.as_str(),
            files[1].name.as_str(),
            files[0].size_bytes
        ),
        (2, "part-000.parquet", "part-001.parquet", pa.len() as u64)
    );
    assert_eq!(proj.list_projections()?.len(), 1);
    Ok(())
}

#[test]
fn log_chunks_random_range_seek_reads_only_intersecting_chunks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("seek.img"), 128 << 20, Limits::default())?;
    let chunk_size = 32 * 1024;
    let mut full_expected = Vec::with_capacity(chunk_size * 16);
    let mut spans = Vec::with_capacity(16);
    for i in 0..16 {
        let cb = pattern_bytes(chunk_size, 5000 + i as u64);
        spans.push(prepare_span(
            &pool,
            DatasetId(2),
            2000 + i as u128,
            (i * chunk_size) as u64,
            &cb,
        )?);
        full_expected.extend_from_slice(&cb);
    }
    let calls = Arc::new(Mutex::new(Vec::new()));
    let spy = Arc::new(SpyBlob {
        inner: pool.blob(),
        calls: Arc::clone(&calls),
    });
    let alloc: Arc<dyn OperationAllocator + Send + Sync> = pool.blob();
    let proj = ProjectionStore::with_blob_port(
        pool.raw_store(),
        spy,
        alloc,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let pid = ProjectionId::parse("oci-model-weights")?;
    proj.create_projection(&mount_spec(
        "oci-model-weights",
        "/oci/weights",
        ProjectionMode::ReadOnly,
        true,
        vec![entry(
            "layers/model.safetensors",
            full_expected.len(),
            spans,
        )],
    ))?;
    let layers = proj.lookup(&pid, 1, "layers", "alice", &[])?;
    let file_node = proj.lookup(&pid, layers.inode, "model.safetensors", "alice", &[])?;

    let (off, len) = ((9 * chunk_size + 28 * 1024) as u64, (10 * 1024) as u64);
    calls.lock().unwrap().clear();
    let mut got = Vec::new();
    assert_eq!(
        proj.read_range(
            &pid,
            file_node.inode,
            off,
            len,
            ProjectionActor::new("alice", &[]),
            &mut got
        )?,
        len
    );
    assert_eq!(got, full_expected[off as usize..(off + len) as usize]);
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(2009, 28 * 1024, 4 * 1024), (2010, 0, 6 * 1024)]
    );

    let s_off = (14 * chunk_size + 100) as u64;
    calls.lock().unwrap().clear();
    got.clear();
    proj.read_range(
        &pid,
        file_node.inode,
        s_off,
        512,
        ProjectionActor::new("alice", &[]),
        &mut got,
    )?;
    assert_eq!(got, full_expected[s_off as usize..s_off as usize + 512]);
    assert_eq!(*calls.lock().unwrap(), vec![(2014, 100, 512)]);
    assert_eq!(pool.blob().frame_read_stats().chunks, 3);
    Ok(())
}

#[test]
fn cow_branch_overlay_isolates_mutations_and_readonly_fails_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("cow.img"), 128 << 20, Limits::default())?;
    let (proj, objects) = (
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()),
        pool.user_objects(),
    );
    let src_bytes = pattern_bytes(16 * 1024, 777);
    let src_obj = objects
        .put_object(
            DatasetId(10),
            "dataset/train.csv",
            &mut Cursor::new(&src_bytes),
            ObjectCondition::Any,
            &[],
        )?
        .into_info();
    let ObjectReference::Blob(ref src_rcpt) = src_obj.reference else {
        panic!()
    };
    let src_span = ProjectedChunkSpan::from_receipt(0, src_bytes.len() as u64, src_rcpt);

    let ro_id = ProjectionId::parse("ro-view")?;
    proj.create_projection(&mount_spec(
        "ro-view",
        "/ro",
        ProjectionMode::ReadOnly,
        false,
        vec![entry(
            "dataset/train.csv",
            src_bytes.len(),
            vec![src_span.clone()],
        )],
    ))?;
    let ro_dir = proj.lookup(&ro_id, 1, "dataset", "alice", &[])?;
    let ro_file = proj.lookup(&ro_id, ro_dir.inode, "train.csv", "alice", &[])?;
    assert!(matches!(
        proj.write_overlay(
            &ro_id,
            ro_file.inode,
            0,
            b"nope",
            ProjectionActor::new("alice", &[])
        ),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.create_overlay_file(&ro_id, 1, "new.txt", 0o644, "alice", &[]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.mkdir_overlay(&ro_id, 1, "newdir", 0o755, "alice", &[]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.unlink_overlay(&ro_id, ro_dir.inode, "train.csv", "alice", &[]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        proj.rename_overlay(
            &ro_id,
            ro_dir.inode,
            "train.csv",
            1,
            "moved.csv",
            ProjectionActor::new("alice", &[])
        ),
        Err(Error::Unauthorized)
    ));

    let branch_id = BranchId::parse("exp/proj-overlay")?;
    let cow_id = ProjectionId::parse("cow-view")?;
    proj.create_projection(&mount_spec(
        "cow-view",
        "/cow",
        ProjectionMode::CowBranchOverlay {
            branch_id: branch_id.clone(),
        },
        false,
        vec![entry("dataset/train.csv", src_bytes.len(), vec![src_span])],
    ))?;
    let cow_dir = proj.lookup(&cow_id, 1, "dataset", "alice", &[])?;
    let cow_file = proj.lookup(&cow_id, cow_dir.inode, "train.csv", "alice", &[])?;

    let patch = b"PATCHED_SLICE";
    let wroles = [String::from("ml-writer")];
    assert_eq!(
        proj.write_overlay(
            &cow_id,
            cow_file.inode,
            4096,
            patch,
            ProjectionActor::new("dave", &wroles)
        )?,
        patch.len() as u64
    );

    let mut out = Vec::new();
    proj.read_range(
        &cow_id,
        cow_file.inode,
        0,
        src_bytes.len() as u64,
        ProjectionActor::new("alice", &[]),
        &mut out,
    )?;
    let mut expected = src_bytes.clone();
    expected[4096..4096 + patch.len()].copy_from_slice(patch);
    assert_eq!(out, expected);

    for check in [
        {
            out.clear();
            objects.get_range(&src_obj, 0, src_obj.size, &mut out)?;
            out.clone()
        },
        {
            out.clear();
            proj.read_range(
                &ro_id,
                ro_file.inode,
                0,
                src_bytes.len() as u64,
                ProjectionActor::new("alice", &[]),
                &mut out,
            )?;
            out.clone()
        },
    ] {
        assert_eq!(check, src_bytes);
    }

    let sub = proj.mkdir_overlay(&cow_id, 1, "notes", 0o755, "alice", &[])?;
    let note = proj.create_overlay_file(&cow_id, sub.inode, "draft.txt", 0o644, "alice", &[])?;
    proj.write_overlay(
        &cow_id,
        note.inode,
        0,
        b"hello-overlay",
        ProjectionActor::new("alice", &[]),
    )?;
    proj.rename_overlay(
        &cow_id,
        sub.inode,
        "draft.txt",
        sub.inode,
        "final.txt",
        ProjectionActor::new("alice", &[]),
    )?;
    let renamed = proj.lookup(&cow_id, sub.inode, "final.txt", "alice", &[])?;
    out.clear();
    proj.read_range(
        &cow_id,
        renamed.inode,
        0,
        64,
        ProjectionActor::new("alice", &[]),
        &mut out,
    )?;
    assert_eq!(out, b"hello-overlay");

    proj.unlink_overlay(&cow_id, cow_dir.inode, "train.csv", "alice", &[])?;
    assert!(matches!(
        proj.lookup(&cow_id, cow_dir.inode, "train.csv", "alice", &[]),
        Err(Error::NotFound)
    ));
    out.clear();
    objects.get_range(&src_obj, 0, src_obj.size, &mut out)?;
    assert_eq!(out, src_bytes);
    assert!(
        BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02()
        )
        .get_branch(&branch_id)?
        .overlay_key_count
            > 0
    );
    Ok(())
}

#[test]
fn rbac_reopen_durability_and_online_gc_root_protection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("durable.img");
    let clock = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_c = Arc::clone(&clock);
    let pid = ProjectionId::parse("durable-proj")?;
    let branch_id = BranchId::parse("durable-cow")?;
    let file_bytes = pattern_bytes(64 * 1024, 999);
    let file_inode_id;

    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let objects = pool.user_objects();
        let obj = objects
            .put_object(
                DatasetId(1),
                "models/checkpoint.bin",
                &mut Cursor::new(&file_bytes),
                ObjectCondition::Any,
                &[],
            )?
            .into_info();
        let ObjectReference::Blob(receipt) = obj.reference else {
            panic!()
        };
        let span = ProjectedChunkSpan::from_receipt(0, file_bytes.len() as u64, &receipt);
        let proj = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_clock(Arc::new(move || clock_c.load(Ordering::Relaxed)));
        proj.create_projection(&mount_spec(
            "durable-proj",
            "/models",
            ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
            false,
            vec![entry("checkpoint.bin", file_bytes.len(), vec![span])],
        ))?;
        file_inode_id = proj.lookup(&pid, 1, "checkpoint.bin", "alice", &[])?.inode;

        assert!(matches!(
            proj.getattr(&pid, 1, "eve", &[]),
            Err(Error::Unauthorized)
        ));
        assert!(proj.lookup(&pid, 1, "checkpoint.bin", "bob", &[]).is_ok());
        assert!(matches!(
            proj.write_overlay(
                &pid,
                file_inode_id,
                0,
                b"bad",
                ProjectionActor::new("bob", &[])
            ),
            Err(Error::Unauthorized)
        ));
        assert!(
            proj.getattr(&pid, file_inode_id, "carol", &["analyst".into()])
                .is_ok()
        );
        assert!(matches!(
            proj.create_overlay_file(&pid, 1, "x", 0o644, "carol", &["analyst".into()]),
            Err(Error::Unauthorized)
        ));

        let wroles = [String::from("ml-writer")];
        proj.write_overlay(
            &pid,
            file_inode_id,
            1024,
            b"SURVIVE_GC",
            ProjectionActor::new("dave", &wroles),
        )?;
        objects.delete_object(DatasetId(1), "models/checkpoint.bin", ObjectCondition::Any)?;
        pool.raw_store().seal_active_data_segments()?;
        let gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
            .run_once(OnlineGcRequest::default())?;
        assert!(gc.ran && gc.reclaimed_bytes == 0);
    }

    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let pref = proj.get_projection(&pid)?;
    assert_eq!(
        (pref.created_at_ms, pref.copied_bytes),
        (1_700_000_000_000, 0)
    );

    let mut out = Vec::new();
    proj.read_range(
        &pid,
        file_inode_id,
        0,
        file_bytes.len() as u64,
        ProjectionActor::new("bob", &[]),
        &mut out,
    )?;
    let mut expected = file_bytes;
    expected[1024..1034].copy_from_slice(b"SURVIVE_GC");
    assert_eq!(out, expected);

    proj.delete_projection(&DeleteProjectionReq {
        projection_id: pid.clone(),
    })?;
    assert!(matches!(proj.get_projection(&pid), Err(Error::NotFound)));
    BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .delete_branch(&contracts::DeleteBranchReq { branch_id })?;
    let reclaimed = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
        .run_once(OnlineGcRequest::default())?;
    assert!(reclaimed.ran && reclaimed.reclaimed_bytes >= volume::SEGMENT_BYTES);
    Ok(())
}

#[test]
fn readdir_page_readonly_empty_exact_mid_cursor_and_multipage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("readdir_ro.img"),
        128 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let payload = pattern_bytes(1024, 31337);
    let span = prepare_span(&pool, DatasetId(1), 5001, 0, &payload)?;

    let pid = ProjectionId::parse("readdir-ro")?;
    let mut entries: Vec<_> = (0..10)
        .map(|i| {
            entry(
                &format!("data/f{i:02}.bin"),
                payload.len(),
                vec![span.clone()],
            )
        })
        .collect();
    entries.push(entry("data/sub/nested.bin", payload.len(), vec![span]));
    proj.create_projection(&mount_spec(
        "readdir-ro",
        "/readdir-ro",
        ProjectionMode::ReadOnly,
        true,
        entries,
    ))?;

    let data_dir = proj.lookup(&pid, 1, "data", "alice", &[])?;
    let sub_dir = proj.lookup(&pid, data_dir.inode, "sub", "alice", &[])?;
    let nested = proj.lookup(&pid, sub_dir.inode, "nested.bin", "alice", &[])?;

    assert!(matches!(
        proj.readdir_page(&pid, data_dir.inode, None, 0, "alice", &[]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        proj.readdir_page(&pid, nested.inode, None, 4, "alice", &[]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        proj.readdir_page(&pid, 999_999, None, 4, "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        proj.readdir_page(&pid, data_dir.inode, None, 4, "eve", &[]),
        Err(Error::Unauthorized)
    ));

    let empty_pid = ProjectionId::parse("readdir-empty")?;
    proj.create_projection(&mount_spec(
        "readdir-empty",
        "/empty",
        ProjectionMode::ReadOnly,
        true,
        vec![],
    ))?;
    let ep = proj.readdir_page(&empty_pid, 1, None, 8, "alice", &[])?;
    assert!(ep.entries.is_empty() && ep.eof);
    assert_eq!(ep.directory, proj.getattr(&empty_pid, 1, "alice", &[])?);

    let exact = proj.readdir_page(&pid, data_dir.inode, None, 11, "alice", &[])?;
    assert_eq!(exact.entries.len(), 11);
    assert!(exact.eof);
    assert_eq!(exact.directory, data_dir);

    for (cursor, limit, expected, eof) in [
        (
            Some("f04.bin"),
            3,
            vec!["f05.bin", "f06.bin", "f07.bin"],
            false,
        ),
        (Some("f04.bin~"), 2, vec!["f05.bin", "f06.bin"], false),
        (Some("zzz"), 5, vec![], true),
    ] {
        let p = proj.readdir_page(&pid, data_dir.inode, cursor, limit, "alice", &[])?;
        assert_eq!(p.directory, data_dir);
        assert_eq!(
            p.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(p.eof, eof);
    }

    let mut full = proj.readdir(&pid, data_dir.inode, "alice", &[])?;
    full.sort_by(|a, b| a.name.cmp(&b.name));
    let (mut paged, mut cur) = (Vec::new(), None);
    loop {
        let p = proj.readdir_page(&pid, data_dir.inode, cur.as_deref(), 3, "alice", &[])?;
        assert!(p.entries.len() <= 3);
        cur = p.entries.last().map(|n| n.name.clone());
        paged.extend(p.entries);
        if p.eof {
            break;
        }
    }
    assert_eq!(paged, full);
    Ok(())
}

#[test]
fn readdir_page_cow_overlay_reflects_mutations_and_tombstones() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("readdir_cow.img"),
        128 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let payload = pattern_bytes(1024, 424242);
    let span = prepare_span(&pool, DatasetId(1), 6001, 0, &payload)?;

    let pid = ProjectionId::parse("readdir-cow")?;
    let branch_id = BranchId::parse("exp/readdir-cow")?;
    proj.create_projection(&mount_spec(
        "readdir-cow",
        "/readdir-cow",
        ProjectionMode::CowBranchOverlay { branch_id },
        false,
        ["b_base.txt", "d_base.txt", "f_base.txt"]
            .into_iter()
            .map(|p| entry(p, payload.len(), vec![span.clone()]))
            .collect(),
    ))?;

    proj.create_overlay_file(&pid, 1, "a_new.txt", 0o644, "alice", &[])?;
    proj.create_overlay_file(&pid, 1, "c_new.txt", 0o644, "alice", &[])?;
    proj.mkdir_overlay(&pid, 1, "e_dir", 0o755, "alice", &[])?;
    proj.unlink_overlay(&pid, 1, "d_base.txt", "alice", &[])?;
    proj.rename_overlay(
        &pid,
        1,
        "f_base.txt",
        1,
        "g_renamed.txt",
        ProjectionActor::new("alice", &[]),
    )?;

    let mut full = proj.readdir(&pid, 1, "alice", &[])?;
    full.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        full.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        [
            "a_new.txt",
            "b_base.txt",
            "c_new.txt",
            "e_dir",
            "g_renamed.txt"
        ]
    );

    let p1 = proj.readdir_page(&pid, 1, None, 2, "alice", &[])?;
    let p2 = proj.readdir_page(&pid, 1, Some(&p1.entries[1].name), 2, "alice", &[])?;
    let p3 = proj.readdir_page(&pid, 1, Some(&p2.entries[1].name), 2, "alice", &[])?;
    assert!(!p1.eof && !p2.eof && p3.eof);
    let combined: Vec<_> = p1
        .entries
        .into_iter()
        .chain(p2.entries)
        .chain(p3.entries)
        .collect();
    assert_eq!(combined, full);

    let after_tomb = proj.readdir_page(&pid, 1, Some("d_base.txt"), 2, "alice", &[])?;
    assert_eq!(
        after_tomb
            .entries
            .iter()
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>(),
        ["e_dir", "g_renamed.txt"]
    );
    assert!(after_tomb.eof);
    Ok(())
}

#[test]
fn projection_ref_binary_codec_roundtrips_and_rejects_corrupt_or_legacy_json() -> Result<()> {
    use contracts::unified_view::ProjectionRef;

    let samples = [
        ProjectionRef {
            projection_id: ProjectionId::parse("proj-s3-ro")?,
            export_path: "/lake/s3".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "training-data".into(),
                prefix: "2026/".into(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: owner_rbac(true),
            file_count: 42,
            dir_count: 7,
            total_bytes: 1_048_576,
            copied_bytes: 0,
            created_at_ms: 1_700_000_000_000,
        },
        ProjectionRef {
            projection_id: ProjectionId::parse("proj-oci-cow")?,
            export_path: "/oci/weights".into(),
            source: ProjectionSource::OciRepositoryTag {
                repository: "org/llama".into(),
                reference: "v3.1".into(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: BranchId::parse("exp/proj-oci")?,
            },
            rbac: owner_rbac(false),
            file_count: 3,
            dir_count: 2,
            total_bytes: 65_536,
            copied_bytes: 0,
            created_at_ms: 1_700_000_009_000,
        },
    ];

    for (idx, sample) in samples.into_iter().enumerate() {
        let catalog_entry = keys::ProjectionCatalogRecord {
            record: sample.clone(),
            incarnation: (idx as u128) + 1,
        };
        model::binary::assert_sealed_codec_contract(
            &catalog_entry,
            model::binary::Magic::PoolProjectionRef,
            keys::encode_catalog_record,
            keys::decode_catalog_record,
        );

        let encoded = keys::encode_catalog_record(&catalog_entry)?;
        assert_eq!(&encoded[..8], b"GJPREF01");

        // Zero mount incarnation must be rejected fail-closed.
        assert!(matches!(
            keys::encode_catalog_record(&keys::ProjectionCatalogRecord {
                record: sample.clone(),
                incarnation: 0,
            }),
            Err(Error::InvalidArgument(_))
        ));

        // Legacy JSON payload must be rejected fail-closed.
        let legacy_json = serde_json::to_vec(&sample).unwrap();
        assert!(matches!(
            keys::decode_catalog_record(&legacy_json),
            Err(Error::Corruption(_))
        ));

        // Wrong version (including v1 without incarnation) with valid BLAKE3 trailer must fail closed.
        let mut wrong_ver_body = encoded[8..encoded.len() - 32].to_vec();
        wrong_ver_body[0..2].copy_from_slice(&1u16.to_be_bytes());
        let wrong_ver = model::binary::seal_blake3_frame(&encoded[..8], &wrong_ver_body);
        assert!(matches!(
            keys::decode_catalog_record(&wrong_ver),
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}

/// The real pool `ProjectionStore` reports POSIX outcomes as typed
/// `FilesError` sentinels, so the NFS status authority sees EXIST, NOTEMPTY,
/// NOTDIR and ISDIR instead of a retryable conflict (`NFS4ERR_DELAY`) or INVAL.
#[test]
fn projected_posix_outcomes_reach_files_port_as_typed_errors() -> Result<()> {
    use contracts::{
        files::{
            FileKind, FileSetAttributes, FilesError, FilesNamespaceReadPort,
            FilesNamespaceWritePort, FilesReadIoPort, FilesWriteIoPort,
        },
        unified_view::ProjectedFilesAdapter,
    };

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("posix.img"), 128 << 20, Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let src_span = prepare_span(&pool, DatasetId(11), 0x51, 0, b"payload")?;
    let id = ProjectionId::parse("posix-view")?;
    proj.create_projection(&mount_spec(
        "posix-view",
        "/posix",
        ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse("exp/posix")?,
        },
        false,
        vec![entry("dataset/file.bin", 7, vec![src_span])],
    ))?;
    let files = ProjectedFilesAdapter::new(Arc::new(proj.clone()), id.clone(), "alice", vec![]);
    let attrs = FileSetAttributes::default();
    let dataset = files.lookup(1, "dataset")?;
    let file = files.lookup(dataset, "file.bin")?;

    // mkdir d; mkdir d -> EEXIST (was a free-text Conflict -> NFS4ERR_DELAY).
    let d = files.create(1, "d", FileKind::Directory, &attrs, None)?;
    assert_eq!(
        files.create(1, "d", FileKind::Directory, &attrs, None),
        Err(FilesError::Exists)
    );
    assert_eq!(
        files.create(1, "d", FileKind::File, &attrs, None),
        Err(FilesError::Exists)
    );

    // rmdir and rename onto a non-empty directory -> ENOTEMPTY.
    files.create(d, "inner", FileKind::File, &attrs, None)?;
    assert_eq!(files.remove(1, "d"), Err(FilesError::NotEmpty));
    files.create(1, "e", FileKind::Directory, &attrs, None)?;
    assert_eq!(files.rename(1, "e", 1, "d"), Err(FilesError::NotEmpty));

    // A regular file used as a directory -> ENOTDIR on every path.
    assert_eq!(files.lookup(file, "x"), Err(FilesError::NotDirectory));
    assert_eq!(
        files.create(file, "x", FileKind::File, &attrs, None),
        Err(FilesError::NotDirectory)
    );
    assert_eq!(files.remove(file, "x"), Err(FilesError::NotDirectory));
    assert_eq!(
        files.rename(file, "x", 1, "y"),
        Err(FilesError::NotDirectory)
    );
    assert_eq!(
        files.rename(1, "e", dataset, "file.bin"),
        Err(FilesError::NotDirectory)
    );

    // A directory used as a file -> EISDIR (RFC 7530 §16.23 READ of a directory).
    let mut buf = [0u8; 8];
    assert_eq!(files.read(d, 0, &mut buf), Err(FilesError::IsDirectory));
    assert_eq!(files.write(d, 0, b"x"), Err(FilesError::IsDirectory));
    files.create(1, "f", FileKind::File, &attrs, None)?;
    assert_eq!(files.rename(1, "f", 1, "e"), Err(FilesError::IsDirectory));

    // The typed variants travel through the shared model::Error codec unchanged.
    for posix in [
        FilesError::Exists,
        FilesError::NotEmpty,
        FilesError::NotDirectory,
        FilesError::IsDirectory,
    ] {
        assert_eq!(FilesError::from(Error::from(posix.clone())), posix);
    }
    Ok(())
}

#[test]
fn cow_mount_on_inactive_branch_fails_closed_before_staging() -> Result<()> {
    use contracts::branch::{BranchScope, CreateBranchReq, MergeBranchReq, MergeStrategy};

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("rollback.img"),
        128 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let branches = BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let branch_id = BranchId::parse("exp/merged-branch")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("projection:rollback-test".into()),
        as_of: None,
        owner: None,
    })?;
    branches.merge_branch(&MergeBranchReq {
        source_branch: branch_id.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: None,
    })?;

    let span = prepare_span(&pool, DatasetId(12), 0x99, 0, b"payload")?;
    let pid = ProjectionId::parse("rollback-test")?;
    let err = proj
        .create_projection(&mount_spec(
            "rollback-test",
            "/rollback",
            ProjectionMode::CowBranchOverlay { branch_id },
            false,
            vec![entry("data/file.bin", 7, vec![span])],
        ))
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref msg) if msg.contains("is not active")),
        "expected Conflict for inactive branch, got {err:?}"
    );
    assert!(matches!(proj.get_projection(&pid), Err(Error::NotFound)));
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(&keys::proj_inode_prefix(&pid), None, 16)?
            .entries
            .is_empty()
    );

    Ok(())
}

#[test]
fn projection_catalog_create_and_delete_commit_via_wal_zero_cow_gen_bump_and_recover() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("proj-wal.img");
    let pid = ProjectionId::parse("wal-proj")?;
    let gen_before_create;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let span = prepare_span(&pool, DatasetId(14), 0xAB, 0, b"wal-projection-bytes")?;
        pool.raw_store().flush_delta_overlay()?;
        gen_before_create = pool.raw_store().generation()?;

        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        let created = proj.create_projection(&mount_spec(
            "wal-proj",
            "/wal-proj",
            ProjectionMode::ReadOnly,
            false,
            vec![entry("docs/readme.txt", 20, vec![span])],
        ))?;
        assert_eq!(created.file_count, 1);
        assert_eq!(pool.raw_store().generation()?, gen_before_create);
        assert!(pool.raw_store().overlay_pending_ops() > 0);
    }

    // Reopen without manual flush: RPO=0 WAL recovery preserves mounted projection and inodes.
    let gen_before_delete;
    {
        let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
        assert_eq!(pool.raw_store().generation()?, gen_before_create);
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        assert_eq!(proj.get_projection(&pid)?.file_count, 1);
        let dir_node = proj.lookup(&pid, 1, "docs", "alice", &[])?;
        let file_node = proj.lookup(&pid, dir_node.inode, "readme.txt", "alice", &[])?;
        let mut out = Vec::new();
        proj.read_range(
            &pid,
            file_node.inode,
            0,
            64,
            ProjectionActor::new("alice", &[]),
            &mut out,
        )?;
        assert_eq!(out, b"wal-projection-bytes");

        gen_before_delete = pool.raw_store().generation()?;
        proj.delete_projection(&DeleteProjectionReq {
            projection_id: pid.clone(),
        })?;
        assert_eq!(pool.raw_store().generation()?, gen_before_delete);
    }

    // Reopen again: RPO=0 WAL recovery preserves projection unmount/delete.
    let reopened = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    assert_eq!(reopened.raw_store().generation()?, gen_before_delete);
    assert!(matches!(
        reopened
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .get_projection(&pid),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn projection_tree_builder_deep_tree_is_linear_and_materializes_exact_paths() -> Result<()> {
    const DEPTH: usize = 256;
    let segments: Vec<String> = (0..DEPTH).map(|i| format!("{i:02x}")).collect();
    let deep_dir = segments.join("/");
    let deep_file = format!("{deep_dir}/leaf.bin");
    let mid_dir = segments[..128].join("/");
    let mid_file = format!("{mid_dir}/mid.bin");

    let req = mount_spec(
        "deep-tree",
        "/deep-tree",
        ProjectionMode::ReadOnly,
        false,
        vec![
            entry(&deep_file, 0, Vec::new()),
            entry(&mid_file, 0, Vec::new()),
        ],
    );
    let built = super::tree_builder::build_virtual_tree(&req.spec, 1_700_000_000)?;
    assert_eq!(built.dir_count, (DEPTH + 1) as u64);
    assert_eq!(built.file_count, 2);
    assert_eq!(built.nodes.len(), DEPTH + 3);

    // O(D) memory invariant: total stored name bytes equals only the sum of single segment names.
    let total_name_bytes: usize = built.nodes.iter().map(|n| n.name.len()).sum();
    let expected_name_bytes = 1 + DEPTH * 2 + "leaf.bin".len() + "mid.bin".len();
    assert_eq!(total_name_bytes, expected_name_bytes);

    // Lazy materialization produces exact POSIX paths for root, intermediate dirs, and leaves.
    assert_eq!(built.materialize_path(1).as_deref(), Some("/"));
    let expected_deep_path = format!("/{deep_file}");
    let expected_mid_path = format!("/{mid_file}");
    let leaf_node = built
        .nodes
        .iter()
        .find(|n| n.name == "leaf.bin")
        .expect("leaf node");
    let mid_node = built
        .nodes
        .iter()
        .find(|n| n.name == "mid.bin")
        .expect("mid node");
    assert_eq!(
        built.materialize_path(leaf_node.inode).as_deref(),
        Some(expected_deep_path.as_str())
    );
    assert_eq!(
        built.materialize_path(mid_node.inode).as_deref(),
        Some(expected_mid_path.as_str())
    );

    // Streamed KV batch encoding materializes identical full_path values on decode while keeping
    // peak staged bytes bounded by the commit batch budget instead of Theta(D^2) total path bytes.
    let pid = ProjectionId::parse("deep-tree")?;
    let inc = 42u128;
    let leaf_key = super::keys::proj_inode_key(&pid, inc, leaf_node.inode);
    let mut encoder = super::tree_builder::TreeKvBatchEncoder::new(&pid, inc, &built);
    let mut batch = Vec::new();
    let batch_op_cap = 32;
    let batch_byte_cap = 8 * 1024;
    let mut batch_count = 0usize;
    let mut total_entries = 0usize;
    let mut total_encoded_bytes = 0usize;
    let mut peak_staged_bytes = 0usize;
    let mut decoded_leaf = None;
    loop {
        let batch_bytes = encoder.next_batch(batch_op_cap, batch_byte_cap, &mut batch)?;
        if batch.is_empty() {
            break;
        }
        assert!(batch.len() <= batch_op_cap);
        assert!(batch_bytes <= batch_byte_cap);
        batch_count += 1;
        total_entries += batch.len();
        total_encoded_bytes += batch_bytes;
        peak_staged_bytes = peak_staged_bytes.max(batch_bytes + encoder.pending_bytes());
        if let Some((_, val)) = batch.iter().find(|(k, _)| k == &leaf_key) {
            decoded_leaf = Some(super::keys::decode_inode(val.as_slice())?);
        }
        if encoder.is_done() {
            break;
        }
    }
    assert!(batch_count > 1, "expected multi-batch streaming encode");
    assert_eq!(total_entries, built.nodes.len() + built.dentries.len() + 1);
    assert!(
        peak_staged_bytes * 8 < total_encoded_bytes,
        "peak staged bytes ({peak_staged_bytes}) should stay bounded well below total encoded bytes ({total_encoded_bytes})"
    );
    let decoded_leaf = decoded_leaf.expect("encoded leaf inode");
    assert_eq!(decoded_leaf.full_path, expected_deep_path);
    assert_eq!(decoded_leaf.name, "leaf.bin");
    assert_eq!(decoded_leaf.size_bytes, 0);

    // End-to-end mount & directory walk down all 256 levels.
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("deep-proj.img");
    let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let created = proj.create_projection(&req)?;
    assert_eq!(created.dir_count, (DEPTH + 1) as u64);
    assert_eq!(created.file_count, 2);

    let mut cur_inode = 1u64;
    for seg in &segments {
        cur_inode = proj.lookup(&pid, cur_inode, seg, "alice", &[])?.inode;
    }
    let mounted_leaf = proj.lookup(&pid, cur_inode, "leaf.bin", "alice", &[])?;
    assert_eq!(mounted_leaf.full_path, expected_deep_path);
    assert_eq!(mounted_leaf.size_bytes, 0);
    Ok(())
}

#[test]
fn projection_late_encode_failure_cleans_staged_rows_and_retry_is_clean() -> Result<()> {
    use contracts::storage::{KvBatchOp, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops};
    use std::sync::atomic::AtomicUsize;

    struct CountingDurability {
        put_batches: AtomicUsize,
        delete_batches: AtomicUsize,
    }

    impl KvDurabilityPort for CountingDurability {
        fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
            let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
            if ops.iter().any(|op| matches!(op, KvBatchOp::Put(_, _))) {
                self.put_batches.fetch_add(1, Ordering::Relaxed);
            }
            if ops.iter().any(|op| matches!(op, KvBatchOp::Delete(_))) {
                self.delete_batches.fetch_add(1, Ordering::Relaxed);
            }
            Ok(false)
        }
    }

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("late-encode-fail.img");
    let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
    let durability = Arc::new(CountingDurability {
        put_batches: AtomicUsize::new(0),
        delete_batches: AtomicUsize::new(0),
    });
    let proj = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .with_durability(Arc::clone(&durability) as Arc<dyn KvDurabilityPort>);

    // Exceed max_write_operations so at least one staged inode batch flushes to KV before
    // the encoder reaches a late inode whose encoded payload exceeds MAX_VALUE_BYTES.
    let entry_count = pool.raw_store().limits().max_write_operations + 64;
    let mut entries: Vec<ProjectedSourceObject> = (0..entry_count)
        .map(|i| entry(&format!("stale_dir/f{i:04}.bin"), 0, Vec::new()))
        .collect();
    let template_span = prepare_span(&pool, DatasetId(19), 0x704, 0, b"x")?;
    let per_span_bytes = 50 + template_span.receipt_bytes.len();
    let span_count = (volume::tree::MAX_VALUE_BYTES / per_span_bytes) + 8;
    let oversized_spans: Vec<ProjectedChunkSpan> = (0..span_count)
        .map(|i| {
            let mut span = template_span.clone();
            span.logical_offset = i as u64;
            span
        })
        .collect();
    entries.push(entry("zzz_late_oversized.bin", span_count, oversized_spans));

    let pid = ProjectionId::parse("late-encode-fail")?;
    let bad_req = mount_spec(
        "late-encode-fail",
        "/late-encode-fail",
        ProjectionMode::ReadOnly,
        false,
        entries,
    );
    let err = proj.create_projection(&bad_req).unwrap_err();
    assert!(
        matches!(err, Error::InvalidArgument(ref msg) if msg.contains("exceeds volume value limit")),
        "expected InvalidArgument for oversized encoded inode, got {err:?}"
    );
    assert!(
        durability.put_batches.load(Ordering::Relaxed) >= 1,
        "expected at least one staged put batch to commit before the late encode failure"
    );
    assert!(
        durability.delete_batches.load(Ordering::Relaxed) >= 1,
        "expected staged-key cleanup to delete previously flushed rows"
    );
    assert!(matches!(proj.get_projection(&pid), Err(Error::NotFound)));
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(&keys::proj_inode_prefix(&pid), None, 64)?
            .entries
            .is_empty(),
        "failed multi-batch create must leave zero staged inode/dentry keys behind"
    );

    // Retrying under the same projection_id must succeed cleanly without inheriting stale rows.
    let clean_req = mount_spec(
        "late-encode-fail",
        "/late-encode-fail",
        ProjectionMode::ReadOnly,
        false,
        vec![entry("fresh/ok.txt", 0, Vec::new())],
    );
    let created = proj.create_projection(&clean_req)?;
    assert_eq!(created.file_count, 1);
    assert_eq!(created.dir_count, 2);

    let root_entries = proj.readdir(&pid, 1, "alice", &[])?;
    let root_names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(root_names, vec!["fresh"]);
    assert!(matches!(
        proj.lookup(&pid, 1, "stale_dir", "alice", &[]),
        Err(Error::NotFound)
    ));
    let fresh_dir = proj.lookup(&pid, 1, "fresh", "alice", &[])?;
    let ok_file = proj.lookup(&pid, fresh_dir.inode, "ok.txt", "alice", &[])?;
    assert_eq!(ok_file.full_path, "/fresh/ok.txt");

    // Exact KV key count: 3 inodes (root, fresh, ok.txt) + 2 dentries + 1 next_inode = 6.
    let kv_scan =
        pool.raw_store()
            .snapshot()?
            .scan_prefix(&keys::proj_inode_prefix(&pid), None, 64)?;
    assert_eq!(kv_scan.entries.len(), 6);

    // Even if a hard crash left orphaned staged keys without a catalog meta entry,
    // retrying under the same projection_id reconciles them before committing.
    proj.delete_projection(&DeleteProjectionReq {
        projection_id: pid.clone(),
    })?;
    let orphan_key = keys::proj_inode_key(&pid, 1, 999);
    let raw_store = pool.raw_store();
    let guard = raw_store.begin_overlay_write_wait(crate::WRITE_WAIT)?;
    guard
        .commit_kv_ops(
            &[volume::KvOp::Put(&orphan_key, b"stale")],
            crate::WRITE_WAIT,
        )
        .map_err(volume::KvCommitFailure::into_error)?;

    proj.create_projection(&clean_req)?;
    let post_retry =
        pool.raw_store()
            .snapshot()?
            .scan_prefix(&keys::proj_inode_prefix(&pid), None, 64)?;
    assert_eq!(post_retry.entries.len(), 6);
    assert!(
        post_retry.entries.iter().all(|(k, _)| k != &orphan_key),
        "orphaned staged key must be reconciled before retry commits"
    );
    Ok(())
}

#[test]
fn mounted_path_components_match_lookup_byte_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("component-limit.img");
    let pid = ProjectionId::parse("component-limit")?;
    let branch_id = BranchId::parse("exp/component-limit")?;
    let ascii_254 = "a".repeat(254);
    let ascii_255 = "a".repeat(255);
    let ascii_256 = "a".repeat(256);
    let utf8_254 = "é".repeat(127);
    let utf8_255 = format!("{utf8_254}a");
    let utf8_256 = "é".repeat(128);

    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        let branches = BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let mode = ProjectionMode::CowBranchOverlay {
            branch_id: branch_id.clone(),
        };
        let export = format!("/{ascii_255}/{utf8_255}");

        for invalid in [&ascii_256, &utf8_256] {
            // Reject oversized export components and both directory and leaf components
            // before publishing any catalog row, tree records, or COW branch.
            for (path, logical) in [
                (format!("/{invalid}/mount"), "valid/file".to_owned()),
                (format!("/mount/{invalid}"), "valid/file".to_owned()),
                (export.clone(), format!("{invalid}/file")),
                (export.clone(), format!("dir/{invalid}")),
            ] {
                let req = mount_spec(
                    pid.as_str(),
                    &path,
                    mode.clone(),
                    false,
                    vec![
                        entry("earlier/valid", 0, vec![]),
                        entry(&logical, 0, vec![]),
                    ],
                );
                assert!(matches!(req.validate(), Err(Error::InvalidArgument(_))));
                assert!(matches!(
                    proj.create_projection(&req),
                    Err(Error::InvalidArgument(_))
                ));
                assert!(proj.list_projections()?.is_empty());
                assert!(matches!(proj.get_projection(&pid), Err(Error::NotFound)));
                assert!(matches!(
                    branches.get_branch(&branch_id),
                    Err(Error::NotFound)
                ));
                assert!(
                    pool.raw_store()
                        .snapshot()?
                        .scan_prefix(&keys::proj_inode_prefix(&pid), None, 64)?
                        .entries
                        .is_empty()
                );
            }
        }
    }

    // Reopen after rejection: no catalog/route or tree state survived. A corrected
    // same-id mount succeeds, including exactly 255 UTF-8 bytes in every component.
    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    assert!(proj.list_projections()?.is_empty());
    assert!(matches!(
        BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02()
        )
        .get_branch(&branch_id),
        Err(Error::NotFound)
    ));
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(&keys::proj_inode_prefix(&pid), None, 64)?
            .entries
            .is_empty()
    );
    let export = format!("/{ascii_255}/{utf8_255}");
    let expected = [
        (&ascii_254, &utf8_254),
        (&ascii_255, &utf8_255),
        (&utf8_255, &ascii_255),
    ];
    let req = mount_spec(
        pid.as_str(),
        &export,
        ProjectionMode::ReadOnly,
        true,
        expected
            .iter()
            .map(|(dir, file)| entry(&format!("{dir}/{file}"), 0, vec![]))
            .collect(),
    );
    let record = proj.create_projection(&req)?;
    assert_eq!(record.export_path, export);
    assert_eq!(record.file_count, expected.len() as u64);
    for (dir_name, file_name) in expected {
        let dir_node = proj.lookup(&pid, 1, dir_name, "alice", &[])?;
        let file_node = proj.lookup(&pid, dir_node.inode, file_name, "alice", &[])?;
        assert_eq!(file_node.full_path, format!("/{dir_name}/{file_name}"));
        assert_eq!(
            proj.readdir(&pid, dir_node.inode, "alice", &[])?,
            vec![file_node.clone()]
        );
        assert_eq!(
            proj.readdir_page(&pid, dir_node.inode, None, 1, "alice", &[])?
                .entries,
            vec![file_node]
        );
    }
    assert_eq!(proj.readdir(&pid, 1, "alice", &[])?.len(), expected.len());
    for invalid in [&ascii_256, &utf8_256] {
        assert!(matches!(
            proj.lookup(&pid, 1, invalid, "alice", &[]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            keys::proj_dentry_key(&pid, 1, 1, invalid),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}

#[test]
fn mounted_path_legacy_invalid_names_fail_closed_but_can_be_unmounted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("legacy-component.img");
    let pid = ProjectionId::parse("legacy-component")?;
    let invalid = "é".repeat(128);
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        proj.create_projection(&mount_spec(
            pid.as_str(),
            "/legacy-component",
            ProjectionMode::ReadOnly,
            true,
            vec![entry("old", 0, vec![]), entry("still-valid", 0, vec![])],
        ))?;
        // Emulate the old mount encoder's persisted dentry and inode, bypassing
        // the newly validated key constructor only in this fixture.
        let (_, mounted, _) = proj.read_projection(&pid)?;
        let inc = mounted.incarnation;
        let mut node = proj.lookup(&pid, 1, "old", "alice", &[])?;
        let old_key = keys::proj_dentry_key(&pid, inc, 1, "old")?;
        let mut invalid_key = keys::proj_dentry_prefix(&pid, inc, 1);
        invalid_key.extend_from_slice(invalid.as_bytes());
        let inode_key = keys::proj_inode_key(&pid, inc, node.inode);
        let inode_value = node.inode.to_be_bytes();
        node.name = invalid.clone();
        node.full_path = format!("/{invalid}");
        let encoded = keys::encode_inode(&node)?;
        let store = pool.raw_store();
        let guard = store.begin_overlay_write_wait(crate::WRITE_WAIT)?;
        guard
            .commit_kv_ops(
                &[
                    volume::KvOp::Delete(&old_key),
                    volume::KvOp::Put(&invalid_key, &inode_value),
                    volume::KvOp::Put(&inode_key, &encoded),
                ],
                crate::WRITE_WAIT,
            )
            .map_err(volume::KvCommitFailure::into_error)?;
    }

    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    // Fail closed when listing an invalid persisted dentry, not by silently hiding it.
    assert!(matches!(
        proj.readdir(&pid, 1, "alice", &[]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        proj.readdir_page(&pid, 1, Some("still-valid"), 1, "alice", &[]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        proj.lookup(&pid, 1, &invalid, "alice", &[]),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        proj.lookup(&pid, 1, "still-valid", "alice", &[])?.name,
        "still-valid"
    );

    // Unmount by id works without decoding invalid names and removes all tree state.
    proj.delete_projection(&DeleteProjectionReq {
        projection_id: pid.clone(),
    })?;
    assert!(proj.list_projections()?.is_empty());
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(&keys::proj_inode_prefix(&pid), None, 64)?
            .entries
            .is_empty()
    );
    Ok(())
}

#[test]
fn mounted_path_legacy_invalid_export_fails_closed_but_can_be_unmounted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("legacy-export.img"),
        128 << 20,
        Limits::default(),
    )?;
    let pid = ProjectionId::parse("legacy-export")?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let mut record = proj.create_projection(&mount_spec(
        pid.as_str(),
        "/legacy-export",
        ProjectionMode::ReadOnly,
        true,
        vec![],
    ))?;
    record.export_path = format!("/{}", "a".repeat(256));
    // The pre-fix mount accepted this export path; reproduce its catalog row.
    let key = keys::proj_meta_key(&pid);
    let encoded = keys::encode_catalog_record(&keys::ProjectionCatalogRecord {
        record,
        incarnation: 1,
    })?;
    let store = pool.raw_store();
    let guard = store.begin_overlay_write_wait(crate::WRITE_WAIT)?;
    guard
        .commit_kv_ops(&[volume::KvOp::Put(&key, &encoded)], crate::WRITE_WAIT)
        .map_err(volume::KvCommitFailure::into_error)?;

    assert!(matches!(
        proj.get_projection(&pid),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(proj.list_projections(), Err(Error::Corruption(_))));
    proj.delete_projection(&DeleteProjectionReq {
        projection_id: pid.clone(),
    })?;
    assert!(proj.list_projections()?.is_empty());
    assert!(
        store
            .snapshot()?
            .scan_prefix(&keys::proj_inode_prefix(&pid), None, 64)?
            .entries
            .is_empty()
    );
    Ok(())
}

#[test]
fn remount_onto_retained_branch_isolates_overlay_state_and_preserves_unrelated_branch_data()
-> Result<()> {
    use crate::branch::{BranchOverlayView, BranchStore};
    use contracts::branch::{BranchScope, CreateBranchReq};

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("remount-retained-branch.img");
    let pid = ProjectionId::parse("shared-proj")?;
    let sibling_pid = ProjectionId::parse("sibling-proj")?;
    let branch_id = BranchId::parse("retained-branch")?;
    let actor = ProjectionActor::new("alice", &[]);
    let unrelated_key = b"app/unrelated/config";
    let unrelated_val = b"keep-me-intact";

    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let branches = BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        branches.create_branch(&CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("shared".into()),
            as_of: None,
            owner: None,
        })?;

        // Write unrelated KV data directly into the retained branch overlay.
        let view = BranchOverlayView::open(
            pool.raw_store(),
            &branch_id,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        view.write_batch(&[(unrelated_key.as_slice(), Some(unrelated_val.as_slice()))])?;

        // Mount a sibling projection on the same branch and mutate it.
        let sibling_span = prepare_span(&pool, DatasetId(91), 0x100, 0, b"sibling-base")?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        proj.create_projection(&mount_spec(
            sibling_pid.as_str(),
            "/sibling",
            ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
            false,
            vec![entry("keep.txt", 12, vec![sibling_span])],
        ))?;
        let sib_file = proj.lookup(&sibling_pid, 1, "keep.txt", "alice", &[])?;
        proj.write_overlay(&sibling_pid, sib_file.inode, 0, b"sibling-ovly", actor)?;

        // Mount 1 of `pid` on the retained branch.
        let old_a = prepare_span(&pool, DatasetId(91), 0x101, 0, b"old-a")?;
        let old_b = prepare_span(&pool, DatasetId(91), 0x102, 0, b"old-b")?;
        let old_sub = prepare_span(&pool, DatasetId(91), 0x103, 0, b"old-sub")?;
        proj.create_projection(&mount_spec(
            pid.as_str(),
            "/shared",
            ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
            false,
            vec![
                entry("a.txt", 5, vec![old_a]),
                entry("b.txt", 5, vec![old_b]),
                entry("dir/sub.txt", 7, vec![old_sub]),
            ],
        ))?;
        let first_inc = proj.read_projection(&pid)?.1.incarnation;

        // Mutate mount 1 in the branch overlay:
        // - overwrite `a.txt` (inode 2) so branch overlay holds stale inode 2 data,
        // - unlink `b.txt` (inode 3) so branch overlay holds tombstones for `b.txt` and inode 3,
        // - create `extra.txt` so branch overlay holds an extra dentry/inode and advances next_inode.
        let a_node = proj.lookup(&pid, 1, "a.txt", "alice", &[])?;
        proj.write_overlay(&pid, a_node.inode, 0, b"MUTATED-A", actor)?;
        proj.unlink_overlay(&pid, 1, "b.txt", "alice", &[])?;
        let extra = proj.create_overlay_file(&pid, 1, "extra.txt", 0o644, "alice", &[])?;
        proj.write_overlay(&pid, extra.inode, 0, b"stale-extra", actor)?;

        // Unmount `pid` while retaining `branch_id`.
        proj.delete_projection(&DeleteProjectionReq {
            projection_id: pid.clone(),
        })?;
        proj.release_reclaimed_projection(&pid)?;

        // Remount the same `pid` onto the retained branch with a different base tree that
        // reuses inode 2 (`c.txt`) and inode 3 (`b.txt`, previously tombstoned).
        let new_c = prepare_span(&pool, DatasetId(91), 0x201, 0, b"fresh-c")?;
        let new_b = prepare_span(&pool, DatasetId(91), 0x202, 0, b"fresh-b")?;
        proj.create_projection(&mount_spec(
            pid.as_str(),
            "/shared",
            ProjectionMode::CowBranchOverlay {
                branch_id: branch_id.clone(),
            },
            false,
            vec![
                entry("c.txt", 7, vec![new_c]),
                entry("b.txt", 7, vec![new_b]),
            ],
        ))?;
        let second_inc = proj.read_projection(&pid)?.1.incarnation;
        assert_ne!(first_inc, second_inc);

        // Fresh mount exposes ONLY its new tree (no stale `a.txt`, `extra.txt`, `dir`, or tombstones).
        let names: Vec<String> = proj
            .readdir(&pid, 1, "alice", &[])?
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["b.txt", "c.txt"]);

        let c_node = proj.lookup(&pid, 1, "c.txt", "alice", &[])?;
        let mut c_buf = Vec::new();
        proj.read_range(&pid, c_node.inode, 0, 64, actor, &mut c_buf)?;
        assert_eq!(c_buf, b"fresh-c");

        let b_node = proj.lookup(&pid, 1, "b.txt", "alice", &[])?;
        let mut b_buf = Vec::new();
        proj.read_range(&pid, b_node.inode, 0, 64, actor, &mut b_buf)?;
        assert_eq!(b_buf, b"fresh-b");

        for stale in ["a.txt", "extra.txt", "dir"] {
            assert!(matches!(
                proj.lookup(&pid, 1, stale, "alice", &[]),
                Err(Error::NotFound)
            ));
        }

        // New overlay writes on mount 2 work cleanly in the isolated namespace.
        let fresh_file = proj.create_overlay_file(&pid, 1, "mount2.txt", 0o644, "alice", &[])?;
        proj.write_overlay(&pid, fresh_file.inode, 0, b"mount2-data", actor)?;

        // Unrelated branch KV data and sibling projection remain completely intact.
        assert_eq!(view.get(unrelated_key)?, Some(unrelated_val.to_vec()));
        let mut sib_buf = Vec::new();
        proj.read_range(&sibling_pid, sib_file.inode, 0, 64, actor, &mut sib_buf)?;
        assert_eq!(sib_buf, b"sibling-ovly");
    }

    // Reopen from disk and confirm the remounted incarnation and unrelated branch data survive restart.
    let reopened = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let proj = reopened.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let names: Vec<String> = proj
        .readdir(&pid, 1, "alice", &[])?
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, vec!["b.txt", "c.txt", "mount2.txt"]);

    let mount2 = proj.lookup(&pid, 1, "mount2.txt", "alice", &[])?;
    let mut m2_buf = Vec::new();
    proj.read_range(&pid, mount2.inode, 0, 64, actor, &mut m2_buf)?;
    assert_eq!(m2_buf, b"mount2-data");

    let view = BranchOverlayView::open(
        reopened.raw_store(),
        &branch_id,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(view.get(unrelated_key)?, Some(unrelated_val.to_vec()));
    let sib_file = proj.lookup(&sibling_pid, 1, "keep.txt", "alice", &[])?;
    let mut sib_buf = Vec::new();
    proj.read_range(&sibling_pid, sib_file.inode, 0, 64, actor, &mut sib_buf)?;
    assert_eq!(sib_buf, b"sibling-ovly");
    Ok(())
}

#[test]
fn remount_onto_child_branch_isolates_ancestor_overlay_state() -> Result<()> {
    use crate::branch::{BranchOverlayView, BranchStore};
    use contracts::branch::{BranchScope, CreateBranchReq};

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("remount-child-branch.img"),
        128 << 20,
        Limits::default(),
    )?;
    let pid = ProjectionId::parse("ancestor-proj")?;
    let parent_branch = BranchId::parse("parent-b")?;
    let child_branch = BranchId::parse("child-b")?;
    let actor = ProjectionActor::new("alice", &[]);
    let parent_kv_key = b"app/parent/state";
    let parent_kv_val = b"inherited-value";

    let branches = BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    branches.create_branch(&CreateBranchReq {
        branch_id: parent_branch.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ancestor".into()),
        as_of: None,
        owner: None,
    })?;
    BranchOverlayView::open(
        pool.raw_store(),
        &parent_branch,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?
    .write_batch(&[(parent_kv_key.as_slice(), Some(parent_kv_val.as_slice()))])?;

    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let old_a = prepare_span(&pool, DatasetId(92), 0x301, 0, b"old-a")?;
    let old_b = prepare_span(&pool, DatasetId(92), 0x302, 0, b"old-b")?;
    proj.create_projection(&mount_spec(
        pid.as_str(),
        "/ancestor",
        ProjectionMode::CowBranchOverlay {
            branch_id: parent_branch.clone(),
        },
        false,
        vec![
            entry("a.txt", 5, vec![old_a]),
            entry("b.txt", 5, vec![old_b]),
        ],
    ))?;
    let a_node = proj.lookup(&pid, 1, "a.txt", "alice", &[])?;
    proj.write_overlay(&pid, a_node.inode, 0, b"stale-parent-a", actor)?;
    proj.unlink_overlay(&pid, 1, "b.txt", "alice", &[])?;
    proj.delete_projection(&DeleteProjectionReq {
        projection_id: pid.clone(),
    })?;

    branches.create_branch(&CreateBranchReq {
        branch_id: child_branch.clone(),
        parent_branch: Some(parent_branch),
        scope: BranchScope::Namespace("ancestor-child".into()),
        as_of: None,
        owner: None,
    })?;

    let new_c = prepare_span(&pool, DatasetId(92), 0x401, 0, b"child-c")?;
    let new_b = prepare_span(&pool, DatasetId(92), 0x402, 0, b"child-b")?;
    proj.create_projection(&mount_spec(
        pid.as_str(),
        "/ancestor",
        ProjectionMode::CowBranchOverlay {
            branch_id: child_branch.clone(),
        },
        false,
        vec![
            entry("c.txt", 7, vec![new_c]),
            entry("b.txt", 7, vec![new_b]),
        ],
    ))?;

    let names: Vec<String> = proj
        .readdir(&pid, 1, "alice", &[])?
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, vec!["b.txt", "c.txt"]);

    let b_node = proj.lookup(&pid, 1, "b.txt", "alice", &[])?;
    let mut b_buf = Vec::new();
    proj.read_range(&pid, b_node.inode, 0, 64, actor, &mut b_buf)?;
    assert_eq!(b_buf, b"child-b");

    let c_node = proj.lookup(&pid, 1, "c.txt", "alice", &[])?;
    let mut c_buf = Vec::new();
    proj.read_range(&pid, c_node.inode, 0, 64, actor, &mut c_buf)?;
    assert_eq!(c_buf, b"child-c");

    // Unrelated parent branch data remains visible through the child branch.
    assert_eq!(
        BranchOverlayView::open(
            pool.raw_store(),
            &child_branch,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02()
        )?
        .get(parent_kv_key)?,
        Some(parent_kv_val.to_vec())
    );
    Ok(())
}

/// Rewrites every mount-incarnation inode key of `pid` into the pre-incarnation
/// `<id>\0i<inode>` layout (or back), reproducing an incompatible persisted image.
fn swap_projection_inode_layout(pool: &Pool, pid: &ProjectionId, to_legacy: bool) -> Result<usize> {
    let store = pool.raw_store();
    let snap = store.snapshot()?;
    let inc = keys::decode_catalog_record(
        snap.get(&keys::proj_meta_key(pid))?
            .ok_or(Error::NotFound)?
            .as_ref(),
    )?
    .incarnation;
    let prefix = keys::proj_inode_prefix(pid);
    let scan = snap.scan_prefix(&prefix, None, 128)?;
    let mut moves = Vec::new();
    for (key, value) in scan.entries.iter() {
        let suffix = &key[prefix.len()..];
        let inode = match (to_legacy, suffix.len()) {
            (true, 25) if suffix[16] == b'i' => &suffix[17..],
            (false, 9) if suffix[0] == b'i' => &suffix[1..],
            _ => continue,
        };
        let inode = model::binary::read_u64_be(inode)?;
        let mut legacy = prefix.clone();
        legacy.push(b'i');
        legacy.extend_from_slice(&inode.to_be_bytes());
        let current = keys::proj_inode_key(pid, inc, inode);
        let (from, to) = if to_legacy {
            (current, legacy)
        } else {
            (legacy, current)
        };
        moves.push((from, to, value.to_vec()));
    }
    let mut ops = Vec::with_capacity(moves.len() * 2);
    for (from, to, value) in &moves {
        ops.push(volume::KvOp::Delete(from));
        ops.push(volume::KvOp::Put(to, value));
    }
    let guard = store.begin_overlay_write_wait(crate::WRITE_WAIT)?;
    guard
        .commit_kv_ops(&ops, crate::WRITE_WAIT)
        .map_err(volume::KvCommitFailure::into_error)?;
    Ok(moves.len())
}

#[test]
fn online_gc_refuses_pre_incarnation_projection_roots_without_reclaiming_data() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("legacy-roots.img"),
        128 << 20,
        Limits::default(),
    )?;
    let pid = ProjectionId::parse("legacy-roots")?;
    let file_bytes = pattern_bytes(64 * 1024, 77);
    let objects = pool.user_objects();
    let obj = objects
        .put_object(
            DatasetId(1),
            "legacy/data.bin",
            &mut Cursor::new(&file_bytes),
            ObjectCondition::Any,
            &[],
        )?
        .into_info();
    let ObjectReference::Blob(receipt) = obj.reference else {
        panic!("expected blob reference")
    };
    let span = ProjectedChunkSpan::from_receipt(0, file_bytes.len() as u64, &receipt);
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    proj.create_projection(&mount_spec(
        pid.as_str(),
        "/legacy-roots",
        ProjectionMode::ReadOnly,
        false,
        vec![entry("data.bin", file_bytes.len(), vec![span])],
    ))?;
    let inode = proj.lookup(&pid, 1, "data.bin", "alice", &[])?.inode;
    // The projection is now the only root keeping the object's data alive.
    objects.delete_object(DatasetId(1), "legacy/data.bin", ObjectCondition::Any)?;

    assert!(swap_projection_inode_layout(&pool, &pid, true)? >= 2);
    let snap = pool.raw_store().snapshot()?;
    assert!(matches!(
        visit_projection_live_receipts(&snap, &mut |_| Ok(())),
        Err(Error::Corruption(_))
    ));
    pool.raw_store().seal_active_data_segments()?;
    assert!(matches!(
        OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
            .run_once(OnlineGcRequest::default()),
        Err(Error::Corruption(_))
    ));

    // GC refused before sweeping: restoring the current layout recovers every byte.
    assert!(swap_projection_inode_layout(&pool, &pid, false)? >= 2);
    let mut out = Vec::new();
    proj.read_range(
        &pid,
        inode,
        0,
        file_bytes.len() as u64,
        ProjectionActor::new("alice", &[]),
        &mut out,
    )?;
    assert_eq!(out, file_bytes);
    let gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
        .run_once(OnlineGcRequest::default())?;
    assert!(gc.ran && gc.reclaimed_bytes == 0);
    Ok(())
}
