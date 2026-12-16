use crate::ProjectedFilesAdapter;
use contracts::{
    files::{
        FileKind, FileSetAttributes, FilesError, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesReadIoPort, FilesWriteIoPort, WriteGroupError, WriteOp, WritePrecondition,
    },
    test_support::MemProjection,
    unified_view::{
        CreateProjectionReq, MountProjectionSpec, ProjectedChunkSpan, ProjectedSourceObject,
        ProjectionId, ProjectionMode, ProjectionPort, ProjectionRbacScope, ProjectionSource,
    },
};
use std::sync::Arc;

fn make_proj(
    port: &MemProjection,
    id: &str,
    mode: ProjectionMode,
    entries: Vec<ProjectedSourceObject>,
) -> ProjectionId {
    let pid = ProjectionId::parse(id).unwrap();
    let rbac = ProjectionRbacScope {
        owner_principal: "alice".into(),
        allowed_principals: vec!["bob".into()],
        allow_read_roles: vec!["reader".into()],
        allow_write_roles: vec!["writer".into()],
        read_only_for_non_owners: false,
    };
    let source = ProjectionSource::S3Bucket {
        bucket: "m".into(),
        prefix: "".into(),
    };
    port.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: pid.clone(),
        export_path: format!("/proj/{id}"),
        source,
        mode,
        rbac,
        entries,
    }))
    .unwrap();
    pid
}

#[test]
fn projected_files_adapter_ro_cow_rbac_and_pagination() {
    let port = Arc::new(MemProjection::new());
    let (c0, c1): (Vec<u8>, Vec<u8>) = (
        (0..4096).map(|i| (i % 251) as u8).collect(),
        (0..4096).map(|i| ((i + 77) % 251) as u8).collect(),
    );
    let (r0, r1) = (port.put_chunk(&c0), port.put_chunk(&c1));
    let obj = ProjectedSourceObject {
        logical_path: "weights/model.safetensors".into(),
        size_bytes: 8192,
        chunks: vec![
            ProjectedChunkSpan::from_receipt(0, 4096, &r0),
            ProjectedChunkSpan::from_receipt(4096, 4096, &r1),
        ],
    };
    let ro = make_proj(&port, "ro-model", ProjectionMode::ReadOnly, vec![obj]);
    let alice = ProjectedFilesAdapter::new(port.clone(), ro.clone(), "alice", vec![]);
    let dir = alice.lookup(1, "weights").unwrap();
    let file = alice.lookup(dir, "model.safetensors").unwrap();
    assert_eq!(
        (
            alice.export_info().unwrap().root,
            alice.parent(dir).unwrap(),
            alice.getattr(file).unwrap().size
        ),
        (1, 1, 8192)
    );

    let mut slice = vec![0u8; 400];
    assert_eq!(
        (alice.read(file, 3900, &mut slice).unwrap(), port.reads()),
        (400, vec![(0, 3900, 196), (4096, 0, 204)])
    );
    assert_eq!(slice, [&c0[3900..4096], &c1[0..204]].concat());
    let def = FileSetAttributes::default();
    assert_eq!(
        (
            alice.write(file, 0, b"x"),
            alice.create(1, "n", FileKind::File, &def, None),
            alice.remove(dir, "model.safetensors")
        ),
        (
            Err(FilesError::ReadOnly),
            Err(FilesError::ReadOnly),
            Err(FilesError::ReadOnly)
        )
    );

    let bob = ProjectedFilesAdapter::new(port.clone(), ro.clone(), "bob", vec![]);
    let eve = ProjectedFilesAdapter::new(port.clone(), ro, "eve", vec!["guest".into()]);
    assert!(bob.getattr(file).is_ok() && bob.write(file, 0, b"x") == Err(FilesError::Access));
    assert_eq!(
        (eve.getattr(1), eve.lookup(1, "weights")),
        (Err(FilesError::Access), Err(FilesError::Access))
    );

    // COW overlay: RBAC non-escalation, precondition rejection, write/create/rename/remove.
    let rec = port.put_chunk(&vec![0xAAu8; 4096]);
    let cow_mode = ProjectionMode::CowBranchOverlay {
        branch_id: contracts::BranchId::parse("exp-1").unwrap(),
    };
    let cow = make_proj(
        &port,
        "cow-model",
        cow_mode,
        vec![ProjectedSourceObject {
            logical_path: "w.bin".into(),
            size_bytes: 4096,
            chunks: vec![ProjectedChunkSpan::from_receipt(0, 4096, &rec)],
        }],
    );
    let w = ProjectedFilesAdapter::new(port.clone(), cow.clone(), "dave", vec!["writer".into()]);
    let r = ProjectedFilesAdapter::new(port.clone(), cow, "bob", vec![]);
    let inode = w.lookup(1, "w.bin").unwrap();
    assert_eq!(
        (
            r.write(inode, 0, b"x"),
            r.create(1, "h", FileKind::File, &def, None)
        ),
        (Err(FilesError::Access), Err(FilesError::Access))
    );
    let pre = WritePrecondition {
        expected_generation: Some(w.getattr(inode).unwrap().generation + 1),
        require_regular_file: true,
        caller_uid: None,
        caller_gids: vec![],
    };
    assert_eq!(
        w.write_group(&[WriteOp {
            inode,
            offset: 100,
            data: b"PATCHED".into(),
            precondition: Some(pre)
        }]),
        Err(WriteGroupError::Rejected {
            inode,
            error: FilesError::Stale
        })
    );

    w.write(inode, 100, b"PATCHED").unwrap();
    let mut out = Vec::new();
    w.read_stream(inode, None, 95, 16, &mut out).unwrap();
    let mut exp = vec![0xAAu8; 16];
    exp[5..12].copy_from_slice(b"PATCHED");
    assert_eq!(out, exp);

    let cr = w
        .create(1, "notes.txt", FileKind::File, &def, None)
        .unwrap();
    w.write(cr, 0, b"overlay-note").unwrap();
    w.rename(1, "notes.txt", 1, "readme.txt").unwrap();
    let mut note = [0u8; 12];
    assert_eq!(
        (
            w.read(w.lookup(1, "readme.txt").unwrap(), 0, &mut note)
                .unwrap(),
            &note
        ),
        (12, b"overlay-note")
    );
    w.remove(1, "readme.txt").unwrap();
    assert_eq!(w.lookup(1, "readme.txt"), Err(FilesError::NotFound));

    // Readdir / readdir_names pagination over 155 reversed entries.
    port.set_reverse_readdir(true);
    let rec = port.put_chunk(b"x");
    let total = 155usize;
    let entries = (0..total)
        .map(|i| ProjectedSourceObject {
            logical_path: format!("d/item_{:03}.bin", (i * 73) % total),
            size_bytes: 1,
            chunks: vec![ProjectedChunkSpan::from_receipt(0, 1, &rec)],
        })
        .collect();
    let pid = make_proj(&port, "large-dir", ProjectionMode::ReadOnly, entries);
    let ad = ProjectedFilesAdapter::new(port.clone(), pid.clone(), "alice", vec![]);
    let dir = ad.lookup(1, "d").unwrap();
    let mut by_i = port.readdir(&pid, dir, "alice", &[]).unwrap();
    let mut by_n = by_i.clone();
    by_i.sort_by_key(|n| n.inode);
    by_n.sort_by(|a, b| a.name.cmp(&b.name));
    let (ei, en): (Vec<_>, Vec<_>) = (
        by_i.iter().map(|n| (n.inode, n.name.clone())).collect(),
        by_n.iter().map(|n| (n.inode, n.name.clone())).collect(),
    );
    assert!(ad.readdir(dir, 0, 0).is_err() && ad.readdir_names(dir, None, 0).is_err());

    for lim in [1usize, 17, contracts::files::MAX_DIR_PAGE_LIMIT, 200] {
        let eff = lim.min(contracts::files::MAX_DIR_PAGE_LIMIT);
        let (mut ck, mut seen) = (0u64, Vec::new());
        loop {
            let p = ad.readdir(dir, ck, lim).unwrap();
            let rem = total - seen.len();
            assert_eq!((p.entries.len(), p.eof), (rem.min(eff), rem <= eff));
            for e in &p.entries {
                assert!(e.cookie == e.inode && e.inode > ck);
                seen.push((e.inode, e.name.clone()));
            }
            if p.eof {
                break;
            }
            ck = p.entries.last().unwrap().cookie;
        }
        assert_eq!(seen, ei);
        let (mut after, mut seen) = (None::<String>, Vec::new());
        loop {
            let p = ad.readdir_names(dir, after.as_deref(), lim).unwrap();
            let rem = total - seen.len();
            assert_eq!((p.entries.len(), p.eof), (rem.min(eff), rem <= eff));
            for e in &p.entries {
                assert!(
                    e.cookie == e.inode && after.as_deref().is_none_or(|c| e.name.as_str() > c)
                );
                seen.push((e.inode, e.name.clone()));
            }
            if p.eof {
                break;
            }
            after = Some(p.entries.last().unwrap().name.clone());
        }
        assert_eq!(seen, en);
    }
    let (t1, t2) = (
        ad.readdir(dir, ei.last().unwrap().0, 16).unwrap(),
        ad.readdir_names(dir, Some("item_999.bin"), 16).unwrap(),
    );
    assert!(t1.entries.is_empty() && t1.eof && t2.entries.is_empty() && t2.eof);
}
