#![allow(clippy::disallowed_types)]
use crate::ProjectedFilesAdapter;
use contracts::{
    files::{
        FileKind, FileSetAttributes, FilesError, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesReadIoPort, FilesWriteIoPort, WriteGroupError, WriteOp, WritePrecondition,
    },
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedDirPage, ProjectedInode, ProjectedInodeKind, ProjectedSourceObject,
        ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort, ProjectionRbacScope,
        ProjectionRef, ProjectionSource,
    },
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::{
    collections::BTreeMap,
    io::Write,
    sync::{Arc, Mutex},
};

type Stored = (
    ProjectionRef,
    BTreeMap<u64, ProjectedInode>,
    BTreeMap<(u64, String), u64>,
    u64,
);

#[derive(Default)]
struct Backing {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    projs: BTreeMap<ProjectionId, Stored>,
    reads: Vec<(u64, u64, u64)>,
    reverse: bool,
}
#[derive(Default)]
struct MemPort(Mutex<Backing>);
impl MemPort {
    fn put(&self, data: &[u8]) -> PreparedReceipt {
        let mut g = self.0.lock().unwrap();
        let h = *blake3::hash(data).as_bytes();
        g.chunks.insert(h, data.to_vec());
        PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128),
            content_hash: ChunkId(h),
            logical_bytes: data.len() as u64,
        }
    }
    fn reads(&self) -> Vec<(u64, u64, u64)> {
        self.0.lock().unwrap().reads.clone()
    }
}
fn pinode(
    inode: u64,
    parent_inode: u64,
    name: String,
    kind: ProjectedInodeKind,
    size_bytes: u64,
    mode: u32,
    spans: Vec<ProjectedChunkSpan>,
) -> ProjectedInode {
    let full_path = format!("/{name}");
    ProjectedInode {
        inode,
        parent_inode,
        name,
        full_path,
        kind,
        size_bytes,
        mode,
        mtime_secs: 100,
        spans,
    }
}
impl ProjectionPort for MemPort {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        let s = &req.spec;
        let (dm, fm) = if s.mode.is_read_only() {
            (0o555, 0o444)
        } else {
            (0o755, 0o644)
        };
        let mut inodes = BTreeMap::from([(
            1,
            pinode(
                1,
                1,
                "/".into(),
                ProjectedInodeKind::Directory,
                0,
                dm,
                vec![],
            ),
        )]);
        let (mut de, mut next) = (BTreeMap::new(), 2u64);
        for e in &s.entries {
            let segs = contracts::unified_view::normalize_relative_path(&e.logical_path)?;
            let mut parent = 1u64;
            for seg in &segs[..segs.len() - 1] {
                parent = *de.entry((parent, seg.clone())).or_insert_with(|| {
                    let id = next;
                    next += 1;
                    inodes.insert(
                        id,
                        pinode(
                            id,
                            parent,
                            seg.clone(),
                            ProjectedInodeKind::Directory,
                            0,
                            dm,
                            vec![],
                        ),
                    );
                    id
                });
            }
            let (fname, fid) = (segs.last().unwrap().clone(), next);
            next += 1;
            de.insert((parent, fname.clone()), fid);
            inodes.insert(
                fid,
                pinode(
                    fid,
                    parent,
                    fname,
                    ProjectedInodeKind::File,
                    e.size_bytes,
                    fm,
                    e.chunks.clone(),
                ),
            );
        }
        let pref = ProjectionRef {
            projection_id: s.projection_id.clone(),
            export_path: s.export_path.clone(),
            source: s.source.clone(),
            mode: s.mode.clone(),
            rbac: s.rbac.clone(),
            file_count: s.entries.len() as u64,
            dir_count: 1,
            total_bytes: 0,
            copied_bytes: 0,
            created_at_ms: 1,
        };
        self.0
            .lock()
            .unwrap()
            .projs
            .insert(s.projection_id.clone(), (pref.clone(), inodes, de, next));
        Ok(pref)
    }
    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projs
            .get(id)
            .ok_or(Error::NotFound)?
            .0
            .clone())
    }
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(vec![])
    }
    fn delete_projection(&self, _: &DeleteProjectionReq) -> Result<()> {
        Ok(())
    }
    fn getattr(&self, id: &ProjectionId, i: u64, p: &str, r: &[String]) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, _, _) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        inodes.get(&i).cloned().ok_or(Error::NotFound)
    }
    fn lookup(
        &self,
        id: &ProjectionId,
        parent: u64,
        n: &str,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, de, _) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        let cid = *de.get(&(parent, n.into())).ok_or(Error::NotFound)?;
        inodes.get(&cid).cloned().ok_or(Error::NotFound)
    }
    fn readdir(
        &self,
        id: &ProjectionId,
        dir: u64,
        p: &str,
        r: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, de, _) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        let mut out: Vec<_> = de
            .iter()
            .filter(|((d, _), _)| *d == dir)
            .filter_map(|(_, c)| inodes.get(c).cloned())
            .collect();
        if g.reverse {
            out.reverse();
        }
        Ok(out)
    }
    fn readdir_page(
        &self,
        id: &ProjectionId,
        dir: u64,
        after: Option<&str>,
        limit: usize,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedDirPage> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, de, _) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        let directory = inodes.get(&dir).cloned().ok_or(Error::NotFound)?;
        if directory.kind != ProjectedInodeKind::Directory {
            return Err(FilesError::NotDirectory.into());
        }
        let mut children = de
            .iter()
            .filter(|((d, name), _)| *d == dir && after.is_none_or(|a| name.as_str() > a));
        let entries = children
            .by_ref()
            .take(limit)
            .map(|(_, child)| inodes.get(child).cloned().ok_or(Error::NotFound))
            .collect::<Result<Vec<_>>>()?;
        Ok(ProjectedDirPage {
            directory,
            entries,
            eof: children.next().is_none(),
        })
    }
    fn read_range(
        &self,
        id: &ProjectionId,
        i: u64,
        off: u64,
        len: u64,
        a: ProjectionActor<'_>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes, _, _) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(a.principal, a.roles, false)?;
        let n = inodes.get(&i).ok_or(Error::NotFound)?.clone();
        let want = len.min(n.size_bytes.saturating_sub(off));
        let (end, mut cur) = (off + want, off);
        for sp in &n.spans {
            if sp.logical_offset + sp.length <= cur {
                continue;
            }
            if sp.logical_offset >= end {
                break;
            }
            let (s, e) = (
                cur.max(sp.logical_offset),
                end.min(sp.logical_offset + sp.length),
            );
            let (so, sl) = ((s - sp.logical_offset) as usize, (e - s) as usize);
            g.reads.push((sp.logical_offset, so as u64, sl as u64));
            let c = g.chunks.get(&sp.chunk_id).ok_or(Error::NotFound)?;
            out.write_all(&c[so..so + sl])?;
            cur = e;
        }
        Ok(want)
    }
    fn write_overlay(
        &self,
        id: &ProjectionId,
        i: u64,
        off: u64,
        data: &[u8],
        a: ProjectionActor<'_>,
    ) -> Result<u64> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes, _, _) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(a.principal, a.roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let n = inodes.get(&i).ok_or(Error::NotFound)?;
        let mut buf = vec![0u8; n.size_bytes.max(off + data.len() as u64) as usize];
        for s in &n.spans {
            if let Some(c) = g.chunks.get(&s.chunk_id) {
                buf[s.logical_offset as usize..s.logical_offset as usize + s.length as usize]
                    .copy_from_slice(&c[..s.length as usize]);
            }
        }
        buf[off as usize..off as usize + data.len()].copy_from_slice(data);
        let h = *blake3::hash(&buf).as_bytes();
        let rec = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128 + 1000),
            content_hash: ChunkId(h),
            logical_bytes: buf.len() as u64,
        };
        g.chunks.insert(h, buf);
        let n = g.projs.get_mut(id).unwrap().1.get_mut(&i).unwrap();
        (n.size_bytes, n.spans) = (
            rec.logical_bytes,
            vec![ProjectedChunkSpan::from_receipt(0, rec.logical_bytes, &rec)],
        );
        Ok(data.len() as u64)
    }
    fn create_overlay_file(
        &self,
        id: &ProjectionId,
        parent: u64,
        name: &str,
        mode: u32,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes, de, next) = g.projs.get_mut(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let fid = *next;
        *next += 1;
        let n = pinode(
            fid,
            parent,
            name.into(),
            ProjectedInodeKind::File,
            0,
            mode,
            vec![],
        );
        de.insert((parent, name.into()), fid);
        inodes.insert(fid, n.clone());
        Ok(n)
    }
    fn mkdir_overlay(
        &self,
        _: &ProjectionId,
        _: u64,
        _: &str,
        _: u32,
        _: &str,
        _: &[String],
    ) -> Result<ProjectedInode> {
        Err(Error::Unauthorized)
    }
    fn unlink_overlay(
        &self,
        id: &ProjectionId,
        parent: u64,
        name: &str,
        p: &str,
        r: &[String],
    ) -> Result<()> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes, de, _) = g.projs.get_mut(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, true)?;
        let cid = de.remove(&(parent, name.into())).ok_or(Error::NotFound)?;
        inodes.remove(&cid);
        Ok(())
    }
    fn rename_overlay(
        &self,
        id: &ProjectionId,
        sp: u64,
        sn: &str,
        tp: u64,
        tn: &str,
        a: ProjectionActor<'_>,
    ) -> Result<()> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes, de, _) = g.projs.get_mut(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(a.principal, a.roles, true)?;
        let cid = de.remove(&(sp, sn.into())).ok_or(Error::NotFound)?;
        de.insert((tp, tn.into()), cid);
        if let Some(n) = inodes.get_mut(&cid) {
            (n.parent_inode, n.name) = (tp, tn.into());
        }
        Ok(())
    }
}

fn make_proj(
    port: &MemPort,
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
    let port = Arc::new(MemPort::default());
    let (c0, c1): (Vec<u8>, Vec<u8>) = (
        (0..4096).map(|i| (i % 251) as u8).collect(),
        (0..4096).map(|i| ((i + 77) % 251) as u8).collect(),
    );
    let (r0, r1) = (port.put(&c0), port.put(&c1));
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
    let rec = port.put(&vec![0xAAu8; 4096]);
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
    port.0.lock().unwrap().reverse = true;
    let rec = port.put(b"x");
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
