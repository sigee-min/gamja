//! Shared in-memory [`ProjectionPort`] test fixture for filesystem adapter and NFS projection tests.

use crate::{
    files::{FilesError, ROOT_INODE},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedDirPage, ProjectedInode, ProjectedInodeKind, ProjectedSourceObject,
        ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort, ProjectionRbacScope,
        ProjectionRef, ProjectionSource, normalize_relative_path,
    },
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use parking_lot::Mutex;
use std::{collections::BTreeMap, io::Write};

struct StoredProjection {
    pref: ProjectionRef,
    inodes: BTreeMap<u64, ProjectedInode>,
    dentries: BTreeMap<(u64, String), u64>,
    next_inode: u64,
}

#[derive(Default)]
struct Backing {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    projs: BTreeMap<ProjectionId, StoredProjection>,
    reads: Vec<(u64, u64, u64)>,
    reverse_readdir: bool,
}

/// Reusable in-memory [`ProjectionPort`] supporting multi-level paths, chunked reads, RBAC,
/// COW overlay mutations, and cursor/readdir pagination.
#[derive(Default)]
pub struct MemProjection(Mutex<Backing>);

impl MemProjection {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put_chunk(&self, data: &[u8]) -> PreparedReceipt {
        let mut g = self.0.lock();
        let hash = *blake3::hash(data).as_bytes();
        g.chunks.insert(hash, data.to_vec());
        PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128),
            content_hash: ChunkId(hash),
            logical_bytes: data.len() as u64,
        }
    }

    pub fn reads(&self) -> Vec<(u64, u64, u64)> {
        self.0.lock().reads.clone()
    }

    pub fn set_reverse_readdir(&self, reverse: bool) {
        self.0.lock().reverse_readdir = reverse;
    }

    /// Seed a COW projection owned by `owner` with an optional `/doc.txt` file containing `body`.
    pub fn seed_cow(&self, id: &str, owner: &str, doc_body: Option<&[u8]>) -> Result<ProjectionId> {
        let pid = ProjectionId::parse(id)?;
        let entries = match doc_body {
            Some(body) => {
                let rec = self.put_chunk(body);
                vec![ProjectedSourceObject {
                    logical_path: "doc.txt".into(),
                    size_bytes: body.len() as u64,
                    chunks: vec![ProjectedChunkSpan::from_receipt(0, body.len() as u64, &rec)],
                }]
            }
            None => Vec::new(),
        };
        self.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: pid.clone(),
            export_path: format!("/proj/{id}"),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: String::new(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: crate::BranchId::parse("dev")?,
            },
            rbac: ProjectionRbacScope {
                owner_principal: owner.into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries,
        }))?;
        Ok(pid)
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
    let full_path = if inode == ROOT_INODE {
        "/".into()
    } else {
        format!("/{name}")
    };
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

impl ProjectionPort for MemProjection {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        let s = &req.spec;
        let (dm, fm) = if s.mode.is_read_only() {
            (0o555, 0o444)
        } else {
            (0o755, 0o644)
        };
        let mut inodes = BTreeMap::from([(
            ROOT_INODE,
            pinode(
                ROOT_INODE,
                ROOT_INODE,
                "/".into(),
                ProjectedInodeKind::Directory,
                0,
                dm,
                Vec::new(),
            ),
        )]);
        let (mut dentries, mut next_inode, mut dir_count) = (BTreeMap::new(), ROOT_INODE + 1, 1u64);
        for e in &s.entries {
            let segs = normalize_relative_path(&e.logical_path)?;
            let mut parent = ROOT_INODE;
            for seg in &segs[..segs.len() - 1] {
                parent = *dentries.entry((parent, seg.clone())).or_insert_with(|| {
                    let id = next_inode;
                    next_inode += 1;
                    dir_count += 1;
                    inodes.insert(
                        id,
                        pinode(
                            id,
                            parent,
                            seg.clone(),
                            ProjectedInodeKind::Directory,
                            0,
                            dm,
                            Vec::new(),
                        ),
                    );
                    id
                });
            }
            let fname = segs
                .last()
                .cloned()
                .ok_or(Error::InvalidArgument("path".into()))?;
            let fid = next_inode;
            next_inode += 1;
            dentries.insert((parent, fname.clone()), fid);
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
            dir_count,
            total_bytes: s.entries.iter().map(|e| e.size_bytes).sum(),
            copied_bytes: 0,
            created_at_ms: 1,
        };
        self.0.lock().projs.insert(
            s.projection_id.clone(),
            StoredProjection {
                pref: pref.clone(),
                inodes,
                dentries,
                next_inode,
            },
        );
        Ok(pref)
    }

    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        Ok(self
            .0
            .lock()
            .projs
            .get(id)
            .ok_or(Error::NotFound)?
            .pref
            .clone())
    }

    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self
            .0
            .lock()
            .projs
            .values()
            .map(|p| p.pref.clone())
            .collect())
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        self.0.lock().projs.remove(&req.projection_id);
        Ok(())
    }

    fn getattr(&self, id: &ProjectionId, i: u64, p: &str, r: &[String]) -> Result<ProjectedInode> {
        let g = self.0.lock();
        let st = g.projs.get(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(p, r, false)?;
        st.inodes.get(&i).cloned().ok_or(Error::NotFound)
    }

    fn lookup(
        &self,
        id: &ProjectionId,
        parent: u64,
        name: &str,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let g = self.0.lock();
        let st = g.projs.get(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(p, r, false)?;
        let cid = *st
            .dentries
            .get(&(parent, name.into()))
            .ok_or(Error::NotFound)?;
        st.inodes.get(&cid).cloned().ok_or(Error::NotFound)
    }

    fn readdir(
        &self,
        id: &ProjectionId,
        dir: u64,
        p: &str,
        r: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let g = self.0.lock();
        let st = g.projs.get(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(p, r, false)?;
        let mut out: Vec<_> = st
            .dentries
            .iter()
            .filter(|((d, _), _)| *d == dir)
            .filter_map(|(_, c)| st.inodes.get(c).cloned())
            .collect();
        if g.reverse_readdir {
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
        let g = self.0.lock();
        let st = g.projs.get(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(p, r, false)?;
        let directory = st.inodes.get(&dir).cloned().ok_or(Error::NotFound)?;
        if directory.kind != ProjectedInodeKind::Directory {
            return Err(FilesError::NotDirectory.into());
        }
        let mut children = st
            .dentries
            .iter()
            .filter(|((d, name), _)| *d == dir && after.is_none_or(|a| name.as_str() > a));
        let entries = children
            .by_ref()
            .take(limit)
            .map(|(_, child)| st.inodes.get(child).cloned().ok_or(Error::NotFound))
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
        inode: u64,
        off: u64,
        len: u64,
        actor: ProjectionActor<'_>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let mut g = self.0.lock();
        let st = g.projs.get(id).ok_or(Error::NotFound)?;
        st.pref
            .rbac
            .authorize(actor.principal, actor.roles, false)?;
        let node = st.inodes.get(&inode).ok_or(Error::NotFound)?.clone();
        let want = len.min(node.size_bytes.saturating_sub(off));
        let (end, mut cur) = (off + want, off);
        for sp in &node.spans {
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
            let chunk = g.chunks.get(&sp.chunk_id).ok_or(Error::NotFound)?;
            out.write_all(&chunk[so..so + sl])?;
            cur = e;
        }
        Ok(want)
    }

    fn write_overlay(
        &self,
        id: &ProjectionId,
        inode: u64,
        off: u64,
        data: &[u8],
        actor: ProjectionActor<'_>,
    ) -> Result<u64> {
        let mut g = self.0.lock();
        let (size, spans) = {
            let st = g.projs.get(id).ok_or(Error::NotFound)?;
            st.pref.rbac.authorize(actor.principal, actor.roles, true)?;
            if st.pref.mode.is_read_only() {
                return Err(Error::Unauthorized);
            }
            let node = st.inodes.get(&inode).ok_or(Error::NotFound)?;
            (node.size_bytes, node.spans.clone())
        };
        let mut buf = vec![0u8; size.max(off + data.len() as u64) as usize];
        for s in &spans {
            if let Some(chunk) = g.chunks.get(&s.chunk_id) {
                let start = s.logical_offset as usize;
                let len = s.length as usize;
                buf[start..start + len].copy_from_slice(&chunk[..len]);
            }
        }
        buf[off as usize..off as usize + data.len()].copy_from_slice(data);
        let hash = *blake3::hash(&buf).as_bytes();
        let rec = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128 + 1000),
            content_hash: ChunkId(hash),
            logical_bytes: buf.len() as u64,
        };
        g.chunks.insert(hash, buf);
        let node = g
            .projs
            .get_mut(id)
            .ok_or(Error::NotFound)?
            .inodes
            .get_mut(&inode)
            .ok_or(Error::NotFound)?;
        node.size_bytes = rec.logical_bytes;
        node.spans = vec![ProjectedChunkSpan::from_receipt(0, rec.logical_bytes, &rec)];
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
        let mut g = self.0.lock();
        let st = g.projs.get_mut(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(p, r, true)?;
        if st.pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let fid = st.next_inode;
        st.next_inode += 1;
        let node = pinode(
            fid,
            parent,
            name.into(),
            ProjectedInodeKind::File,
            0,
            mode,
            Vec::new(),
        );
        st.dentries.insert((parent, name.into()), fid);
        st.inodes.insert(fid, node.clone());
        Ok(node)
    }

    fn mkdir_overlay(
        &self,
        id: &ProjectionId,
        parent: u64,
        name: &str,
        mode: u32,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let mut g = self.0.lock();
        let st = g.projs.get_mut(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(p, r, true)?;
        if st.pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let did = st.next_inode;
        st.next_inode += 1;
        let node = pinode(
            did,
            parent,
            name.into(),
            ProjectedInodeKind::Directory,
            0,
            mode,
            Vec::new(),
        );
        st.dentries.insert((parent, name.into()), did);
        st.inodes.insert(did, node.clone());
        Ok(node)
    }

    fn unlink_overlay(
        &self,
        id: &ProjectionId,
        parent: u64,
        name: &str,
        p: &str,
        r: &[String],
    ) -> Result<()> {
        let mut g = self.0.lock();
        let st = g.projs.get_mut(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(p, r, true)?;
        if st.pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let cid = st
            .dentries
            .remove(&(parent, name.into()))
            .ok_or(Error::NotFound)?;
        st.inodes.remove(&cid);
        Ok(())
    }

    fn rename_overlay(
        &self,
        id: &ProjectionId,
        sp: u64,
        sn: &str,
        tp: u64,
        tn: &str,
        actor: ProjectionActor<'_>,
    ) -> Result<()> {
        let mut g = self.0.lock();
        let st = g.projs.get_mut(id).ok_or(Error::NotFound)?;
        st.pref.rbac.authorize(actor.principal, actor.roles, true)?;
        if st.pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let cid = st
            .dentries
            .remove(&(sp, sn.into()))
            .ok_or(Error::NotFound)?;
        st.dentries.insert((tp, tn.into()), cid);
        if let Some(node) = st.inodes.get_mut(&cid) {
            node.parent_inode = tp;
            node.name = tn.into();
        }
        Ok(())
    }
}
