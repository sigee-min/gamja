//! Unified NFSv4 [`FileSystem`] routing standard shares and `/proj/<id>` projections.

use super::{
    PROJ_FIRST_SHARD, PROJ_ROOT_COOKIE, PROJ_ROOT_NAME, PROJ_ROOT_SHARD,
    state::{ProjectionExportsState, ProjectionMountContext},
};
use contracts::files::{DirEntry, DirPage, FileAttributes, FileKind, FileSetAttributes};
use contracts::{QuarantineSet, routing::ShardId};
use gateway_kit::security::SecuritySyncTracker;
use model::{Error, Result as ModelResult};
use nfs::{
    FileSystem, PreparedWriteBatch,
    filesystem::routing::{DIRECTORY_PAGE_MAX, EXPORT_ROOT, InodeAddress},
    remote::RemoteExports,
    wire::{EXIST, INVAL, NOENT, NfsError, ROFS, Result as NfsResult, SERVERFAULT, STALE, XDEV},
};
use std::sync::Arc;

/// Unified NFSv4 [`FileSystem`] routing standard shares via [`RemoteExports`] and
/// mounted zero-copy projections under `/proj/<projection_id>`.
pub struct UnifiedExports {
    base: RemoteExports,
    projections: Option<ProjectionExportsState>,
    proj_dir_inode: u64,
}

impl UnifiedExports {
    pub fn new_with_quarantine(
        base: RemoteExports,
        projections: Option<ProjectionMountContext>,
        read_only: bool,
        quarantine: Arc<QuarantineSet>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> ModelResult<Self> {
        let proj_dir_inode = InodeAddress::encode(ShardId(PROJ_ROOT_SHARD), EXPORT_ROOT)
            .map_err(|_| Error::InvalidArgument("invalid projection root inode".into()))?;
        Ok(Self {
            base,
            projections: projections
                .map(|ctx| ProjectionExportsState::new(ctx, read_only, quarantine, sync_tracker)),
            proj_dir_inode,
        })
    }

    fn proj_state(&self) -> NfsResult<&ProjectionExportsState> {
        self.projections.as_ref().ok_or(NfsError(NOENT))
    }

    fn is_projection_mountpoint(&self, directory: u64, name: &str) -> bool {
        directory == EXPORT_ROOT && name == PROJ_ROOT_NAME && self.projections.is_some()
    }

    fn with_projection<T>(
        &self,
        inode: u64,
        modifying: bool,
        run: impl FnOnce(ShardId, u64, &nfs::remote::RemoteExport) -> NfsResult<T>,
    ) -> NfsResult<Option<T>> {
        let addr = InodeAddress::decode(inode)?;
        if addr.shard.0 < PROJ_ROOT_SHARD {
            return Ok(None);
        }
        let state = self.proj_state()?;
        if addr.shard.0 == PROJ_ROOT_SHARD {
            if modifying {
                return Err(NfsError(ROFS));
            }
            return Err(NfsError(INVAL));
        }
        if modifying && state.read_only {
            return Err(NfsError(ROFS));
        }
        let export = state.export_for_shard(addr.shard)?;
        match run(addr.shard, addr.local, &export) {
            Ok(value) => Ok(Some(value)),
            Err(NfsError(NOENT)) => Err(state.classify_missing_handle_error(addr.shard)),
            Err(err) => Err(err),
        }
    }

    fn readdir_projection_root(
        &self,
        after_cookie: u64,
        limit: usize,
        plus: bool,
    ) -> NfsResult<DirPage> {
        if after_cookie >= PROJ_ROOT_COOKIE {
            return Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            });
        }
        let mut page =
            self.base
                .readdir_root_excluding(after_cookie, limit, plus, PROJ_ROOT_NAME)?;
        if page.eof {
            if page.entries.len() < limit {
                page.entries.push(DirEntry {
                    cookie: PROJ_ROOT_COOKIE,
                    name: PROJ_ROOT_NAME.to_owned(),
                    inode: self.proj_dir_inode,
                    attrs: None,
                });
            } else {
                page.eof = false;
            }
        }
        Ok(page)
    }

    fn readdir_inner(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
        plus: bool,
    ) -> NfsResult<DirPage> {
        if limit == 0 || limit > DIRECTORY_PAGE_MAX {
            return Err(NfsError(INVAL));
        }
        if directory == EXPORT_ROOT && self.projections.is_some() {
            return self.readdir_projection_root(after_cookie, limit, plus);
        }
        if directory == self.proj_dir_inode {
            let state = self.proj_state()?;
            let accessible = state.list_accessible()?;
            let mut entries = Vec::new();
            for (id, shard, export) in accessible {
                let cookie = u64::from(shard.0);
                if cookie <= after_cookie {
                    continue;
                }
                if entries.len() == limit {
                    return Ok(DirPage {
                        entries,
                        eof: false,
                    });
                }
                entries.push(DirEntry {
                    cookie,
                    name: id.as_str().to_owned(),
                    inode: InodeAddress::encode(shard, export.root())?,
                    attrs: None,
                });
            }
            return Ok(DirPage { entries, eof: true });
        }
        if let Some(mut page) = self.with_projection(directory, false, |shard, local, e| {
            let mut page = if plus {
                e.readdir_plus(local, after_cookie, limit)?
            } else {
                e.readdir(local, after_cookie, limit)?
            };
            for entry in &mut page.entries {
                let local_inode = entry.inode;
                let qualified = InodeAddress::encode(shard, local_inode)?;
                entry.inode = qualified;
                if let Some(attrs) = entry.attrs.as_mut() {
                    if attrs.inode != local_inode {
                        return Err(NfsError(SERVERFAULT));
                    }
                    attrs.inode = qualified;
                }
            }
            Ok(page)
        })? {
            if page.entries.len() > limit {
                page.entries.truncate(limit);
                page.eof = false;
            }
            return Ok(page);
        }
        if plus {
            self.base.readdir_plus(directory, after_cookie, limit)
        } else {
            self.base.readdir(directory, after_cookie, limit)
        }
    }
}

struct ProjPreparedBatch<'a> {
    inner: Box<dyn PreparedWriteBatch + 'a>,
    shard: ShardId,
}

impl PreparedWriteBatch for ProjPreparedBatch<'_> {
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> NfsResult<()>,
    ) -> NfsResult<Vec<usize>> {
        let shard = self.shard;
        self.inner.publish(&|attrs| {
            let mut qualified = attrs.clone();
            qualified.inode = InodeAddress::encode(shard, attrs.inode)?;
            check(&qualified)
        })
    }
}

impl FileSystem for UnifiedExports {
    fn export_id(&self) -> [u8; 16] {
        self.base.export_id()
    }

    fn fsid(&self, inode: u64) -> NfsResult<[u8; 16]> {
        if inode == self.proj_dir_inode {
            return Ok(self.export_id());
        }
        if let Some(res) = self.with_projection(inode, false, |_, local, e| e.fsid(local))? {
            return Ok(res);
        }
        self.base.fsid(inode)
    }

    fn root(&self) -> u64 {
        self.base.root()
    }

    fn getattr(&self, inode: u64) -> NfsResult<FileAttributes> {
        if inode == EXPORT_ROOT {
            let mut attrs = self.base.getattr(EXPORT_ROOT)?;
            if self.projections.is_some() {
                attrs.nlink = attrs.nlink.saturating_add(1);
            }
            return Ok(attrs);
        }
        if inode == self.proj_dir_inode {
            let state = self.proj_state()?;
            let count = state.list_accessible()?.len();
            return Ok(FileAttributes {
                inode: self.proj_dir_inode,
                generation: 1,
                kind: FileKind::Directory,
                size: 0,
                mode: 0o555,
                uid: 0,
                gid: 0,
                nlink: 2 + count as u32,
                change: (count as u64).max(1),
                atime: contracts::files::FileTime::default(),
                mtime: contracts::files::FileTime::default(),
                ctime: contracts::files::FileTime::default(),
                exclusive_verifier: None,
            });
        }
        if let Some(mut attrs) =
            self.with_projection(inode, false, |_, local, e| e.getattr(local))?
        {
            attrs.inode = inode;
            return Ok(attrs);
        }
        self.base.getattr(inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> NfsResult<u64> {
        if self.is_projection_mountpoint(directory, name) {
            return Ok(self.proj_dir_inode);
        }
        if directory == self.proj_dir_inode {
            let state = self.proj_state()?;
            if name == "." {
                return Ok(self.proj_dir_inode);
            }
            if name == ".." {
                return Ok(EXPORT_ROOT);
            }
            let id =
                contracts::unified_view::ProjectionId::parse(name).map_err(|_| NfsError(NOENT))?;
            let (shard, export) = state.export_for_id(&id)?;
            // Enforce RBAC read permission at mountpoint lookup time.
            match export.getattr(export.root()) {
                Ok(_) => return InodeAddress::encode(shard, export.root()),
                Err(NfsError(NOENT)) => {
                    let _ = state.evict_if_missing(&id)?;
                    return Err(NfsError(NOENT));
                }
                Err(err) => return Err(err),
            }
        }
        let addr = InodeAddress::decode(directory)?;
        if addr.shard.0 >= PROJ_FIRST_SHARD {
            let state = self.proj_state()?;
            let export = state.export_for_shard(addr.shard)?;
            if name == ".." && addr.local == export.root() {
                return Ok(self.proj_dir_inode);
            }
            let child = match export.lookup(addr.local, name) {
                Ok(child) => child,
                Err(NfsError(NOENT)) => {
                    return Err(state.classify_missing_handle_error(addr.shard));
                }
                Err(err) => return Err(err),
            };
            return InodeAddress::encode(addr.shard, child);
        }
        self.base.lookup(directory, name)
    }

    fn parent(&self, inode: u64) -> NfsResult<u64> {
        if inode == self.proj_dir_inode {
            return Ok(EXPORT_ROOT);
        }
        if let Some(res) = self.with_projection(inode, false, |shard, local, e| {
            if local == e.root() {
                Ok(self.proj_dir_inode)
            } else {
                InodeAddress::encode(shard, e.parent(local)?)
            }
        })? {
            return Ok(res);
        }
        self.base.parent(inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> NfsResult<DirPage> {
        self.readdir_inner(directory, after_cookie, limit, false)
    }

    fn readdir_plus(&self, directory: u64, after_cookie: u64, limit: usize) -> NfsResult<DirPage> {
        self.readdir_inner(directory, after_cookie, limit, true)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> NfsResult<u64> {
        if self.is_projection_mountpoint(directory, name) {
            return Err(NfsError(EXIST));
        }
        if directory == self.proj_dir_inode {
            return Err(NfsError(ROFS));
        }
        if let Some(inode) = self.with_projection(directory, true, |shard, local, e| {
            let created = e.create(local, name, kind, attributes, exclusive_verifier)?;
            InodeAddress::encode(shard, created)
        })? {
            return Ok(inode);
        }
        self.base
            .create(directory, name, kind, attributes, exclusive_verifier)
    }

    fn remove(&self, directory: u64, name: &str) -> NfsResult<()> {
        if self.is_projection_mountpoint(directory, name) || directory == self.proj_dir_inode {
            return Err(NfsError(ROFS));
        }
        if let Some(()) =
            self.with_projection(directory, true, |_, local, e| e.remove(local, name))?
        {
            return Ok(());
        }
        self.base.remove(directory, name)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> NfsResult<()> {
        if source_directory == self.proj_dir_inode
            || target_directory == self.proj_dir_inode
            || self.is_projection_mountpoint(source_directory, source)
            || self.is_projection_mountpoint(target_directory, target)
        {
            return Err(NfsError(ROFS));
        }
        let src_addr = InodeAddress::decode(source_directory)?;
        let dst_addr = InodeAddress::decode(target_directory)?;
        if src_addr.shard.0 >= PROJ_FIRST_SHARD || dst_addr.shard.0 >= PROJ_FIRST_SHARD {
            if src_addr.shard != dst_addr.shard {
                return Err(NfsError(XDEV));
            }
            return self
                .with_projection(source_directory, true, |_, local, e| {
                    e.rename(local, source, dst_addr.local, target)
                })?
                .ok_or(NfsError(STALE));
        }
        self.base
            .rename(source_directory, source, target_directory, target)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> NfsResult<usize> {
        if let Some(n) =
            self.with_projection(inode, false, |_, local, e| e.read(local, offset, output))?
        {
            return Ok(n);
        }
        self.base.read(inode, offset, output)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> NfsResult<usize> {
        if let Some(n) =
            self.with_projection(inode, true, |_, local, e| e.write(local, offset, input))?
        {
            return Ok(n);
        }
        self.base.write(inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> NfsResult<usize> {
        if let Some(n) = self.with_projection(inode, true, |_, local, e| {
            e.write_checked(local, generation, change, offset, input)
        })? {
            return Ok(n);
        }
        self.base
            .write_checked(inode, generation, change, offset, input)
    }

    fn write_batch_limit(&self, inode: u64) -> Option<NfsResult<usize>> {
        match InodeAddress::decode(inode) {
            Ok(addr) if addr.shard.0 >= PROJ_FIRST_SHARD => self
                .with_projection(inode, true, |_, local, e| {
                    e.write_batch_limit(local).transpose()
                })
                .transpose()
                .and_then(|res| res.transpose()),
            _ => self.base.write_batch_limit(inode),
        }
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<NfsResult<Box<dyn PreparedWriteBatch + 'a>>> {
        let Ok(addr) = InodeAddress::decode(inode) else {
            return self.base.prepare_write_batch(inode, writes);
        };
        if addr.shard.0 < PROJ_FIRST_SHARD {
            return self.base.prepare_write_batch(inode, writes);
        }
        let Ok(state) = self.proj_state() else {
            return Some(Err(NfsError(STALE)));
        };
        if state.read_only {
            return Some(Err(NfsError(ROFS)));
        }
        let export = match state.export_for_shard(addr.shard) {
            Ok(e) => e,
            Err(err) => return Some(Err(err)),
        };
        export.prepare_write_batch(addr.local, writes).map(|res| {
            res.map(|inner| {
                Box::new(ProjPreparedBatch {
                    inner,
                    shard: addr.shard,
                }) as Box<dyn PreparedWriteBatch + 'a>
            })
            .map_err(|err| match err {
                NfsError(NOENT) => state.classify_missing_handle_error(addr.shard),
                other => other,
            })
        })
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> NfsResult<()> {
        if let Some(()) =
            self.with_projection(inode, true, |_, local, e| e.setattr(local, attributes))?
        {
            return Ok(());
        }
        self.base.setattr(inode, attributes)
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> NfsResult<()> {
        if let Some(()) =
            self.with_projection(inode, true, |_, local, e| e.commit(local, offset, count))?
        {
            return Ok(());
        }
        self.base.commit(inode, offset, count)
    }

    fn readlink(&self, inode: u64) -> NfsResult<String> {
        if let Some(target) = self.with_projection(inode, false, |_, local, e| e.readlink(local))? {
            return Ok(target);
        }
        self.base.readlink(inode)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> NfsResult<()> {
        if self.is_projection_mountpoint(directory, name) {
            return Err(NfsError(EXIST));
        }
        if inode == self.proj_dir_inode || directory == self.proj_dir_inode {
            return Err(NfsError(ROFS));
        }
        let src_addr = InodeAddress::decode(inode)?;
        let dst_addr = InodeAddress::decode(directory)?;
        if src_addr.shard.0 >= PROJ_FIRST_SHARD || dst_addr.shard.0 >= PROJ_FIRST_SHARD {
            if src_addr.shard != dst_addr.shard {
                return Err(NfsError(XDEV));
            }
            return self
                .with_projection(inode, true, |_, local, e| {
                    e.link(local, dst_addr.local, name)
                })?
                .ok_or(NfsError(STALE));
        }
        self.base.link(inode, directory, name)
    }

    fn open(&self, inode: u64) -> NfsResult<()> {
        if let Some(()) = self.with_projection(inode, false, |_, local, e| e.open(local))? {
            return Ok(());
        }
        self.base.open(inode)
    }

    fn close(&self, inode: u64) -> NfsResult<()> {
        if let Some(()) = self.with_projection(inode, false, |_, local, e| e.close(local))? {
            return Ok(());
        }
        self.base.close(inode)
    }
}
