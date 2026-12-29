//! Multi-share NFSv4 [`FileSystem`] backed remotely by `Directory` and `FilesPort`.
//!
//! Every lookup here resolves the share, dataset or export behind a client
//! filehandle, so directory and factory errors are classified with
//! [`NfsError::for_handle`]: a vanished share or dataset is `NFS4ERR_STALE`.

use super::RemoteExport;
use crate::{
    filesystem::{
        FileSystem, PreparedWriteBatch, WriteGroupResult,
        routing::{
            DIRECTORY_PAGE_MAX, EXPORT_ROOT, InodeAddress, group_error, local_write_group,
            qualify_dir_page,
        },
    },
    wire::{DELAY, INVAL, NOENT, NfsError, ROFS, Result, SERVERFAULT, STALE, XDEV},
};
use arc_swap::ArcSwap;
use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    files::{DirEntry, DirPage, FileAttributes, FileKind, FileSetAttributes, FileTime, FilesPort},
    routing::ShardId,
};
use model::DatasetId;
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

const VIRTUAL_COOKIE: u64 = 1 << 63;
const MAX_CACHED_EXPORTS: usize = 256;

/// Factory creating or selecting a [`FilesPort`] for a catalog share's [`DatasetId`].
pub type RemoteFilesFactory = dyn Fn(DatasetId) -> model::Result<Arc<dyn FilesPort>> + Send + Sync;

/// Routed multi-share NFSv4 `FileSystem` over remote `Directory` (`/v1/catalog`) and `FilesPort` (`/v1/files*`).
pub struct RemoteExports {
    export_id: [u8; 16],
    directory: Arc<dyn Directory>,
    root_export: Option<Arc<RemoteExport>>,
    open_files: Arc<RemoteFilesFactory>,
    exports: ArcSwap<BTreeMap<u64, Arc<RemoteExport>>>,
    exports_write: Mutex<()>,
}

/// Alias preserved for callers constructing [`RemoteExports`] via `RemoteMountRouter::into_routed`.
pub type RemoteMountRouter = RemoteExports;

struct RemotePreparedWrite<'a> {
    prepared: Box<dyn PreparedWriteBatch + 'a>,
    address: InodeAddress,
    _lease: Box<dyn Send + Sync>,
    multiple: bool,
}

impl PreparedWriteBatch for RemotePreparedWrite<'_> {
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> Result<Vec<usize>> {
        let Self {
            prepared,
            address,
            _lease,
            ..
        } = *self;
        prepared.publish(&|attributes| check(&address.attributes(attributes.clone())?))
    }

    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> WriteGroupResult {
        let Self {
            prepared,
            address,
            _lease,
            multiple,
        } = *self;
        prepared
            .publish_group(&|attrs| {
                let route = if multiple {
                    InodeAddress {
                        local: attrs.inode,
                        ..address
                    }
                } else {
                    address
                };
                check(&route.attributes(attrs.clone())?)
            })
            .map_err(|failure| group_error(address.shard, failure))
    }
}

impl RemoteExports {
    /// Construct a [`RemoteExports`] routing NFS shares discovered from `directory`.
    ///
    /// - When `root_files` is `Some`, slot 0 serves that root export alongside virtual share
    ///   mountpoints (matching native `Exports` behavior).
    /// - When `root_files` is `None`, the export root is a virtual read-only `0o555` directory
    ///   listing shares from `directory`.
    pub fn into_routed(
        export_id: [u8; 16],
        directory: Arc<dyn Directory>,
        root_files: Option<Arc<dyn FilesPort>>,
        open_files: Arc<RemoteFilesFactory>,
    ) -> model::Result<Self> {
        let root_export = match root_files {
            Some(port) => {
                let export = RemoteExport::new(port).map_err(|_| {
                    model::Error::Io(std::io::Error::other(
                        "failed to query root FilesPort export_info",
                    ))
                })?;
                Some(Arc::new(export))
            }
            None => None,
        };
        let effective_id = if export_id != [0; 16] {
            export_id
        } else if let Some(root) = &root_export {
            root.export_id()
        } else {
            return Err(model::Error::InvalidArgument(
                "remote NFS mount router requires a nonzero export_id".into(),
            ));
        };
        Ok(Self {
            export_id: effective_id,
            directory,
            root_export,
            open_files,
            exports: ArcSwap::from_pointee(BTreeMap::new()),
            exports_write: Mutex::new(()),
        })
    }

    /// List the backing root for an overlay that owns `name`.
    pub fn readdir_root_excluding(
        &self,
        after: u64,
        limit: usize,
        plus: bool,
        name: &str,
    ) -> Result<DirPage> {
        if limit == 0 || limit > DIRECTORY_PAGE_MAX {
            return Err(NfsError(INVAL));
        }
        self.root_readdir_inner(after, limit, plus, Some(name))
    }

    fn share_by_slot(&self, slot: u32) -> Result<Container> {
        self.directory
            .containers(ContainerKind::Share)
            .map_err(NfsError::for_handle)?
            .into_iter()
            .find(|c| c.slot == slot)
            .ok_or(NfsError(STALE))
    }

    fn export_for_dataset(&self, dataset: DatasetId) -> Result<Arc<RemoteExport>> {
        if let Some(cached) = self.exports.load().get(&dataset.0).cloned() {
            return Ok(cached);
        }
        let port = (self.open_files)(dataset).map_err(NfsError::for_handle)?;
        let export = Arc::new(RemoteExport::new(port)?);
        let _write = self.exports_write.lock();
        let current = self.exports.load_full();
        if let Some(existing) = current.get(&dataset.0) {
            return Ok(existing.clone());
        }
        let mut next = if current.len() >= MAX_CACHED_EXPORTS {
            BTreeMap::new()
        } else {
            (*current).clone()
        };
        next.insert(dataset.0, export.clone());
        self.exports.store(Arc::new(next));
        Ok(export)
    }

    fn with_owner<T>(
        &self,
        shard: ShardId,
        modify: bool,
        run: impl FnOnce(&RemoteExport, Box<dyn Send + Sync>) -> Result<T>,
    ) -> Result<T> {
        if shard.0 == 0 {
            let Some(root) = &self.root_export else {
                return Err(NfsError(if modify { ROFS } else { NOENT }));
            };
            let lease: Box<dyn Send + Sync> = match self.directory.enter(root.dataset()) {
                Ok(lease) => lease,
                Err(model::Error::NotFound) => Box::new(()),
                Err(err) => return Err(NfsError::for_handle(err)),
            };
            return run(root.as_ref(), lease);
        }
        let share = self.share_by_slot(shard.0)?;
        if modify && share.read_only {
            return Err(NfsError(ROFS));
        }
        let lease = self
            .directory
            .enter(DatasetId(share.dataset))
            .map_err(NfsError::for_handle)?;
        let export = self.export_for_dataset(DatasetId(share.dataset))?;
        run(export.as_ref(), lease)
    }

    fn run<T>(
        &self,
        inode: u64,
        modify: bool,
        run: impl FnOnce(&RemoteExport, InodeAddress) -> Result<T>,
    ) -> Result<T> {
        let address = InodeAddress::decode(inode)?;
        self.with_owner(address.shard, modify, |owner, _lease| run(owner, address))
    }

    fn check_create_name(&self, directory: u64, name: &str) -> Result<()> {
        if directory == EXPORT_ROOT {
            let shares = self
                .directory
                .containers(ContainerKind::Share)
                .map_err(NfsError::for_handle)?;
            if shares.iter().any(|c| c.slot != 0 && c.name == name) {
                return Err(NfsError(DELAY));
            }
        }
        Ok(())
    }

    fn root_attributes(&self) -> Result<FileAttributes> {
        let shares = self
            .directory
            .containers(ContainerKind::Share)
            .map_err(NfsError::for_handle)?;
        if let Some(root) = &self.root_export {
            let mut attrs = root.getattr(EXPORT_ROOT)?;
            let max_rev = shares.iter().map(|c| c.revision).max().unwrap_or(0);
            attrs.change = attrs.change.saturating_add(max_rev);
            return Ok(attrs);
        }
        let max_rev = shares.iter().map(|c| c.revision).max().unwrap_or(1);
        Ok(FileAttributes {
            inode: EXPORT_ROOT,
            generation: 1,
            kind: FileKind::Directory,
            size: 0,
            mode: 0o555,
            uid: 0,
            gid: 0,
            nlink: 2u32.saturating_add(u32::try_from(shares.len()).unwrap_or(u32::MAX)),
            change: max_rev,
            atime: FileTime::default(),
            mtime: FileTime::default(),
            ctime: FileTime::default(),
            exclusive_verifier: None,
        })
    }

    fn root_lookup(&self, name: &str) -> Result<Option<u64>> {
        let shares = self
            .directory
            .containers(ContainerKind::Share)
            .map_err(NfsError::for_handle)?;
        for share in shares {
            if share.slot != 0 && share.name == name {
                let export = self.export_for_dataset(DatasetId(share.dataset))?;
                return InodeAddress::encode(ShardId(share.slot), export.root()).map(Some);
            }
        }
        Ok(None)
    }

    fn root_readdir_inner(
        &self,
        after: u64,
        limit: usize,
        plus: bool,
        excluded: Option<&str>,
    ) -> Result<DirPage> {
        let mut page = DirPage {
            entries: Vec::new(),
            eof: true,
        };
        if after < VIRTUAL_COOKIE && self.root_export.is_some() {
            let mut root_after = after;
            page = self.with_owner(ShardId(0), false, |owner, _lease| {
                loop {
                    let mut page = if plus {
                        owner.readdir_plus(EXPORT_ROOT, root_after, limit)?
                    } else {
                        owner.readdir(EXPORT_ROOT, root_after, limit)?
                    };
                    if let Some(name) = excluded {
                        let last_cookie = page.entries.last().map(|entry| entry.cookie);
                        page.entries.retain(|entry| entry.name != name);
                        if !page.eof && page.entries.is_empty() {
                            // Only visible entries give the client a cookie to resume from.
                            root_after = last_cookie
                                .filter(|&cookie| cookie > root_after && cookie < VIRTUAL_COOKIE)
                                .ok_or(NfsError(SERVERFAULT))?;
                            continue;
                        }
                    }
                    return Ok(page);
                }
            })?;
            if !page.eof || page.entries.len() == limit {
                page.eof = false;
                return Ok(page);
            }
        }
        let mut shares = self
            .directory
            .containers(ContainerKind::Share)
            .map_err(NfsError::for_handle)?;
        shares.sort_unstable_by_key(|c| c.slot);
        for share in shares.into_iter().filter(|c| {
            c.slot != 0
                && VIRTUAL_COOKIE + u64::from(c.slot) > after
                && excluded != Some(c.name.as_str())
        }) {
            if page.entries.len() == limit {
                page.eof = false;
                break;
            }
            let export = self.export_for_dataset(DatasetId(share.dataset))?;
            page.entries.push(DirEntry {
                cookie: VIRTUAL_COOKIE + u64::from(share.slot),
                name: share.name,
                inode: InodeAddress::encode(ShardId(share.slot), export.root())?,
                attrs: None,
            });
        }
        Ok(page)
    }

    fn readdir_inner(
        &self,
        directory: u64,
        after: u64,
        limit: usize,
        plus: bool,
    ) -> Result<DirPage> {
        if limit == 0 || limit > DIRECTORY_PAGE_MAX {
            return Err(NfsError(INVAL));
        }
        if directory == EXPORT_ROOT {
            return self.root_readdir_inner(after, limit, plus, None);
        }
        self.run(directory, false, |owner, address| {
            let page = if plus {
                owner.readdir_plus(address.local, after, limit)?
            } else {
                owner.readdir(address.local, after, limit)?
            };
            qualify_dir_page(address.shard, page, limit)
        })
    }
}

impl FileSystem for RemoteExports {
    fn export_id(&self) -> [u8; 16] {
        self.export_id
    }

    fn fsid(&self, inode: u64) -> Result<[u8; 16]> {
        if inode == EXPORT_ROOT {
            return Ok(self.export_id);
        }
        self.run(inode, false, |owner, address| owner.fsid(address.local))
    }

    fn root(&self) -> u64 {
        EXPORT_ROOT
    }

    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        if inode == EXPORT_ROOT {
            return self.root_attributes();
        }
        self.run(inode, false, |owner, address| {
            address.attributes(owner.getattr(address.local)?)
        })
    }

    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        if directory == EXPORT_ROOT {
            if matches!(name, "." | "..") {
                return Ok(EXPORT_ROOT);
            }
            if let Some(inode) = self.root_lookup(name)? {
                return Ok(inode);
            }
        }
        self.run(directory, false, |owner, address| {
            if name == ".." && address.local == owner.root() {
                return Ok(EXPORT_ROOT);
            }
            InodeAddress::encode(address.shard, owner.lookup(address.local, name)?)
        })
    }

    fn parent(&self, inode: u64) -> Result<u64> {
        if inode == EXPORT_ROOT {
            return Ok(EXPORT_ROOT);
        }
        self.run(inode, false, |owner, address| {
            if address.local == owner.root() {
                return Ok(EXPORT_ROOT);
            }
            InodeAddress::encode(address.shard, owner.parent(address.local)?)
        })
    }

    fn readdir(&self, directory: u64, after: u64, limit: usize) -> Result<DirPage> {
        self.readdir_inner(directory, after, limit, false)
    }

    fn readdir_plus(&self, directory: u64, after: u64, limit: usize) -> Result<DirPage> {
        self.readdir_inner(directory, after, limit, true)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        self.run(directory, true, |owner, address| {
            self.check_create_name(directory, name)?;
            InodeAddress::encode(
                address.shard,
                owner.create(address.local, name, kind, attributes, exclusive_verifier)?,
            )
        })
    }

    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        self.run(directory, true, |owner, address| {
            self.check_create_name(directory, name)?;
            owner.remove(address.local, name)
        })
    }

    fn rename(&self, from: u64, source: &str, to: u64, target: &str) -> Result<()> {
        let destination = InodeAddress::decode(to)?;
        if InodeAddress::decode(from)?.shard != destination.shard {
            return Err(NfsError(XDEV));
        }
        self.run(from, true, |owner, address| {
            self.check_create_name(from, source)?;
            self.check_create_name(to, target)?;
            owner.rename(address.local, source, destination.local, target)
        })
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        self.run(inode, false, |owner, address| {
            owner.read(address.local, offset, output)
        })
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.run(inode, true, |owner, address| {
            owner.write(address.local, offset, input)
        })
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.run(inode, true, |owner, address| {
            owner.write_checked(address.local, generation, change, offset, input)
        })
    }

    fn write_batch_limit(&self, inode: u64) -> Option<Result<usize>> {
        self.run(inode, true, |owner, address| {
            owner.write_batch_limit(address.local).transpose()
        })
        .transpose()
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        (|| {
            let address = InodeAddress::decode(inode)?;
            self.with_owner(address.shard, true, |owner, lease| {
                Ok(owner
                    .prepare_write_batch(address.local, writes)
                    .transpose()?
                    .map(|prepared| {
                        Box::new(RemotePreparedWrite {
                            prepared,
                            address,
                            _lease: lease,
                            multiple: false,
                        }) as Box<dyn PreparedWriteBatch + 'a>
                    }))
            })
        })()
        .transpose()
    }

    fn can_group_writes(&self, first: u64, second: u64) -> bool {
        matches!((InodeAddress::decode(first), InodeAddress::decode(second)),
            (Ok(a), Ok(b)) if a.shard == b.shard)
    }

    fn prepare_write_group<'a>(
        &self,
        writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        (|| {
            let mut entries = [(0, 0, &[][..]); 4];
            let Some(entries) = entries.get_mut(..writes.len()) else {
                return Ok(None);
            };
            let Some(address) = local_write_group(writes, entries)? else {
                return Ok(None);
            };
            self.with_owner(address.shard, true, |owner, lease| {
                Ok(owner
                    .prepare_write_group(entries)
                    .transpose()?
                    .map(|prepared| {
                        Box::new(RemotePreparedWrite {
                            prepared,
                            address,
                            _lease: lease,
                            multiple: true,
                        }) as Box<dyn PreparedWriteBatch + 'a>
                    }))
            })
        })()
        .transpose()
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()> {
        self.run(inode, true, |owner, address| {
            owner.setattr(address.local, attributes)
        })
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        self.run(inode, false, |owner, address| {
            owner.commit(address.local, offset, count)
        })
    }

    fn readlink(&self, inode: u64) -> Result<String> {
        self.run(inode, false, |owner, address| owner.readlink(address.local))
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        let destination = InodeAddress::decode(directory)?;
        if InodeAddress::decode(inode)?.shard != destination.shard {
            return Err(NfsError(XDEV));
        }
        self.run(inode, true, |owner, address| {
            self.check_create_name(directory, name)?;
            owner.link(address.local, destination.local, name)
        })
    }

    fn open(&self, inode: u64) -> Result<()> {
        self.run(inode, false, |owner, address| owner.open(address.local))
    }

    fn close(&self, inode: u64) -> Result<()> {
        self.run(inode, false, |owner, address| owner.close(address.local))
    }
}
