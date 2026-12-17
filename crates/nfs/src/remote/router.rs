//! Multi-share [`MountRouter`] backed remotely by `Directory` and `FilesPort`.
//!
//! Every lookup here resolves the share, dataset or export behind a client
//! filehandle, so directory and factory errors are classified with
//! [`NfsError::for_handle`]: a vanished share or dataset is `NFS4ERR_STALE`.

use super::RemoteExport;
use crate::{
    filesystem::{
        FileSystem,
        routing::{
            Access, DIRECTORY_PAGE_MAX, EXPORT_ROOT, InodeAddress, MountRouter, RoutedFileSystem,
        },
    },
    wire::{DELAY, INVAL, NOENT, NfsError, ROFS, Result, SERVERFAULT, STALE},
};
use arc_swap::ArcSwap;
use contracts::files::{DirEntry, DirPage, FileAttributes, FileKind, FileTime};
use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    files::FilesPort,
    routing::ShardId,
};
use model::DatasetId;
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

const VIRTUAL_COOKIE: u64 = 1 << 63;
const MAX_CACHED_EXPORTS: usize = 256;

/// Factory creating or selecting a [`FilesPort`] for a catalog share's [`DatasetId`].
pub type RemoteFilesFactory = dyn Fn(DatasetId) -> model::Result<Arc<dyn FilesPort>> + Send + Sync;

/// Multi-share `MountRouter` backed remotely by `Directory` (`/v1/catalog`) and `FilesPort` (`/v1/files*`).
pub struct RemoteMountRouter {
    export_id: [u8; 16],
    directory: Arc<dyn Directory>,
    root_export: Option<Arc<RemoteExport>>,
    open_files: Arc<RemoteFilesFactory>,
    exports: ArcSwap<BTreeMap<u64, Arc<RemoteExport>>>,
    exports_write: Mutex<()>,
}

/// Routed multi-share NFSv4 `FileSystem` over remote `Directory` + `FilesPort` RPCs.
pub type RemoteExports = RoutedFileSystem<RemoteMountRouter>;

impl RemoteExports {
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
        self.router()
            .root_readdir_inner(after, limit, plus, Some(name))
    }
}

impl RemoteMountRouter {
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
    ) -> model::Result<RemoteExports> {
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
        Ok(RoutedFileSystem::from_router(Self {
            export_id: effective_id,
            directory,
            root_export,
            open_files,
            exports: ArcSwap::from_pointee(BTreeMap::new()),
            exports_write: Mutex::new(()),
        }))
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
            page = self.with_owner(ShardId(0), Access::Observe, |owner, _lease| {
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
}

impl MountRouter for RemoteMountRouter {
    type Lease = Box<dyn Send + Sync>;

    fn export_id(&self) -> [u8; 16] {
        self.export_id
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

    fn root_readdir(&self, after: u64, limit: usize) -> Result<DirPage> {
        self.root_readdir_inner(after, limit, false, None)
    }

    fn root_readdir_plus(&self, after: u64, limit: usize) -> Result<DirPage> {
        self.root_readdir_inner(after, limit, true, None)
    }

    fn with_owner<T>(
        &self,
        shard: ShardId,
        access: Access,
        run: impl FnOnce(&dyn FileSystem, Self::Lease) -> Result<T>,
    ) -> Result<T> {
        if shard.0 == 0 {
            let Some(root) = &self.root_export else {
                return Err(NfsError(match access {
                    Access::Observe => NOENT,
                    Access::Modify => ROFS,
                }));
            };
            let lease: Self::Lease = match self.directory.enter(root.dataset()) {
                Ok(lease) => lease,
                Err(model::Error::NotFound) => Box::new(()),
                Err(err) => return Err(NfsError::for_handle(err)),
            };
            return run(root.as_ref(), lease);
        }
        let share = self.share_by_slot(shard.0)?;
        if access == Access::Modify && share.read_only {
            return Err(NfsError(ROFS));
        }
        let lease = self
            .directory
            .enter(DatasetId(share.dataset))
            .map_err(NfsError::for_handle)?;
        let export = self.export_for_dataset(DatasetId(share.dataset))?;
        run(export.as_ref(), lease)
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
}

#[cfg(test)]
mod tests {
    use super::super::tests::MemFilesPort;
    use super::*;
    use std::{
        sync::{
            Barrier,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
    };

    fn test_router(open_files: Arc<RemoteFilesFactory>) -> RemoteMountRouter {
        RemoteMountRouter {
            export_id: [1; 16],
            directory: Arc::new(contracts::test_support::MemCatalog::read_only(vec![])),
            root_export: None,
            open_files,
            exports: ArcSwap::from_pointee(BTreeMap::new()),
            exports_write: Mutex::new(()),
        }
    }

    #[test]
    fn dataset_factory_errors_use_the_handle_context() {
        let router = test_router(Arc::new(|ds| {
            Err(match ds.0 {
                1 => model::Error::NotFound,
                2 => model::Error::Unauthorized,
                3 => contracts::files::FilesError::NoSpace.into(),
                _ => model::Error::conflict("catalog revision moved"),
            })
        }));
        for (dataset, status) in [
            (1, STALE),
            (2, crate::wire::ACCESS),
            (3, crate::wire::NOSPC),
            (4, DELAY),
        ] {
            assert_eq!(
                router.export_for_dataset(DatasetId(dataset)).err(),
                Some(NfsError(status))
            );
        }
    }

    #[test]
    fn concurrent_double_miss_wait_free_lookups_and_eviction() {
        const THREADS: usize = 8;
        let (barrier, calls) = (
            Arc::new(Barrier::new(THREADS)),
            Arc::new(AtomicUsize::new(0)),
        );
        let (b2, c2) = (barrier.clone(), calls.clone());
        let router = Arc::new(test_router(Arc::new(move |ds| {
            c2.fetch_add(1, Ordering::Relaxed);
            b2.wait();
            Ok(Arc::new(MemFilesPort::new(ds.0, ds.0 as u8)))
        })));
        let exports: Vec<_> = (0..THREADS)
            .map(|_| {
                let r = router.clone();
                thread::spawn(move || r.export_for_dataset(DatasetId(7)).unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        assert_eq!(
            (calls.load(Ordering::Relaxed), router.exports.load().len()),
            (THREADS, 1)
        );
        assert!(exports.iter().all(|e| Arc::ptr_eq(&exports[0], e)));
        assert!(Arc::ptr_eq(
            &exports[0],
            &router.export_for_dataset(DatasetId(7)).unwrap()
        ));
        assert_eq!(calls.load(Ordering::Relaxed), THREADS);

        // Wait-free concurrent lookups + eviction at MAX_CACHED_EXPORTS.
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = calls.clone();
        let router = Arc::new(test_router(Arc::new(move |ds| {
            c2.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(MemFilesPort::new(ds.0, ds.0 as u8)))
        })));
        for id in 1..=(MAX_CACHED_EXPORTS as u64) {
            assert_eq!(
                router.export_for_dataset(DatasetId(id)).unwrap().dataset(),
                DatasetId(id)
            );
        }
        assert_eq!(
            (router.exports.load().len(), calls.load(Ordering::Relaxed)),
            (MAX_CACHED_EXPORTS, MAX_CACHED_EXPORTS)
        );

        let (start, stop) = (Arc::new(Barrier::new(5)), Arc::new(AtomicBool::new(false)));
        let readers: Vec<_> = (0..4u64)
            .map(|t| {
                let (r, st, sp) = (router.clone(), start.clone(), stop.clone());
                thread::spawn(move || {
                    st.wait();
                    let mut i = t;
                    while !sp.load(Ordering::Relaxed) {
                        let id = (i % (MAX_CACHED_EXPORTS as u64)) + 1;
                        assert_eq!(
                            r.export_for_dataset(DatasetId(id)).unwrap().dataset(),
                            DatasetId(id)
                        );
                        assert!(r.exports.load().len() <= MAX_CACHED_EXPORTS);
                        i += 1;
                    }
                })
            })
            .collect();
        start.wait();
        let ov_id = (MAX_CACHED_EXPORTS as u64) + 1;
        assert_eq!(
            router
                .export_for_dataset(DatasetId(ov_id))
                .unwrap()
                .dataset(),
            DatasetId(ov_id)
        );
        stop.store(true, Ordering::Relaxed);
        for h in readers {
            h.join().unwrap();
        }
        assert!(
            router.exports.load().len() <= MAX_CACHED_EXPORTS
                && router.exports.load().contains_key(&ov_id)
        );
    }
}
