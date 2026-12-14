use super::{shares::RemoteFileShareStorage, unmeasured_space};
use contracts::{
    containers::{Container, Directory as ContainerDirectory, Kind as ContainerKind},
    files::{FileKind, FilesPort},
    usage::{MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage},
};
use model::{DatasetId, Result, exec::global_fanout_pool};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
};

/// Collect bounded logical usage telemetry across POSIX/NFS/WebDAV file shares.
/// Hardlinked inodes within the same share are deduplicated; unmeasurable shares remain `None`.
pub fn collect_share_usage(
    storage: &RemoteFileShareStorage,
    filter: Option<&[String]>,
    max_items_per_share: usize,
    max_dirs_per_share: usize,
) -> Result<(Vec<StorageSpaceUsage>, bool)> {
    let mut containers = storage.catalog().containers(ContainerKind::Share)?;
    if let Some(allowed) = filter {
        containers.retain(|c| allowed.iter().any(|a| a == &c.id || a == &c.name));
    }
    let mut list_truncated = false;
    if containers.len() > MAX_USAGE_SPACES {
        containers.truncate(MAX_USAGE_SPACES);
        list_truncated = true;
    }
    let catalog = Arc::clone(storage.catalog());
    let targets: Vec<(Container, Arc<dyn FilesPort>)> = containers
        .into_iter()
        .map(|c| {
            let files = storage.open_files(DatasetId(c.dataset));
            (c, files)
        })
        .collect();
    let spaces = global_fanout_pool().map(targets, move |(c, files)| {
        measure_share_container(
            catalog.as_ref(),
            files.as_ref(),
            &c,
            max_items_per_share,
            max_dirs_per_share,
        )
    })?;
    Ok((spaces, list_truncated))
}

fn measure_share_container(
    catalog: &dyn ContainerDirectory,
    files: &dyn FilesPort,
    container: &Container,
    max_items: usize,
    max_dirs: usize,
) -> StorageSpaceUsage {
    let dataset = DatasetId(container.dataset);
    let Ok(_lease) = catalog.enter(dataset) else {
        return unmeasured_space(StorageSpaceKind::Share, container);
    };
    let Ok(info) = files.export_info() else {
        return unmeasured_space(StorageSpaceKind::Share, container);
    };

    let mut queue = VecDeque::new();
    queue.push_back(info.root);
    let mut visited_dirs = BTreeSet::new();
    visited_dirs.insert(info.root);
    let mut seen_inodes = BTreeSet::new();
    let mut dirs_scanned = 0usize;
    let mut items_scanned = 0usize;
    let mut logical_bytes = 0u64;
    let mut item_count = 0u64;
    let mut latest_ms: Option<u64> = None;
    let mut truncated = false;

    while let Some(dir_inode) = queue.pop_front() {
        if dirs_scanned >= max_dirs {
            truncated = true;
            break;
        }
        dirs_scanned += 1;
        let mut cookie = 0u64;
        loop {
            let Ok(page) = files.readdir(dir_inode, cookie, 64) else {
                if dirs_scanned == 1 && items_scanned == 0 {
                    return unmeasured_space(StorageSpaceKind::Share, container);
                }
                truncated = true;
                break;
            };
            for (idx, entry) in page.entries.iter().enumerate() {
                cookie = entry.cookie;
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                items_scanned += 1;
                match files.getattr(entry.inode) {
                    Ok(attrs) => match attrs.kind {
                        FileKind::Directory => {
                            if visited_dirs.insert(attrs.inode) {
                                if dirs_scanned + queue.len() < max_dirs {
                                    queue.push_back(attrs.inode);
                                } else {
                                    truncated = true;
                                }
                            }
                        }
                        FileKind::File | FileKind::Symlink => {
                            if seen_inodes.insert(attrs.inode) {
                                logical_bytes = logical_bytes.saturating_add(attrs.size);
                                item_count = item_count.saturating_add(1);
                                if attrs.mtime.seconds > 0 {
                                    let ms = (attrs.mtime.seconds as u64).saturating_mul(1000);
                                    latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                                }
                            }
                        }
                    },
                    Err(_) => {
                        truncated = true;
                    }
                }
                if items_scanned >= max_items {
                    truncated |= idx + 1 < page.entries.len() || !page.eof || !queue.is_empty();
                    return StorageSpaceUsage {
                        kind: StorageSpaceKind::Share,
                        id: container.id.clone(),
                        name: container.name.clone(),
                        dataset: Some(container.dataset),
                        logical_bytes: Some(logical_bytes),
                        stored_bytes: None,
                        item_count: Some(item_count),
                        truncated,
                        read_only: container.read_only,
                        owner: None,
                        updated_at_ms: latest_ms,
                    };
                }
            }
            if page.eof || page.entries.is_empty() {
                break;
            }
        }
    }

    StorageSpaceUsage {
        kind: StorageSpaceKind::Share,
        id: container.id.clone(),
        name: container.name.clone(),
        dataset: Some(container.dataset),
        logical_bytes: Some(logical_bytes),
        stored_bytes: None,
        item_count: Some(item_count),
        truncated,
        read_only: container.read_only,
        owner: None,
        updated_at_ms: latest_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::super::shares::FilesPortFactory;
    use super::*;
    use contracts::{
        containers::Create,
        files::{
            DirEntry, DirPage, EntryCondition, FileAttributes, FileSetAttributes, FilesError,
            FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort,
            FilesPropertyPort, FilesReadIoPort, FilesResult, FilesTreePort, FilesWriteIoPort,
            NameDirPage, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
        },
    };
    use model::Error;
    use parking_lot::{Condvar, Mutex};
    use std::{
        collections::BTreeMap,
        io::Read,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    struct ShareBarrier {
        count: Mutex<usize>,
        cv: Condvar,
        target: usize,
    }

    impl ShareBarrier {
        fn new(target: usize) -> Arc<Self> {
            Arc::new(Self {
                count: Mutex::new(0),
                cv: Condvar::new(),
                target,
            })
        }

        fn arrive_and_wait(&self) {
            let mut guard = self.count.lock();
            *guard += 1;
            self.cv.notify_all();
            while *guard < self.target {
                let res = self.cv.wait_for(&mut guard, Duration::from_secs(5));
                assert!(
                    !res.timed_out(),
                    "expected {} parallel share workers, got {}",
                    self.target,
                    *guard
                );
            }
        }
    }

    struct StubCatalog {
        shares: Vec<Container>,
        fail_enter: BTreeSet<u64>,
    }

    impl ContainerDirectory for StubCatalog {
        fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
            Ok(match kind {
                ContainerKind::Share => self.shares.clone(),
                ContainerKind::Bucket => Vec::new(),
            })
        }
        fn create(&self, _: Create) -> Result<Container> {
            Err(Error::Unauthorized)
        }
        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
            Err(Error::Unauthorized)
        }
        fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
            if self.fail_enter.contains(&ds.0) {
                return Err(Error::ResourceExhausted("offline".into()));
            }
            Ok(Box::new(()))
        }
    }

    struct StubFiles {
        dataset: u64,
        fail_export: bool,
        barrier: Option<Arc<ShareBarrier>>,
        attrs: BTreeMap<u64, FileAttributes>,
        entries: Vec<DirEntry>,
    }

    fn mk_attrs(inode: u64, kind: &str, size: u64) -> FileAttributes {
        serde_json::from_str(&format!(
            r#"{{"inode":{inode},"generation":1,"kind":"{kind}","size":{size},"mode":420,"uid":0,"gid":0,"nlink":1,"change":1,"atime":{{"seconds":0,"nanos":0}},"mtime":{{"seconds":100,"nanos":0}},"ctime":{{"seconds":0,"nanos":0}},"exclusive_verifier":null}}"#
        ))
        .unwrap()
    }

    impl FilesNamespaceReadPort for StubFiles {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            if let Some(b) = &self.barrier {
                b.arrive_and_wait();
            }
            if self.fail_export {
                return Err(FilesError::io("export offline"));
            }
            Ok(FilesExportInfo {
                export_id: [1; 16],
                root: 1,
                dataset: self.dataset,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            self.attrs.get(&inode).cloned().ok_or(FilesError::NotFound)
        }
        fn readdir(&self, dir: u64, after: u64, lim: usize) -> FilesResult<DirPage> {
            if dir != 1 {
                return Ok(DirPage {
                    entries: vec![],
                    eof: true,
                });
            }
            let entries: Vec<_> = self
                .entries
                .iter()
                .filter(|e| e.cookie > after)
                .take(lim)
                .cloned()
                .collect();
            Ok(DirPage { entries, eof: true })
        }
        fn readdir_names(
            &self,
            directory: u64,
            _: Option<&str>,
            _: usize,
        ) -> FilesResult<NameDirPage> {
            Ok(NameDirPage {
                directory: self
                    .attrs
                    .get(&directory)
                    .cloned()
                    .ok_or(FilesError::NotFound)?,
                entries: vec![],
                eof: true,
            })
        }
        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn parent(&self, _: u64) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
    }

    impl FilesNamespaceWritePort for StubFiles {
        fn create(
            &self,
            _: u64,
            _: &str,
            _: FileKind,
            _: &FileSetAttributes,
            _: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Err(FilesError::ReadOnly)
        }
        fn remove(&self, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn remove_checked(&self, _: u64, _: &str, _: EntryCondition) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename_checked(
            &self,
            _: u64,
            _: &str,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: EntryCondition,
        ) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn setattr(&self, _: u64, _: &FileSetAttributes) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn link(&self, _: u64, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
    }

    impl FilesHandlePort for StubFiles {
        fn open(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesReadIoPort for StubFiles {
        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Err(FilesError::NotFound)
        }
        fn read_version(&self, _: u64, _: u64, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Err(FilesError::NotFound)
        }
    }

    impl FilesWriteIoPort for StubFiles {
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn write(&self, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn write_checked(&self, _: u64, _: u64, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn replace_file(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[u8],
            _: Option<&[contracts::FileProperty]>,
            _: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Err(WriteGroupError::Failed {
                error: FilesError::ReadOnly,
            })
        }
    }

    impl FilesPropertyPort for StubFiles {
        fn properties_get(&self, _: u64) -> FilesResult<Vec<contracts::FileProperty>> {
            Ok(vec![])
        }
        fn properties_patch(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn metadata_for_version(
            &self,
            _: u64,
            _: u64,
            _: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Err(FilesError::NotFound)
        }
    }

    impl FilesTreePort for StubFiles {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(1)
        }
        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
    }

    fn share_ctr(name: &str, dataset: u64, slot: u32) -> Container {
        Container {
            kind: ContainerKind::Share,
            name: name.into(),
            id: format!("share-{name}"),
            dataset,
            revision: 1,
            slot,
            read_only: false,
            creation_token: None,
        }
    }

    #[test]
    fn collect_usage_parallel_empty_singleton_ordering_and_partial_errors() {
        let empty_cat = Arc::new(StubCatalog {
            shares: vec![],
            fail_enter: BTreeSet::new(),
        });
        let noop_factory: Arc<FilesPortFactory> = Arc::new(|ds| {
            Arc::new(StubFiles {
                dataset: ds.0,
                fail_export: true,
                barrier: None,
                attrs: BTreeMap::new(),
                entries: vec![],
            })
        });
        let empty_storage = crate::user_storage::new_file_share_storage(
            empty_cat,
            Arc::clone(&noop_factory),
            "127.0.0.1".into(),
            2049,
        );
        let (spaces, trunc) = collect_share_usage(&empty_storage, None, 64, 16).unwrap();
        assert!(spaces.is_empty() && !trunc);

        let barrier = ShareBarrier::new(2);
        let calls = Arc::new(AtomicUsize::new(0));
        let shares = vec![
            share_ctr("first", 10, 0),
            share_ctr("down-enter", 11, 1),
            share_ctr("down-export", 12, 2),
            share_ctr("last", 13, 3),
        ];
        let cat = Arc::new(StubCatalog {
            shares,
            fail_enter: BTreeSet::from([11]),
        });
        let b_clone = Arc::clone(&barrier);
        let c_clone = Arc::clone(&calls);
        let factory: Arc<FilesPortFactory> = Arc::new(move |ds| {
            c_clone.fetch_add(1, Ordering::AcqRel);
            match ds.0 {
                10 => Arc::new(StubFiles {
                    dataset: 10,
                    fail_export: false,
                    barrier: Some(Arc::clone(&b_clone)),
                    attrs: BTreeMap::from([
                        (1, mk_attrs(1, "directory", 0)),
                        (2, mk_attrs(2, "file", 100)),
                    ]),
                    entries: vec![DirEntry {
                        cookie: 1,
                        name: "a.bin".into(),
                        inode: 2,
                        attrs: None,
                    }],
                }),
                12 => Arc::new(StubFiles {
                    dataset: 12,
                    fail_export: true,
                    barrier: None,
                    attrs: BTreeMap::new(),
                    entries: vec![],
                }),
                13 => Arc::new(StubFiles {
                    dataset: 13,
                    fail_export: false,
                    barrier: Some(Arc::clone(&b_clone)),
                    attrs: BTreeMap::from([
                        (1, mk_attrs(1, "directory", 0)),
                        (3, mk_attrs(3, "file", 250)),
                    ]),
                    entries: vec![DirEntry {
                        cookie: 1,
                        name: "b.bin".into(),
                        inode: 3,
                        attrs: None,
                    }],
                }),
                _ => Arc::new(StubFiles {
                    dataset: ds.0,
                    fail_export: true,
                    barrier: None,
                    attrs: BTreeMap::new(),
                    entries: vec![],
                }),
            }
        });
        let st =
            crate::user_storage::new_file_share_storage(cat, factory, "127.0.0.1".into(), 2049);

        let (single, _) =
            collect_share_usage(&st, Some(&["share-down-export".into()]), 64, 16).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].name, "down-export");
        assert!(single[0].logical_bytes.is_none() && single[0].truncated);

        let (all, trunc_all) = collect_share_usage(&st, None, 64, 16).unwrap();
        assert!(!trunc_all);
        let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["first", "down-enter", "down-export", "last"]);
        assert_eq!(all[0].logical_bytes, Some(100));
        assert_eq!(all[0].item_count, Some(1));
        assert!(!all[0].truncated);
        assert!(all[1].logical_bytes.is_none() && all[1].truncated);
        assert!(all[2].logical_bytes.is_none() && all[2].truncated);
        assert_eq!(all[3].logical_bytes, Some(250));
        assert_eq!(all[3].item_count, Some(1));
        assert!(!all[3].truncated);
        assert!(calls.load(Ordering::Acquire) >= 4);
    }
}
