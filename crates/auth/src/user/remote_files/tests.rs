use super::*;
use contracts::{
    FileProperty,
    containers::{Container, Create, Kind as ContainerKind},
    files::{
        DirEntry, DirPage, FileAttributes, FileTime, FilesExportInfo, FilesHandlePort,
        FilesNamespaceReadPort, FilesNamespaceWritePort, FilesPropertyPort, FilesReadIoPort,
        FilesResult, FilesTreePort, FilesWriteIoPort, NameDirPage, PropertyChange, TreeEditRequest,
        WriteGroupError, WriteOp,
    },
};
use parking_lot::RwLock;
use std::{io::Cursor, sync::atomic::AtomicUsize, time::Duration};

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}

// Pause one backend response after its snapshot has been taken.
#[derive(Default)]
struct PauseOnce(parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>);

impl PauseOnce {
    fn arm(&self) -> std::sync::mpsc::Sender<()> {
        let (tx, rx) = std::sync::mpsc::channel();
        *self.0.lock() = Some(rx);
        tx
    }

    fn checkpoint(&self) {
        let pause = self.0.lock().take();
        if let Some(rx) = pause {
            rx.recv_timeout(Duration::from_secs(10))
                .expect("backend response released");
        }
    }
}

fn wait_for(mut ready: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !ready() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "callers failed to rendezvous"
        );
        std::thread::yield_now();
    }
}

struct CountingCatalog {
    pause: PauseOnce,
    shares: RwLock<Vec<Container>>,
    conflicts: RwLock<Vec<u64>>,
    fail_containers: RwLock<Option<&'static str>>,
    calls: AtomicUsize,
}

impl CountingCatalog {
    fn new(s: Vec<Container>) -> Self {
        Self {
            pause: PauseOnce::default(),
            shares: RwLock::new(s),
            conflicts: RwLock::new(vec![]),
            fail_containers: RwLock::new(None),
            calls: 0.into(),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl CatalogDirectory for CountingCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if let Some(msg) = *self.fail_containers.read() {
            return Err(Error::backend_message(msg));
        }
        let shares = if kind == ContainerKind::Share {
            self.shares.read().clone()
        } else {
            vec![]
        };
        self.pause.checkpoint();
        Ok(shares)
    }

    fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if self.conflicts.read().contains(&ds.0) {
            return Err(Error::Conflict("closing".into()));
        }
        if !self.shares.read().iter().any(|c| c.dataset == ds.0) {
            return Err(Error::NotFound);
        }
        Ok(Box::new(()))
    }

    stubs! {
        fn create(Create) -> Result<Container> = Err(Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> Result<()> = Err(Error::Unauthorized);
    }
}

struct CountingFiles {
    pause: PauseOnce,
    fail: AtomicBool,
    dataset: u64,
    root: u64,
    exports: AtomicUsize,
    mkdirs: AtomicUsize,
    uploads: AtomicUsize,
    getattrs: AtomicUsize,
    name_pages: AtomicUsize,
    listing: RwLock<FilesResult<NameDirPage>>,
}

impl CountingFiles {
    fn new(dataset: u64, root: u64) -> Arc<Self> {
        Arc::new(Self {
            dataset,
            root,
            pause: PauseOnce::default(),
            fail: false.into(),
            exports: 0.into(),
            mkdirs: 0.into(),
            uploads: 0.into(),
            getattrs: 0.into(),
            name_pages: 0.into(),
            listing: RwLock::new(Ok(NameDirPage {
                directory: dir_attrs(root),
                entries: vec![],
                eof: true,
            })),
        })
    }
}

fn dir_attrs(inode: u64) -> FileAttributes {
    let t = FileTime::default();
    FileAttributes {
        inode,
        generation: 1,
        kind: FileKind::Directory,
        size: 0,
        mode: 0o755,
        uid: 0,
        gid: 0,
        nlink: 2,
        change: 1,
        atime: t,
        mtime: t,
        ctime: t,
        exclusive_verifier: None,
    }
}

impl FilesNamespaceReadPort for CountingFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.exports.fetch_add(1, Ordering::AcqRel);
        self.pause.checkpoint();
        if self.fail.swap(false, Ordering::AcqRel) {
            return Err(FilesError::io("transient"));
        }
        Ok(FilesExportInfo {
            export_id: [1; 16],
            root: self.root,
            dataset: self.dataset,
            write_batch_limit: None,
        })
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.getattrs.fetch_add(1, Ordering::AcqRel);
        (inode == self.root)
            .then(|| dir_attrs(inode))
            .ok_or(FilesError::NotFound)
    }

    fn readdir_names(
        &self,
        directory: u64,
        after: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
        self.name_pages.fetch_add(1, Ordering::AcqRel);
        if directory != self.root {
            return Err(FilesError::NotFound);
        }
        let listing = self.listing.read();
        let listing = listing.as_ref().map_err(Clone::clone)?;
        let mut entries = listing
            .entries
            .iter()
            .filter(|e| after.is_none_or(|a| e.name.as_str() > a));
        let page = entries
            .by_ref()
            .take(limit.clamp(1, contracts::files::MAX_DIR_PAGE_LIMIT))
            .cloned()
            .collect();
        Ok(NameDirPage {
            directory: listing.directory.clone(),
            entries: page,
            eof: entries.next().is_none(),
        })
    }
    stubs! {
        fn lookup(u64, &str) -> FilesResult<u64> = Err(FilesError::NotFound);
        fn parent(u64) -> FilesResult<u64> = Err(FilesError::NotFound);
        fn readdir(u64, u64, usize) -> FilesResult<DirPage> = Ok(DirPage { entries: vec![], eof: true });
        fn readlink(u64) -> FilesResult<String> = Err(FilesError::NotFound);
    }
}

impl FilesNamespaceWritePort for CountingFiles {
    fn create(
        &self,
        _: u64,
        _: &str,
        _: FileKind,
        _: &FileSetAttributes,
        _: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.mkdirs.fetch_add(1, Ordering::AcqRel);
        Ok(self.root + 1)
    }
    stubs! {
        fn remove(u64, &str) -> FilesResult<()> = Err(FilesError::NotFound);
        fn remove_checked(u64, &str, EntryCondition) -> FilesResult<()> = Err(FilesError::NotFound);
        fn rename(u64, &str, u64, &str) -> FilesResult<()> = Err(FilesError::NotFound);
        fn rename_checked(u64, &str, u64, &str, EntryCondition, EntryCondition) -> FilesResult<()> = Err(FilesError::NotFound);
        fn setattr(u64, &FileSetAttributes) -> FilesResult<()> = Ok(());
        fn link(u64, u64, &str) -> FilesResult<()> = Err(FilesError::NotFound);
    }
}

impl FilesHandlePort for CountingFiles {
    stubs! {
        fn open(u64) -> FilesResult<()> = Ok(());
        fn close(u64) -> FilesResult<()> = Ok(());
    }
}

impl FilesReadIoPort for CountingFiles {
    stubs! {
        fn read(u64, u64, &mut [u8]) -> FilesResult<usize> = Ok(0);
        fn read_version(u64, u64, u64, u64, &mut [u8]) -> FilesResult<usize> = Ok(0);
    }
}

impl FilesWriteIoPort for CountingFiles {
    fn replace_file(
        &self,
        _: u64,
        _: &str,
        _: EntryCondition,
        _: &[u8],
        _: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        let mut buf = Vec::new();
        input
            .read_to_end(&mut buf)
            .map_err(|e| FilesError::io(e.to_string()))?;
        self.uploads.fetch_add(1, Ordering::AcqRel);
        let t = FileTime::default();
        Ok(FileAttributes {
            inode: self.root + 2,
            generation: 1,
            kind: FileKind::File,
            size: buf.len() as u64,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            change: 1,
            atime: t,
            mtime: t,
            ctime: t,
            exclusive_verifier: None,
        })
    }
    stubs! {
        fn commit(u64, u64, u32) -> FilesResult<()> = Ok(());
        fn write(u64, u64, &[u8]) -> FilesResult<usize> = Ok(0);
        fn write_checked(u64, u64, u64, u64, &[u8]) -> FilesResult<usize> = Ok(0);
        fn write_group(&[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> = Ok(vec![]);
    }
}

impl FilesPropertyPort for CountingFiles {
    stubs! {
        fn properties_get(u64) -> FilesResult<Vec<FileProperty>> = Ok(vec![]);
        fn properties_patch(u64, &str, EntryCondition, &[PropertyChange]) -> FilesResult<FileAttributes> = Err(FilesError::NotFound);
        fn metadata_for_version(u64, u64, u64) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> = Err(FilesError::NotFound);
    }
}

impl FilesTreePort for CountingFiles {
    stubs! {
        fn tree_epoch() -> FilesResult<u64> = Ok(1);
        fn tree_edit(&TreeEditRequest, &AtomicBool) -> FilesResult<FileAttributes> = Err(FilesError::NotFound);
    }
}

fn share(name: &str, dataset: u64, slot: u32) -> Container {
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
fn name_listing_uses_one_page_rpc_with_snapshot_version_and_no_getattrs() {
    let cat = Arc::new(CountingCatalog::new(vec![share("docs", 30, 1)]));
    let files = CountingFiles::new(30, 100);
    let factory = files.clone();
    let storage = RemoteFilesStorage::new(
        cat.clone(),
        Arc::new(move |_| factory.clone()),
        "localhost".into(),
        2049,
        false,
    );
    storage.bind("docs").unwrap(); // Warm share binding; count only listing RPCs.

    let mut directory = dir_attrs(100);
    directory.change = 77;
    let entries = (0..133u64)
        .map(|i| {
            let attrs = FileAttributes {
                kind: FileKind::File,
                size: (i + 1) * 10,
                generation: 9,
                change: i + 2,
                ..dir_attrs(101 + i)
            };
            DirEntry {
                cookie: i + 1,
                name: format!("file-{i:03}"),
                inode: attrs.inode,
                attrs: Some(attrs),
            }
        })
        .collect::<Vec<_>>();
    *files.listing.write() = Ok(NameDirPage {
        directory: directory.clone(),
        entries: entries.clone(),
        eof: true,
    });

    // A backend that cannot getattr any child must still serve the entire bounded listing.
    // Requesting more than the wire cap returns only the bounded first page.
    let first = storage.list("docs", "", None, 200).unwrap();
    assert_eq!(first.version, format_version(&directory));
    assert_eq!(first.entries.len(), contracts::files::MAX_DIR_PAGE_LIMIT);
    assert_eq!(first.next_cursor.as_deref(), Some("file-127"));
    for (node, entry) in first.entries.iter().zip(&entries) {
        let attrs = entry.attrs.as_ref().unwrap();
        assert_eq!(node.name, entry.name);
        assert_eq!(node.size, attrs.size);
        assert_eq!(node.version, format_version(attrs));
    }
    assert_eq!(files.name_pages.load(Ordering::Acquire), 1);
    assert_eq!(files.getattrs.load(Ordering::Acquire), 0);

    let second = storage
        .list("docs", "", first.next_cursor.as_deref(), 5)
        .unwrap();
    assert_eq!(second.version, first.version);
    assert_eq!(second.entries.len(), 5);
    assert_eq!(second.entries.first().unwrap().name, "file-128");
    assert_eq!(second.next_cursor, None);
    let empty = storage.list("docs", "", Some("file-132"), 5).unwrap();
    assert_eq!(empty.version, first.version);
    assert!(empty.entries.is_empty() && empty.next_cursor.is_none());
    assert_eq!(files.name_pages.load(Ordering::Acquire), 3);
    assert_eq!(files.getattrs.load(Ordering::Acquire), 0);

    // A later snapshot carries a different directory version; never synthesize it from getattr.
    directory.change += 1;
    *files.listing.write() = Ok(NameDirPage {
        directory: directory.clone(),
        entries: vec![],
        eof: true,
    });
    assert_eq!(
        storage.list("docs", "", None, 1).unwrap().version,
        format_version(&directory)
    );

    // Missing attrs or owner errors fail closed without a per-entry retry or partial page.
    let mut missing = entries[0].clone();
    missing.attrs = None;
    *files.listing.write() = Ok(NameDirPage {
        directory,
        entries: vec![missing],
        eof: true,
    });
    assert!(matches!(
        storage.list("docs", "", None, 1),
        Err(Error::Io(_))
    ));
    *files.listing.write() = Err(FilesError::Access);
    assert!(matches!(
        storage.list("docs", "", None, 1),
        Err(Error::Unauthorized)
    ));
    *files.listing.write() = Err(FilesError::Stale);
    assert!(matches!(
        storage.list("docs", "", None, 1),
        Err(Error::Conflict(_))
    ));
    assert_eq!(files.name_pages.load(Ordering::Acquire), 7);
    assert_eq!(files.getattrs.load(Ordering::Acquire), 0);
    assert_eq!(files.exports.load(Ordering::Acquire), 1);

    // Failed catalog admission never reaches the file listing.
    cat.conflicts.write().push(30);
    assert!(matches!(
        storage.list("docs", "", None, 1),
        Err(Error::Conflict(_))
    ));
    assert_eq!(files.name_pages.load(Ordering::Acquire), 7);
}

#[derive(Default)]
struct CountingPolicy {
    materializations: AtomicUsize,
}

impl RemoteFilesPolicy for CountingPolicy {
    fn is_share_read_only(&self, share: &Container) -> bool {
        self.materializations.fetch_add(1, Ordering::AcqRel);
        share.read_only
    }
}

#[test]
fn point_share_materializes_only_target_on_cold_and_warm_catalog() {
    let mut containers: Vec<_> = (0..512)
        .map(|slot| share(&format!("s{slot}"), u64::from(slot) + 1, slot))
        .collect();
    containers[511].read_only = true;
    let cat = Arc::new(CountingCatalog::new(containers));
    let st = RemoteFilesStorage::with_policy(
        cat.clone(),
        Arc::new(|_| panic!("share metadata must not open the file port")),
        "localhost".into(),
        2049,
        CountingPolicy::default(),
    );
    for expected_count in [1, 2] {
        let metadata = st.share("share-s511").unwrap();
        assert_eq!(metadata.id, "share-s511");
        assert_eq!(metadata.name, "s511");
        assert_eq!(metadata.host, "localhost");
        assert_eq!(metadata.port, 2049);
        assert_eq!(metadata.export_path, "/s511");
        assert!(metadata.read_only);
        assert_eq!(
            st.policy().materializations.load(Ordering::Acquire),
            expected_count
        );
        assert_eq!(cat.calls(), 1);
    }
    // Matching a display name would change WebDAV's advertised-ID boundary.
    assert!(matches!(st.share("s511"), Err(Error::NotFound)));
    assert!(matches!(st.share("missing"), Err(Error::NotFound)));
    assert_eq!(st.policy().materializations.load(Ordering::Acquire), 2);
    let root = st.share("share-s0").unwrap();
    assert_eq!(root.export_path, "/");
    assert!(!root.read_only);
    assert_eq!(st.policy().materializations.load(Ordering::Acquire), 3);
    assert_eq!(cat.calls(), 1);
}

#[test]
fn cold_point_lookups_join_one_catalog_flight() {
    let cat = Arc::new(CountingCatalog::new(vec![
        share("root", 1, 0),
        share("docs", 2, 1),
    ]));
    let st = RemoteFilesStorage::with_policy(
        cat.clone(),
        Arc::new(|_| panic!("share metadata must not open the file port")),
        "localhost".into(),
        2049,
        CountingPolicy::default(),
    );
    let release = cat.pause.arm();
    std::thread::scope(|scope| {
        let leader = scope.spawn(|| st.share("share-root"));
        wait_for(|| cat.pause.0.lock().is_none());
        let follower = scope.spawn(|| st.share("share-docs"));
        wait_for(|| st.shares_cache.callers() == 2);
        assert_eq!(st.policy().materializations.load(Ordering::Acquire), 0);
        release.send(()).unwrap();
        assert_eq!(leader.join().unwrap().unwrap().name, "root");
        assert_eq!(follower.join().unwrap().unwrap().name, "docs");
    });
    assert_eq!(cat.calls(), 1);
    assert_eq!(st.policy().materializations.load(Ordering::Acquire), 2);
}

#[test]
fn share_and_export_info_caches_ttl_invalidation_and_retry() {
    let cat = Arc::new(CountingCatalog::new(vec![
        share("root", 10, 0),
        share("docs", 30, 1),
    ]));
    let (f10, f30, f31, f32) = (
        CountingFiles::new(10, 1),
        CountingFiles::new(30, 100),
        CountingFiles::new(31, 200),
        CountingFiles::new(32, 300),
    );
    let (c10, c30, c31, c32) = (f10.clone(), f30.clone(), f31.clone(), f32.clone());
    let st = RemoteFilesStorage::new(
        cat.clone(),
        Arc::new(move |ds| match ds.0 {
            10 => c10.clone(),
            30 => c30.clone(),
            31 => c31.clone(),
            _ => c32.clone(),
        }),
        "localhost".into(),
        2049,
        false,
    );
    assert_eq!(st.shares().unwrap().len(), 2);
    let _b = st.bind("docs").unwrap();
    assert!(
        st.stat("docs", "").unwrap().kind == "directory"
            && st.list("docs", "", None, 64).unwrap().entries.is_empty()
    );
    assert_eq!((cat.calls(), f30.exports.load(Ordering::Acquire)), (1, 1));

    st.invalidate_cache();
    assert_eq!(
        (
            st.stat("docs", "").unwrap().kind.as_str(),
            cat.calls(),
            f30.exports.load(Ordering::Acquire)
        ),
        ("directory", 2, 1)
    );
    st.set_cache_ttl(Duration::ZERO);
    assert_eq!(st.shares().unwrap().len(), 2);
    st.set_cache_ttl(SHARE_CACHE_TTL);
    assert_eq!(
        (
            st.stat("docs", "").unwrap().kind.as_str(),
            cat.calls(),
            f30.exports.load(Ordering::Acquire)
        ),
        ("directory", 3, 1)
    );

    cat.shares.write().push(share("media", 31, 2));
    assert_eq!(
        (
            st.stat("media", "").unwrap().kind.as_str(),
            cat.calls(),
            f31.exports.load(Ordering::Acquire)
        ),
        ("directory", 4, 1)
    );
    cat.shares.write()[1] = share("docs", 32, 1);
    assert_eq!(
        (
            st.stat("docs", "").unwrap().kind.as_str(),
            cat.calls(),
            f32.exports.load(Ordering::Acquire)
        ),
        ("directory", 5, 1)
    );

    assert!(matches!(st.mkdir("root", "docs"), Err(Error::Conflict(_))) && cat.calls() == 6);
    cat.shares.write().retain(|c| c.name != "media");
    st.mkdir("root", "media").unwrap();
    assert_eq!((f10.mkdirs.load(Ordering::Acquire), cat.calls()), (1, 7));

    cat.conflicts.write().push(32);
    cat.shares.write().retain(|c| c.name != "docs");
    assert!(matches!(st.stat("docs", ""), Err(Error::NotFound)) && cat.calls() == 8);
}

#[test]
fn policy_enforces_read_only_max_file_bytes_and_conditional_overwrite() {
    let cat = Arc::new(CountingCatalog::new(vec![share("docs", 30, 1)]));
    let f30 = CountingFiles::new(30, 100);
    let c30 = f30.clone();

    let ro = RemoteFilesStorage::new(
        cat.clone(),
        Arc::new(move |_| c30.clone()),
        "localhost".into(),
        2049,
        true,
    );
    assert!(ro.shares().unwrap()[0].read_only);
    assert!(ro.share("share-docs").unwrap().read_only);
    assert!(matches!(ro.mkdir("docs", "sub"), Err(Error::Unauthorized)));

    let c30_b = f30.clone();
    let bounded = RemoteFilesStorage::with_policy(
        cat,
        Arc::new(move |_| c30_b.clone()),
        "localhost".into(),
        2049,
        DefaultFilesPolicy {
            max_file_bytes: Some(5),
            allow_conditional_overwrite: false,
            ..Default::default()
        },
    );
    let ok = bounded
        .upload("docs", "ok.txt", &mut Cursor::new(b"hello".to_vec()))
        .unwrap();
    assert_eq!(ok.size, 5);
    let err = bounded
        .upload("docs", "too-big.txt", &mut Cursor::new(b"hello!".to_vec()))
        .unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)));

    let cancel = AtomicBool::new(false);
    let cond_copy = bounded
        .copy_conditional("docs", "ok.txt", "1:1:1", "dst.txt", Some("2:1:1"), &cancel)
        .unwrap_err();
    assert!(matches!(cond_copy, Error::InvalidArgument(_)));
    let cond_move =
        bounded.move_conditional("docs", "ok.txt", "1:1:1", "dst.txt", Some("2:1:1"), &cancel);
    assert!(matches!(cond_move, Err(Error::InvalidArgument(_))));
}

#[test]
fn share_cold_readers_join_their_generation_even_with_zero_ttl() {
    let cat = CountingCatalog::new(vec![share("old", 1, 0)]);
    let cache = ContainerListCache::new(ContainerKind::Share, Duration::ZERO);
    let release = cat.pause.arm();
    std::thread::scope(|scope| {
        let read = || cache.get_or_load(&cat).unwrap();
        let leader = scope.spawn(read);
        // Wait until the old snapshot is held by the paused backend.
        wait_for(|| cat.pause.0.lock().is_none());
        let follower = scope.spawn(read);
        wait_for(|| cache.callers() == 2);
        cache.invalidate();
        *cat.shares.write() = vec![share("new", 2, 0)];
        cache.set_ttl(SHARE_CACHE_TTL);
        assert_eq!(read().0[0].dataset, 2);
        release.send(()).unwrap();
        for handle in [leader, follower] {
            let (items, hit) = handle.join().unwrap();
            assert_eq!((items[0].dataset, hit), (1, false));
        }
        let (items, hit) = read();
        assert_eq!((items[0].dataset, hit, cat.calls()), (2, true, 2));
    });
}

#[test]
fn export_readers_join_per_dataset_and_removal_detaches_old_generation() {
    let cache = ExportInfoCache::new();
    let old = CountingFiles::new(1, 10);
    let old_port: Arc<dyn FilesPort> = old.clone();
    let new: Arc<dyn FilesPort> = CountingFiles::new(1, 20);
    let other: Arc<dyn FilesPort> = CountingFiles::new(2, 30);
    let key = DatasetId(1);
    let release = old.pause.arm();
    std::thread::scope(|scope| {
        let read = || cache.get_or_load(key, &old_port).unwrap().root;
        let leader = scope.spawn(read);
        wait_for(|| old.pause.0.lock().is_none());
        let follower = scope.spawn(read);
        wait_for(|| cache.callers(key) == 2);
        assert_eq!(cache.get_or_load(DatasetId(2), &other).unwrap().root, 30);
        cache.remove(key);
        assert_eq!(cache.get_or_load(key, &new).unwrap().root, 20);
        release.send(()).unwrap();
        for handle in [leader, follower] {
            assert_eq!(handle.join().unwrap(), 10);
        }
        assert_eq!(read(), 20);
        assert_eq!(old.exports.load(Ordering::Acquire), 1);
    });
}

#[test]
fn transient_export_failure_reaches_all_waiters_and_next_lookup_retries() {
    let cache = ExportInfoCache::new();
    let files = CountingFiles::new(1, 10);
    let port: Arc<dyn FilesPort> = files.clone();
    let key = DatasetId(1);
    files.fail.store(true, Ordering::Release);
    let release = files.pause.arm();
    std::thread::scope(|scope| {
        let read = || cache.get_or_load(key, &port);
        let leader = scope.spawn(read);
        wait_for(|| files.pause.0.lock().is_none());
        let follower = scope.spawn(read);
        wait_for(|| cache.callers(key) == 2);
        release.send(()).unwrap();
        for handle in [leader, follower] {
            assert!(handle.join().unwrap().is_err());
        }
        assert_eq!(read().unwrap().root, 10);
        assert_eq!(files.exports.load(Ordering::Acquire), 2);
    });
}

#[test]
fn removed_export_stays_cold_after_detached_response() {
    let cache = ExportInfoCache::new();
    let key = DatasetId(1);
    let files = CountingFiles::new(1, 10);
    let port: Arc<dyn FilesPort> = files.clone();
    let release = files.pause.arm();
    std::thread::scope(|scope| {
        let read = || cache.get_or_load(key, &port).unwrap();
        let pending = scope.spawn(read);
        wait_for(|| files.pause.0.lock().is_none());
        cache.remove(key);
        release.send(()).unwrap();
        pending.join().unwrap();
        read();
        assert_eq!(files.exports.load(Ordering::Acquire), 2);
    });
}

#[test]
fn shares_propagates_catalog_failures_distinct_from_empty_catalog() {
    let cat = Arc::new(CountingCatalog::new(vec![]));
    let f10 = CountingFiles::new(10, 1);
    let st = RemoteFilesStorage::new(
        cat.clone(),
        Arc::new(move |_| f10.clone()),
        "localhost".into(),
        2049,
        false,
    );

    assert!(st.shares().unwrap().is_empty());
    assert!(matches!(st.share("missing"), Err(Error::NotFound)));
    assert!(matches!(st.bind("missing"), Err(Error::NotFound)));

    st.invalidate_cache();
    *cat.fail_containers.write() = Some("catalog unavailable");
    assert!(matches!(st.shares(), Err(Error::Backend(_))));
    assert!(matches!(st.share("missing"), Err(Error::Backend(_))));
    assert!(matches!(st.bind("missing"), Err(Error::Backend(_))));

    *cat.fail_containers.write() = None;
    cat.shares.write().push(share("docs", 10, 1));
    assert_eq!(st.share("share-docs").unwrap().name, "docs");
    assert_eq!(st.shares().unwrap().len(), 1);
}
