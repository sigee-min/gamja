use super::{
    Catalog as UserCatalog, RemoteBucketStorage,
    share_usage::collect_share_usage,
    shares::{FilesPortFactory, new_file_share_storage},
};
use auth::user::{remote_files::SHARE_CACHE_TTL, storage::Storage};
use contracts::{
    ObjectService,
    containers::{Container, Create, Directory as ContainerDirectory, Kind as CK},
    files::*,
};
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, Result,
};
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

macro_rules! stub_err {
    {$err:expr; $(fn $f:ident($($a:ty),*) -> $r:ty;)*} => { $(fn $f(&self, $(_: $a),*) -> $r { Err($err) })* };
}
macro_rules! ret_stub {
    {$(fn $f:ident($($a:ty),*) -> $r:ty = $v:expr;)*} => { $(fn $f(&self, $(_: $a),*) -> $r { Ok($v) })* };
}

struct StubCatalog {
    buckets: RwLock<Vec<Container>>,
    shares: RwLock<Vec<Container>>,
    fail_containers: RwLock<Option<&'static str>>,
    fail_enter: RwLock<BTreeSet<u64>>,
    conflict_enter: RwLock<BTreeSet<u64>>,
    b_calls: AtomicUsize,
    s_calls: AtomicUsize,
}
impl StubCatalog {
    fn new(b: Vec<Container>, s: Vec<Container>) -> Self {
        Self {
            buckets: RwLock::new(b),
            shares: RwLock::new(s),
            fail_containers: RwLock::new(None),
            fail_enter: Default::default(),
            conflict_enter: Default::default(),
            b_calls: 0.into(),
            s_calls: 0.into(),
        }
    }
    fn calls(&self) -> (usize, usize) {
        (
            self.b_calls.load(Ordering::Acquire),
            self.s_calls.load(Ordering::Acquire),
        )
    }
}
impl ContainerDirectory for StubCatalog {
    fn containers(&self, kind: CK) -> Result<Vec<Container>> {
        if let Some(msg) = *self.fail_containers.read() {
            return Err(Error::backend_message(msg));
        }
        Ok(match kind {
            CK::Bucket => {
                self.b_calls.fetch_add(1, Ordering::AcqRel);
                self.buckets.read().clone()
            }
            CK::Share => {
                self.s_calls.fetch_add(1, Ordering::AcqRel);
                self.shares.read().clone()
            }
        })
    }
    stub_err! { Error::Unauthorized; fn create(Create) -> Result<Container>; fn delete(CK, &str, u64) -> Result<()>; }
    fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if self.fail_enter.read().contains(&ds.0) {
            return Err(Error::ResourceExhausted("busy".into()));
        }
        if self.conflict_enter.read().contains(&ds.0) {
            return Err(Error::Conflict("closing".into()));
        }
        self.buckets
            .read()
            .iter()
            .chain(self.shares.read().iter())
            .any(|c| c.dataset == ds.0)
            .then(|| Box::new(()) as Box<dyn Send + Sync>)
            .ok_or(Error::NotFound)
    }
}

struct StubObjects(BTreeMap<u64, Vec<(String, u64, u64)>>);
impl StubObjects {
    fn info(ds: DatasetId, k: String, sz: u64, mt: u64) -> Result<ObjectInfo> {
        ObjectInfo::from_file(
            ds,
            k,
            FileReference {
                export_id: [1; 16],
                inode: 1,
                generation: 1,
                change: 1,
            },
            sz,
            Some(ChunkId::from_bytes(b"x")),
            vec![],
            Some(mt),
        )
    }
}
impl ObjectService for StubObjects {
    fn head_object(&self, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
        let (k, sz, mt) = self
            .0
            .get(&ds.0)
            .and_then(|v| v.iter().find(|(k, _, _)| k == key))
            .ok_or(Error::NotFound)?;
        Self::info(ds, k.clone(), *sz, *mt)
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Ok(())
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<ObjectPage> {
        let mut objects: Vec<_> = self
            .0
            .get(&ds.0)
            .into_iter()
            .flatten()
            .filter(|(k, _, _)| k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a))
            .take(lim + 1)
            .map(|(k, sz, mt)| Self::info(ds, k.clone(), *sz, *mt).unwrap())
            .collect();
        let next_cursor = (objects.len() > lim)
            .then(|| {
                objects.pop();
                objects.last().map(|o| o.key.clone())
            })
            .flatten();
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
    stub_err! { Error::Unauthorized; fn put_object(DatasetId, &str, &mut dyn Read, ObjectCondition, &[u8]) -> Result<model::PutOutcome>; fn delete_object(DatasetId, &str, ObjectCondition) -> Result<()>; fn rename_object(DatasetId, &str, &str) -> Result<()>; }
}

struct StubFiles {
    dataset: u64,
    fail_export: bool,
    export_calls: AtomicUsize,
    attrs: BTreeMap<u64, FileAttributes>,
    dirs: BTreeMap<u64, Vec<DirEntry>>,
}
fn attrs(inode: u64, kind: &str, size: u64, sec: i64) -> FileAttributes {
    serde_json::from_str(&format!(r#"{{"inode":{inode},"generation":1,"kind":"{kind}","size":{size},"mode":420,"uid":0,"gid":0,"nlink":1,"change":1,"atime":{{"seconds":0,"nanos":0}},"mtime":{{"seconds":{sec},"nanos":0}},"ctime":{{"seconds":0,"nanos":0}},"exclusive_verifier":null}}"#)).unwrap()
}
impl FilesNamespaceReadPort for StubFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.export_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_export {
            return Err(FilesError::io("offline"));
        }
        Ok(FilesExportInfo {
            export_id: [2; 16],
            root: 1,
            dataset: self.dataset,
            write_batch_limit: None,
        })
    }
    fn getattr(&self, ino: u64) -> FilesResult<FileAttributes> {
        self.attrs.get(&ino).cloned().ok_or(FilesError::NotFound)
    }
    fn readdir(&self, dir: u64, after: u64, lim: usize) -> FilesResult<DirPage> {
        let mut entries: Vec<_> = self
            .dirs
            .get(&dir)
            .into_iter()
            .flatten()
            .filter(|e| e.cookie > after)
            .take(lim + 1)
            .cloned()
            .collect();
        let eof = entries.len() <= lim;
        if !eof {
            entries.pop();
        }
        Ok(DirPage { entries, eof })
    }
    fn readdir_names(&self, directory: u64, _: Option<&str>, _: usize) -> FilesResult<NameDirPage> {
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
    stub_err! { FilesError::NotFound; fn lookup(u64, &str) -> FilesResult<u64>; fn parent(u64) -> FilesResult<u64>; fn readlink(u64) -> FilesResult<String>; }
}

impl FilesNamespaceWritePort for StubFiles {
    stub_err! { FilesError::ReadOnly; fn create(u64, &str, FileKind, &FileSetAttributes, Option<[u8; 8]>) -> FilesResult<u64>; fn remove(u64, &str) -> FilesResult<()>; fn remove_checked(u64, &str, EntryCondition) -> FilesResult<()>; fn rename(u64, &str, u64, &str) -> FilesResult<()>; fn rename_checked(u64, &str, u64, &str, EntryCondition, EntryCondition) -> FilesResult<()>; fn setattr(u64, &FileSetAttributes) -> FilesResult<()>; fn link(u64, u64, &str) -> FilesResult<()>; }
}

impl FilesHandlePort for StubFiles {
    ret_stub! {
        fn open(u64) -> FilesResult<()> = (); fn close(u64) -> FilesResult<()> = ();
    }
}

impl FilesReadIoPort for StubFiles {
    stub_err! { FilesError::NotFound; fn read(u64, u64, &mut [u8]) -> FilesResult<usize>; fn read_version(u64, u64, u64, u64, &mut [u8]) -> FilesResult<usize>; }
}

impl FilesWriteIoPort for StubFiles {
    stub_err! { FilesError::ReadOnly; fn commit(u64, u64, u32) -> FilesResult<()>; fn write(u64, u64, &[u8]) -> FilesResult<usize>; fn write_checked(u64, u64, u64, u64, &[u8]) -> FilesResult<usize>; fn replace_file(u64, &str, EntryCondition, &[u8], Option<&[contracts::FileProperty]>, &mut dyn Read) -> FilesResult<FileAttributes>; }
    stub_err! { WriteGroupError::Failed { error: FilesError::ReadOnly }; fn write_group(&[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError>; }
}

impl FilesPropertyPort for StubFiles {
    ret_stub! { fn properties_get(u64) -> FilesResult<Vec<contracts::FileProperty>> = vec![]; }
    stub_err! { FilesError::ReadOnly; fn properties_patch(u64, &str, EntryCondition, &[PropertyChange]) -> FilesResult<FileAttributes>; }
    stub_err! { FilesError::NotFound; fn metadata_for_version(u64, u64, u64) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)>; }
}
impl FilesTreePort for StubFiles {
    ret_stub! { fn tree_epoch() -> FilesResult<u64> = 1; }
    stub_err! { FilesError::ReadOnly; fn tree_edit(&TreeEditRequest, &AtomicBool) -> FilesResult<FileAttributes>; }
}

fn ctr(kind: CK, name: &str, dataset: u64, slot: u32, read_only: bool) -> Container {
    Container {
        kind,
        name: name.into(),
        id: if kind == CK::Share {
            format!("share-{name}")
        } else {
            name.into()
        },
        dataset,
        revision: 1,
        slot,
        read_only,
        creation_token: None,
    }
}

#[test]
fn bucket_cache_and_usage_scan_cap_null_vs_zero() {
    let cat = Arc::new(StubCatalog::new(
        vec![ctr(CK::Bucket, "alpha", 1, 0, false)],
        vec![ctr(CK::Share, "root", 99, 0, false)],
    ));
    let rows = BTreeMap::from([
        (1, vec![("hello.txt".into(), 12, 10)]),
        (2, vec![("new.txt".into(), 12, 10)]),
        (3, vec![("moved.txt".into(), 12, 10)]),
    ]);
    let st = RemoteBucketStorage::new(Arc::clone(&cat) as _, Arc::new(StubObjects(rows)));
    assert!(
        st.buckets() == ["alpha"]
            && st.shares().unwrap().len() == 1
            && st.supports_mkdir("alpha")
            && st.stat("alpha", "hello.txt").unwrap().name == "hello.txt"
            && UserCatalog::list(&st, "alpha", "", None, 16)
                .unwrap()
                .objects
                .len()
                == 1
            && cat.calls() == (1, 1)
    );
    st.invalidate_cache();
    assert!(st.supports_mkdir("alpha") && cat.calls() == (2, 2));
    st.set_cache_ttl(Duration::ZERO);
    assert!(st.buckets().len() == 1 && cat.calls().0 == 3);
    st.set_cache_ttl(SHARE_CACHE_TTL);
    cat.buckets
        .write()
        .push(ctr(CK::Bucket, "beta", 2, 1, false));
    assert_eq!(st.stat("beta", "new.txt").unwrap().name, "new.txt");
    cat.conflict_enter.write().insert(2);
    cat.buckets.write()[1] = ctr(CK::Bucket, "beta", 3, 1, false);
    assert_eq!(st.stat("beta", "moved.txt").unwrap().name, "moved.txt");
    cat.buckets.write().retain(|b| b.name != "beta");
    assert!(matches!(st.stat("beta", "moved.txt"), Err(Error::NotFound)) && cat.calls().0 == 6);

    let cat2 = Arc::new(StubCatalog::new(
        vec![
            ctr(CK::Bucket, "empty", 1, 0, false),
            ctr(CK::Bucket, "large", 2, 1, false),
            ctr(CK::Bucket, "offline", 3, 2, true),
        ],
        vec![],
    ));
    cat2.fail_enter.write().insert(3);
    let rows2 = BTreeMap::from([
        (1, vec![]),
        (
            2,
            vec![
                ("k1".into(), 100, 10),
                ("k2".into(), 200, 20),
                ("k3".into(), 300, 30),
            ],
        ),
    ]);
    let (sp, trunc) = RemoteBucketStorage::new(cat2, Arc::new(StubObjects(rows2)))
        .collect_usage(None, 2)
        .unwrap();
    let get = |n: &str| sp.iter().find(|s| s.name == n).unwrap();
    let (e, l, o) = (get("empty"), get("large"), get("offline"));
    assert!(
        !trunc
            && sp.len() == 3
            && e.logical_bytes == Some(0)
            && e.item_count == Some(0)
            && e.stored_bytes.is_none()
            && !e.truncated
            && l.logical_bytes == Some(300)
            && l.item_count == Some(2)
            && l.updated_at_ms == Some(20_000)
            && l.truncated
            && o.logical_bytes.is_none()
            && o.item_count.is_none()
            && o.truncated
    );
}

#[test]
fn share_cache_export_info_and_usage_hardlink_dedup() {
    let cat = Arc::new(StubCatalog::new(
        vec![],
        vec![ctr(CK::Share, "docs", 10, 1, false)],
    ));
    let de = |cookie, name: &str, inode| DirEntry {
        cookie,
        name: name.into(),
        inode,
        attrs: None,
    };
    let f10 = Arc::new(StubFiles {
        dataset: 10,
        fail_export: false,
        export_calls: 0.into(),
        attrs: BTreeMap::from([
            (1, attrs(1, "directory", 0, 10)),
            (2, attrs(2, "directory", 0, 10)),
            (3, attrs(3, "file", 512, 100)),
            (4, attrs(4, "file", 256, 200)),
        ]),
        dirs: BTreeMap::from([
            (
                1,
                vec![de(1, "sub", 2), de(2, "a.txt", 3), de(3, "a-link.txt", 3)],
            ),
            (2, vec![de(1, "b.txt", 4)]),
        ]),
    });
    let f11 = Arc::new(StubFiles {
        dataset: 11,
        fail_export: false,
        export_calls: 0.into(),
        attrs: BTreeMap::from([(1, attrs(1, "directory", 0, 10))]),
        dirs: Default::default(),
    });
    let f12 = Arc::new(StubFiles {
        dataset: 12,
        fail_export: true,
        export_calls: 0.into(),
        attrs: Default::default(),
        dirs: Default::default(),
    });
    let (a10, a11, a12) = (Arc::clone(&f10), Arc::clone(&f11), Arc::clone(&f12));
    let factory: Arc<FilesPortFactory> = Arc::new(move |ds| match ds.0 {
        10 => Arc::clone(&a10) as _,
        11 => Arc::clone(&a11) as _,
        _ => Arc::clone(&a12) as _,
    });
    let st = new_file_share_storage(Arc::clone(&cat) as _, factory, "127.0.0.1".into(), 2049);

    let _b = st.bind("docs").unwrap();
    assert!(
        st.shares().unwrap().len() == 1
            && st.stat("docs", "").unwrap().kind == "directory"
            && st.list("docs", "", None, 32).unwrap().entries.is_empty()
            && cat.calls().1 == 1
            && f10.export_calls.load(Ordering::Acquire) == 1
    );
    st.invalidate_cache();
    assert_eq!(st.shares().unwrap().len(), 1);
    st.set_cache_ttl(Duration::ZERO);
    assert_eq!(st.stat("docs", "").unwrap().kind, "directory");
    st.set_cache_ttl(SHARE_CACHE_TTL);
    cat.shares
        .write()
        .push(ctr(CK::Share, "media", 11, 2, false));
    assert_eq!(st.stat("media", "").unwrap().kind, "directory");
    cat.conflict_enter.write().insert(11);
    cat.shares.write().retain(|c| c.name != "media");
    assert!(matches!(st.stat("media", ""), Err(Error::NotFound)) && cat.calls().1 == 5);

    cat.shares.write().push(ctr(CK::Share, "down", 12, 3, true));
    st.invalidate_cache();
    let (full, _) = collect_share_usage(&st, None, 64, 16).unwrap();
    let (docs, down) = (
        full.iter().find(|s| s.id == "share-docs").unwrap(),
        full.iter().find(|s| s.id == "share-down").unwrap(),
    );
    assert!(
        docs.logical_bytes == Some(768)
            && docs.item_count == Some(2)
            && docs.updated_at_ms == Some(200_000)
            && !docs.truncated
            && down.logical_bytes.is_none()
            && down.item_count.is_none()
            && down.truncated
            && collect_share_usage(&st, Some(&["share-docs".into()]), 2, 16)
                .unwrap()
                .0[0]
                .truncated
    );
}

#[test]
fn bucket_shares_propagates_catalog_failures_distinct_from_empty_catalog() {
    let cat = Arc::new(StubCatalog::new(vec![], vec![]));
    let st = RemoteBucketStorage::new(
        Arc::clone(&cat) as _,
        Arc::new(StubObjects(BTreeMap::new())),
    );

    assert!(st.shares().unwrap().is_empty());
    assert!(matches!(st.share("missing"), Err(Error::NotFound)));
    assert!(matches!(st.bind("missing"), Err(Error::NotFound)));

    st.invalidate_cache();
    *cat.fail_containers.write() = Some("bucket catalog unavailable");
    assert!(matches!(st.shares(), Err(Error::Backend(_))));
    assert!(matches!(st.share("missing"), Err(Error::Backend(_))));
    assert!(matches!(st.bind("missing"), Err(Error::Backend(_))));

    *cat.fail_containers.write() = None;
    let mut bucket = ctr(CK::Bucket, "alpha", 1, 0, false);
    bucket.id = "catalog-alpha".into();
    cat.buckets.write().push(bucket);
    let metadata = st.share("alpha").unwrap();
    assert_eq!(metadata.id, "alpha");
    assert_eq!(metadata.name, "alpha");
    assert!(!metadata.read_only);
    assert!(matches!(st.share("catalog-alpha"), Err(Error::NotFound)));
    let shares = st.shares().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].id, "alpha");
}
