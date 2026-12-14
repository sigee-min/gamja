use super::*;
use crate::filesystem::{FileSystem, routing::EXPORT_ROOT};
use crate::wire::{
    ACCESS, DELAY, EXIST, INVAL, IO, ISDIR, NOENT, NOSPC, NOTDIR, NOTEMPTY, NfsError, PERM,
    RESOURCE, ROFS, STALE,
};
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    containers::{Container, Directory, Kind as ContainerKind},
    files::{
        FilesError, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesPort,
        FilesPropertyPort, FilesReadIoPort, FilesTreePort, FilesWriteIoPort, WriteGroupError,
        WriteOp, WriteSlice,
    },
    test_support::MemFiles,
};
use model::DatasetId;
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}
pub(super) struct RecSlice {
    pub inode: u64,
    pub offset: u64,
    pub ptr: usize,
    pub len: usize,
    pub eg: Option<u64>,
}

pub(super) struct MemFilesPort {
    inner: MemFiles,
    pub slice_calls: Mutex<Vec<Vec<RecSlice>>>,
    pub wg_calls: AtomicU64,
}
impl MemFilesPort {
    pub(super) fn new(dataset: u64, export_byte: u8) -> Self {
        Self {
            inner: MemFiles::new(dataset)
                .with_export_id([export_byte; 16])
                .with_write_batch_limit(Some(8)),
            slice_calls: Mutex::default(),
            wg_calls: 0.into(),
        }
    }
}
impl FilesNamespaceReadPort for MemFilesPort {
    contracts::delegate_files_namespace_read_port!(self => self.inner; all);
}

impl FilesNamespaceWritePort for MemFilesPort {
    contracts::delegate_files_namespace_write_port!(self => self.inner; all);
}

impl FilesHandlePort for MemFilesPort {
    contracts::delegate_files_handle_port!(self => self.inner; all);
}

impl FilesReadIoPort for MemFilesPort {
    contracts::delegate_files_read_io_port!(
        self => self.inner; read, read_version, read_stream);
}

impl FilesWriteIoPort for MemFilesPort {
    contracts::delegate_files_write_io_port!(
        self => self.inner; commit, write, write_checked, replace_file);
    fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        self.wg_calls.fetch_add(1, Ordering::Relaxed);
        Err(WriteGroupError::Failed {
            error: FilesError::invalid("unused"),
        })
    }
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let recs = ops
            .iter()
            .map(|o| RecSlice {
                inode: o.inode,
                offset: o.offset,
                ptr: o.data.as_ptr() as usize,
                len: o.data.len(),
                eg: o.precondition.and_then(|p| p.expected_generation),
            })
            .collect();
        self.slice_calls.lock().push(recs);
        self.inner.write_group_slices(ops)
    }
}

impl FilesPropertyPort for MemFilesPort {
    contracts::delegate_files_property_port!(self => self.inner; all);
}
impl FilesTreePort for MemFilesPort {
    contracts::delegate_files_tree_port!(self => self.inner; all);
}

pub(super) struct StaticDir(pub Vec<Container>);
impl Directory for StaticDir {
    fn containers(&self, k: ContainerKind) -> model::Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == k).cloned().collect())
    }
    stubs! {
        fn create(contracts::containers::Create) -> model::Result<Container> = Err(model::Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> model::Result<()> = Err(model::Error::Unauthorized);
        fn enter(DatasetId) -> model::Result<Box<dyn Send + Sync>> = Ok(Box::new(()));
    }
}

#[test]
fn root_listing_exclusion_skips_hidden_pages_and_unavailable_shares() {
    let root = Arc::new(MemFilesPort::new(10, 0xaa));
    let attrs = FileSetAttributes::default();
    root.create(EXPORT_ROOT, "reserved", FileKind::Directory, &attrs, None)
        .unwrap();
    let visible = root
        .create(EXPORT_ROOT, "visible", FileKind::File, &attrs, None)
        .unwrap();
    let directory = Arc::new(StaticDir(vec![Container {
        kind: ContainerKind::Share,
        name: "reserved".into(),
        id: "reserved".into(),
        dataset: 11,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    }]));
    let routed = RemoteMountRouter::into_routed(
        [0x11; 16],
        directory,
        Some(root),
        Arc::new(|_| Err(model::Error::NotFound)),
    )
    .unwrap();

    for plus in [false, true] {
        let page = routed
            .readdir_root_excluding(0, 1, plus, "reserved")
            .unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, "visible");
        assert_eq!(page.entries[0].inode, visible);
        assert_eq!(page.entries[0].attrs.is_some(), plus);
        assert!(!page.eof);
        let end = routed
            .readdir_root_excluding(page.entries[0].cookie, 1, plus, "reserved")
            .unwrap();
        assert!(end.entries.is_empty() && end.eof);
    }
}

#[test]
fn remote_export_and_mount_router_roundtrip_and_zero_copy_slices() {
    let (rw, ro) = (
        Arc::new(MemFilesPort::new(10, 0xaa)),
        Arc::new(MemFilesPort::new(11, 0xbb)),
    );
    let mk = |name: &str, dataset, slot, read_only| Container {
        kind: ContainerKind::Share,
        name: name.into(),
        id: name.into(),
        dataset,
        revision: 2,
        slot,
        read_only,
        creation_token: None,
    };
    let dir = Arc::new(StaticDir(vec![
        mk("data", 10, 1, false),
        mk("readonly", 11, 2, true),
    ]));
    let (rwc, roc) = (rw.clone(), ro.clone());
    let routed = RemoteMountRouter::into_routed(
        [0x11; 16],
        dir,
        None,
        Arc::new(move |ds| match ds.0 {
            10 => Ok(rwc.clone() as Arc<dyn FilesPort>),
            11 => Ok(roc.clone() as Arc<dyn FilesPort>),
            _ => Err(model::Error::NotFound),
        }),
    )
    .unwrap();

    let page = routed.readdir(EXPORT_ROOT, 0, 16).unwrap();
    assert!(page.entries.len() == 2 && page.eof);
    let (data_dir, ro_dir, def) = (
        routed.lookup(EXPORT_ROOT, "data").unwrap(),
        routed.lookup(EXPORT_ROOT, "readonly").unwrap(),
        FileSetAttributes::default(),
    );
    assert_eq!(
        routed
            .create(ro_dir, "blocked", FileKind::File, &def, None)
            .unwrap_err(),
        NfsError(ROFS)
    );

    let file = routed
        .create(data_dir, "hello.txt", FileKind::File, &def, None)
        .unwrap();
    let prep = routed
        .prepare_write_batch(file, &[(0, b"hello "), (6, b"remote!")])
        .unwrap()
        .unwrap();
    assert_eq!(prep.publish(&|_| Ok(())).unwrap(), vec![6, 7]);
    routed.commit(file, 0, 13).unwrap();
    let mut buf = [0u8; 32];
    let n = routed.read(file, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello remote!");

    // Zero-copy slice streaming across pair, batch, prepared batch, and prepared group.
    let spy = Arc::new(MemFilesPort::new(20, 0xcc));
    let ex = RemoteExport::new(spy.clone()).unwrap();
    let (fa, fb) = (
        ex.create(1, "a", FileKind::File, &def, None).unwrap(),
        ex.create(1, "b", FileKind::File, &def, None).unwrap(),
    );
    let (p0, p1) = (b"pair-first".as_slice(), b"pair-second".as_slice());
    let (b0, b1, b2) = (
        b"batch-0".as_slice(),
        b"batch-1".as_slice(),
        b"batch-2".as_slice(),
    );
    let (pb0, pb1) = (b"prep-batch-0".as_slice(), b"prep-batch-1".as_slice());
    let (pg0, pg1) = (b"prep-group-a".as_slice(), b"prep-group-b".as_slice());

    assert_eq!(
        ex.write_pair(fa, 0, p0, 10, p1).unwrap().unwrap(),
        [p0.len(), p1.len()]
    );
    assert_eq!(
        ex.write_batch(fa, &[(21, b0), (28, b1), (35, b2)])
            .unwrap()
            .unwrap(),
        vec![7, 7, 7]
    );
    assert_eq!(
        ex.prepare_write_batch(fa, &[(42, pb0), (54, pb1)])
            .unwrap()
            .unwrap()
            .publish(&|_| Ok(()))
            .unwrap(),
        vec![12, 12]
    );
    assert_eq!(
        ex.prepare_write_group(&[(fa, 66, pg0), (fb, 0, pg1)])
            .unwrap()
            .unwrap()
            .publish_group(&|_| Ok(()))
            .unwrap(),
        vec![12, 12]
    );

    assert_eq!(spy.wg_calls.load(Ordering::Relaxed), 0);
    let calls = spy.slice_calls.lock();
    for (ci, si, inode, off, buf, eg) in [
        (0, 0, fa, 0, p0, None),
        (0, 1, fa, 10, p1, None),
        (1, 0, fa, 21, b0, None),
        (1, 1, fa, 28, b1, None),
        (1, 2, fa, 35, b2, None),
        (2, 0, fa, 42, pb0, Some(1)),
        (2, 1, fa, 54, pb1, Some(1)),
        (3, 0, fa, 66, pg0, Some(1)),
        (3, 1, fb, 0, pg1, Some(1)),
    ] {
        let s = &calls[ci][si];
        assert_eq!(
            (s.inode, s.offset, s.ptr, s.len, s.eg),
            (inode, off, buf.as_ptr() as usize, buf.len(), eg)
        );
    }
}

#[test]
fn files_error_maps_to_exact_nfs_status() {
    let table = [
        (FilesError::NotFound, NOENT),
        (FilesError::Exists, EXIST),
        (FilesError::NotDirectory, NOTDIR),
        (FilesError::IsDirectory, ISDIR),
        (FilesError::NotEmpty, NOTEMPTY),
        (FilesError::invalid("x"), INVAL),
        (FilesError::Stale, STALE),
        (FilesError::Permission, PERM),
        (FilesError::Access, ACCESS),
        (FilesError::ReadOnly, ROFS),
        (FilesError::NoSpace, NOSPC),
        (FilesError::resource("x"), RESOURCE),
        (FilesError::conflict("x"), DELAY),
        (FilesError::io("x"), IO),
    ];
    for (error, status) in table {
        assert_eq!(NfsError::from(error).0, status);
    }
}

#[test]
fn port_write_group_error_keeps_rejected_and_failed_split() {
    let rejected = WriteGroupError::rejected(7, FilesError::Stale).map_error(NfsError::from);
    assert_eq!(rejected, WriteGroupError::rejected(7, NfsError(STALE)));
    let failed = WriteGroupError::failed(FilesError::NoSpace).map_error(NfsError::from);
    assert_eq!(failed, WriteGroupError::failed(NfsError(NOSPC)));
    assert_eq!(failed.into_error().0, NOSPC);
}
