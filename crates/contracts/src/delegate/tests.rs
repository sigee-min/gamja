use crate::{
    ObjectCloning, ObjectPublication, ObjectService,
    frames::{FrameCredit, FrameSink, VerifiedFrameSource},
    puts::{PutPreparation, VerifiedBufferedPut},
    shard::{Command, ReadBody, ReadReply, ReadRequest, Reply, ShardService},
};
use bytes::Bytes;
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage,
    ObjectReference, ObjectVersion, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

fn sample_info(dataset: DatasetId, key: &str) -> ObjectInfo {
    ObjectInfo {
        dataset_id: dataset,
        key: key.to_owned(),
        generation: 1,
        size: 4,
        version: ObjectVersion([1; 32]),
        content_hash: None,
        reference: ObjectReference::File(FileReference {
            export_id: [0; 16],
            inode: 1,
            generation: 1,
            change: 1,
        }),
        modified_unix_seconds: None,
        application_metadata: Vec::new(),
        mutation: None,
    }
}

struct DummyBody;
impl ReadBody for DummyBody {
    fn copy(self: Box<Self>, _offset: u64, _length: u64, output: &mut dyn Write) -> Result<()> {
        output.write_all(b"body")?;
        Ok(())
    }
}

struct VecSink(Vec<u8>);
impl FrameSink for VecSink {
    fn frame_bytes(&self) -> usize {
        64
    }
    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _credit: FrameCredit, bytes: Bytes) -> Result<()> {
        self.0.extend_from_slice(&bytes);
        Ok(())
    }
}

#[derive(Default)]
struct MockBackend {
    calls: AtomicUsize,
    bytes_puts: AtomicUsize,
    prepares: AtomicUsize,
    frame_calls: AtomicUsize,
    enable_frames: AtomicBool,
}

impl MockBackend {
    fn with_frames() -> Arc<Self> {
        Arc::new(Self {
            enable_frames: AtomicBool::new(true),
            ..Self::default()
        })
    }
}

impl ShardService for MockBackend {
    fn read(&self, request: ReadRequest<'_>) -> Result<ReadReply> {
        Ok(ReadReply {
            object: sample_info(request.dataset, request.key),
            body: Box::new(DummyBody),
        })
    }
    fn execute(&self, _command: Command<'_>) -> Result<Reply> {
        Ok(Reply::Done)
    }
}

impl VerifiedFrameSource for MockBackend {
    fn get_range_frames(
        &self,
        _object: &ObjectInfo,
        _offset: u64,
        _length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        self.frame_calls.fetch_add(1, Ordering::Relaxed);
        let credit = sink.reserve_credit()?;
        sink.push(credit, Bytes::from_static(b"frm!"))
    }
}

impl ObjectCloning for MockBackend {
    fn domain_id(&self) -> [u8; 16] {
        [0x42; 16]
    }
    fn max_bytes(&self) -> u64 {
        1024
    }
    fn clone_object(
        &self,
        _domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        _condition: ObjectCondition,
        _metadata: &[u8],
    ) -> Result<ObjectInfo> {
        Ok(sample_info(source.dataset_id, target))
    }
}

impl ObjectPublication for MockBackend {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        Ok(Some(sample_info(request.dataset_id, &request.key)))
    }
    fn put_object_once(
        &self,
        request: &PublicationRequest,
        _input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        {
            let info = sample_info(request.dataset_id, &request.key);
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }
}

impl ObjectService for MockBackend {
    fn shard(&self) -> Option<&dyn ShardService> {
        Some(self)
    }
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Some(Ok(ReadReply {
            object: sample_info(dataset, key),
            body: Box::new(DummyBody),
        }))
    }
    fn verified_frames(&self, _object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.enable_frames
            .load(Ordering::Relaxed)
            .then_some(self as &dyn VerifiedFrameSource)
    }
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        Some(self)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn prepare_put(
        self: Arc<Self>,
        _dataset: DatasetId,
        _key: &str,
        _bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.prepares.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(sample_info(dataset, key))
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        _input: &mut dyn Read,
        _condition: ObjectCondition,
        _metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        {
            let info = sample_info(dataset, key);
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }
    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        _input: &[u8],
        _condition: ObjectCondition,
        _metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.bytes_puts.fetch_add(1, Ordering::Relaxed);
        {
            let info = sample_info(dataset, key);
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }
    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        _input: VerifiedBufferedPut,
        _condition: ObjectCondition,
        _metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        {
            let info = sample_info(dataset, key);
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }
    fn get_range(
        &self,
        _object: &ObjectInfo,
        _offset: u64,
        _length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        output.write_all(b"data")?;
        Ok(())
    }
    fn delete_object(
        &self,
        _dataset: DatasetId,
        _key: &str,
        _condition: ObjectCondition,
    ) -> Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn list_objects(
        &self,
        _dataset: DatasetId,
        _prefix: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<ObjectPage> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        })
    }
    fn rename_object(&self, _dataset: DatasetId, _src: &str, _dst: &str) -> Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct TransparentWrapper {
    inner: Arc<dyn ObjectService>,
}

impl ObjectService for TransparentWrapper {
    delegate_object_service!(self => self.inner; all);
}

struct GatedWrapper {
    inner: Arc<dyn ObjectService>,
    allow_fast: bool,
    allow_ops: bool,
}

impl GatedWrapper {
    fn check(&self, dataset: DatasetId) -> Result<()> {
        if !self.allow_ops || dataset == DatasetId(99) {
            return Err(Error::InvalidArgument("blocked".into()));
        }
        Ok(())
    }
}

impl ObjectService for GatedWrapper {
    delegate_object_service!(self => when self.allow_fast => self.inner;
        shard, cloning, publication, prepare_put,
    );
    delegate_object_service!(self, dataset => guard self.check(dataset) => self.inner;
        open_read, verified_frames_as_self, head_object, put_object, put_object_bytes,
        put_verified_buffered, get_range, delete_object, list_objects, rename_object,
    );
}

impl ObjectCloning for GatedWrapper {
    delegate_object_cloning!(self => self.inner; domain_id, max_bytes);
    delegate_object_cloning!(
        self, dataset => guard self.check(dataset) => self.inner, "cloning unavailable".into();
        clone_object,
    );
}

impl ObjectPublication for GatedWrapper {
    delegate_object_publication!(
        self, dataset => guard self.check(dataset) => self.inner, "pub unavailable".into();
        all,
    );
}

impl VerifiedFrameSource for GatedWrapper {
    delegate_verified_frame_source!(
        self, dataset => guard self.check(dataset) => self.inner, "frames unavailable".into()
    );
}

struct KeyGatedWrapper {
    inner: Arc<dyn ObjectService>,
}

impl ObjectService for KeyGatedWrapper {
    delegate_object_service!(self, key => when !key.starts_with("skip:") => self.inner;
        verified_frames, prepare_put,
    );
    delegate_object_service!(self => self.inner;
        head_object, put_object, get_range, delete_object, list_objects, rename_object,
    );
}

struct LeaseGuard(Arc<AtomicBool>);
impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

struct LeasedWrapper {
    inner: Arc<dyn ObjectService>,
    active: Arc<AtomicBool>,
}

impl LeasedWrapper {
    fn enter(&self, _dataset: DatasetId) -> Result<(LeaseGuard, Arc<dyn ObjectService>)> {
        self.active.store(true, Ordering::SeqCst);
        Ok((
            LeaseGuard(Arc::clone(&self.active)),
            Arc::clone(&self.inner),
        ))
    }
    fn check_key(&self, _dataset: DatasetId, key: &str) -> Result<()> {
        if key == "forbidden" {
            return Err(Error::Conflict("forbidden".into()));
        }
        Ok(())
    }
}

impl ObjectService for LeasedWrapper {
    delegate_object_service!(self => self.inner; cloning_as_self);
    delegate_object_service!(self => always_self; verified_frames, publication);
    delegate_object_service!(self, dataset => enter self.enter(dataset);
        head_object, get_range, list_objects,
    );
    delegate_object_service!(
        self, dataset, key => enter self.enter(dataset), check self.check_key(dataset, key);
        put_object, put_object_bytes, put_verified_buffered, delete_object,
    );
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let (_g, svc) = self.enter(dataset)?;
        self.check_key(dataset, source)?;
        self.check_key(dataset, destination)?;
        svc.rename_object(dataset, source, destination)
    }
}

impl ObjectCloning for LeasedWrapper {
    delegate_object_cloning!(self => self.inner; domain_id, max_bytes);
    delegate_object_cloning!(
        self, dataset => enter self.enter(dataset), "cloning unavailable".into();
        clone_object,
    );
}

impl ObjectPublication for LeasedWrapper {
    delegate_object_publication!(
        self, dataset => enter self.enter(dataset), "pub unavailable".into();
        lookup_publication,
    );
    delegate_object_publication!(
        self, dataset, key => enter self.enter(dataset), check self.check_key(dataset, key), "pub unavailable".into();
        put_object_once,
    );
}

impl VerifiedFrameSource for LeasedWrapper {
    delegate_verified_frame_source!(self, dataset => enter self.enter(dataset), fallback_copy);
}

struct RoutedWrapper {
    primary: Arc<dyn ObjectService>,
    secondary: Arc<dyn ObjectService>,
}

impl RoutedWrapper {
    fn route(&self, dataset: DatasetId) -> &Arc<dyn ObjectService> {
        if dataset == DatasetId(2) {
            &self.secondary
        } else {
            &self.primary
        }
    }
}

impl ObjectService for RoutedWrapper {
    delegate_object_service!(self => always_self; verified_frames, publication);
    delegate_object_service!(
        self, dataset => self.route(dataset);
        open_read, head_object, put_object, prepare_put, put_object_bytes,
        put_verified_buffered, get_range, delete_object, list_objects, rename_object,
    );
}

impl ObjectPublication for RoutedWrapper {
    delegate_object_publication!(
        self, dataset => self.route(dataset), "pub unavailable".into();
        all,
    );
}

impl VerifiedFrameSource for RoutedWrapper {
    delegate_verified_frame_source!(self, dataset => self.route(dataset), fallback_copy);
}

#[test]
fn transparent_delegation_preserves_all_fast_paths() -> Result<()> {
    let backend = MockBackend::with_frames();
    let wrapper = Arc::new(TransparentWrapper {
        inner: backend.clone(),
    });
    let ds = DatasetId(1);
    let info = sample_info(ds, "k");

    assert!(wrapper.shard().is_some());
    assert!(wrapper.cloning().is_some());
    assert!(wrapper.publication().is_some());
    assert!(wrapper.verified_frames(&info).is_some());
    assert!(wrapper.open_read(ds, "k").is_some());
    assert!(wrapper.clone().prepare_put(ds, "k", 16)?.is_none());
    assert_eq!(wrapper.head_object(ds, "k")?.key, "k");
    wrapper.put_object(ds, "k", &mut &b"hi"[..], ObjectCondition::Any, &[])?;
    wrapper.put_object_bytes(ds, "k", b"hi", ObjectCondition::Any, &[])?;
    let mut out = Vec::new();
    wrapper.get_range(&info, 0, 4, &mut out)?;
    assert_eq!(out, b"data");
    wrapper.delete_object(ds, "k", ObjectCondition::Any)?;
    wrapper.list_objects(ds, "", None, 10)?;
    wrapper.rename_object(ds, "a", "b")?;

    assert_eq!(backend.bytes_puts.load(Ordering::Relaxed), 1);
    assert_eq!(backend.prepares.load(Ordering::Relaxed), 1);
    assert!(backend.calls.load(Ordering::Relaxed) >= 6);
    Ok(())
}

#[test]
fn gated_and_guarded_delegation_enforces_predicates() -> Result<()> {
    let backend = MockBackend::with_frames();
    let blocked = Arc::new(GatedWrapper {
        inner: backend.clone(),
        allow_fast: false,
        allow_ops: false,
    });
    let ds = DatasetId(1);
    let info = sample_info(ds, "k");

    assert!(blocked.shard().is_none());
    assert!(blocked.cloning().is_none());
    assert!(blocked.publication().is_none());
    assert!(blocked.verified_frames(&info).is_none());
    assert!(blocked.clone().prepare_put(ds, "k", 8)?.is_none());
    assert_eq!(backend.prepares.load(Ordering::Relaxed), 0);
    assert!(matches!(blocked.open_read(ds, "k"), Some(Err(_))));
    assert!(blocked.head_object(ds, "k").is_err());
    assert!(
        blocked
            .clone_object([0x42; 16], &info, "dst", ObjectCondition::Any, &[])
            .is_err()
    );
    assert!(
        blocked
            .get_range_frames(&info, 0, 4, &mut VecSink(Vec::new()))
            .is_err()
    );

    let allowed = Arc::new(GatedWrapper {
        inner: backend.clone(),
        allow_fast: true,
        allow_ops: true,
    });
    assert!(allowed.shard().is_some());
    assert!(allowed.verified_frames(&info).is_some());
    assert!(
        allowed
            .verified_frames(&sample_info(DatasetId(99), "k"))
            .is_none()
    );
    assert!(allowed.clone().prepare_put(ds, "k", 8)?.is_none());
    assert_eq!(backend.prepares.load(Ordering::Relaxed), 1);
    assert!(allowed.head_object(ds, "k").is_ok());
    assert!(allowed.head_object(DatasetId(99), "k").is_err());
    assert_eq!(
        allowed
            .clone_object([0x42; 16], &info, "dst", ObjectCondition::Any, &[])?
            .key,
        "dst"
    );
    let mut sink = VecSink(Vec::new());
    allowed.get_range_frames(&info, 0, 4, &mut sink)?;
    assert_eq!(sink.0, b"frm!");
    Ok(())
}

#[test]
fn key_predicated_capabilities_gate_by_key() -> Result<()> {
    let backend = MockBackend::with_frames();
    let wrapper = Arc::new(KeyGatedWrapper {
        inner: backend.clone(),
    });
    let ds = DatasetId(1);
    assert!(wrapper.verified_frames(&sample_info(ds, "ok")).is_some());
    assert!(
        wrapper
            .verified_frames(&sample_info(ds, "skip:k"))
            .is_none()
    );
    assert!(wrapper.clone().prepare_put(ds, "skip:k", 8)?.is_none());
    assert_eq!(backend.prepares.load(Ordering::Relaxed), 0);
    assert!(wrapper.prepare_put(ds, "ok", 8)?.is_none());
    assert_eq!(backend.prepares.load(Ordering::Relaxed), 1);
    Ok(())
}

#[test]
fn leased_cloning_publication_and_frames_delegation_work() -> Result<()> {
    let backend = Arc::new(MockBackend::default());
    let active = Arc::new(AtomicBool::new(false));
    let wrapper = LeasedWrapper {
        inner: backend.clone(),
        active: Arc::clone(&active),
    };
    let ds = DatasetId(2);
    assert_eq!(wrapper.head_object(ds, "ok")?.key, "ok");
    assert!(!active.load(Ordering::SeqCst));
    assert!(
        wrapper
            .put_object_bytes(ds, "forbidden", b"x", ObjectCondition::Any, &[])
            .is_err()
    );
    assert!(!active.load(Ordering::SeqCst));
    assert_eq!(wrapper.domain_id(), [0x42; 16]);
    assert_eq!(wrapper.max_bytes(), 1024);
    assert_eq!(
        wrapper
            .clone_object(
                [0x42; 16],
                &sample_info(ds, "src"),
                "dst",
                ObjectCondition::Any,
                &[],
            )?
            .key,
        "dst"
    );

    let ok_pub = PublicationRequest {
        dataset_id: ds,
        request_id: ChunkId::from_bytes(b"req-ok"),
        key: "p".into(),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
        signature: ChunkId::from_bytes(b"sig-ok"),
    };
    assert_eq!(wrapper.lookup_publication(&ok_pub)?.unwrap().key, "p");
    assert_eq!(
        wrapper
            .put_object_once(&ok_pub, &mut &b"x"[..])?
            .into_info()
            .key,
        "p"
    );

    let bad_pub = PublicationRequest {
        key: "forbidden".into(),
        ..ok_pub
    };
    assert!(wrapper.put_object_once(&bad_pub, &mut &b"x"[..]).is_err());

    // Fallback copy when inner does not expose verified_frames.
    let mut sink = VecSink(Vec::new());
    wrapper.get_range_frames(&sample_info(ds, "ok"), 0, 4, &mut sink)?;
    assert_eq!(sink.0, b"data");
    assert_eq!(backend.frame_calls.load(Ordering::Relaxed), 0);

    // Direct frame path when inner exposes verified_frames.
    backend.enable_frames.store(true, Ordering::Relaxed);
    let mut sink2 = VecSink(Vec::new());
    wrapper.get_range_frames(&sample_info(ds, "ok"), 0, 4, &mut sink2)?;
    assert_eq!(sink2.0, b"frm!");
    assert_eq!(backend.frame_calls.load(Ordering::Relaxed), 1);
    Ok(())
}

#[test]
fn routed_delegation_dispatches_by_dataset() -> Result<()> {
    let primary = MockBackend::with_frames();
    let secondary = Arc::new(MockBackend::default());
    let router = RoutedWrapper {
        primary: primary.clone(),
        secondary: secondary.clone(),
    };
    router.head_object(DatasetId(1), "a")?;
    router.head_object(DatasetId(2), "b")?;
    assert_eq!(primary.calls.load(Ordering::Relaxed), 1);
    assert_eq!(secondary.calls.load(Ordering::Relaxed), 1);

    let mut s1 = VecSink(Vec::new());
    router.get_range_frames(&sample_info(DatasetId(1), "a"), 0, 4, &mut s1)?;
    assert_eq!(s1.0, b"frm!");

    let mut s2 = VecSink(Vec::new());
    router.get_range_frames(&sample_info(DatasetId(2), "b"), 0, 4, &mut s2)?;
    assert_eq!(s2.0, b"data");

    let pub_req = PublicationRequest {
        dataset_id: DatasetId(2),
        request_id: ChunkId::from_bytes(b"r"),
        key: "pub".into(),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
        signature: ChunkId::from_bytes(b"sig-r"),
    };
    assert_eq!(router.lookup_publication(&pub_req)?.unwrap().key, "pub");
    Ok(())
}

// --- Files*Port delegation macro tests ---

#[cfg(feature = "files")]
mod files_delegate_tests {
    use crate::files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FileTime, FilesError, FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort,
        FilesNamespaceWritePort, FilesPropertyPort, FilesReadIoPort, FilesResult, FilesTreePort,
        FilesWriteIoPort, NameDirPage, PropertyChange, TreeEditKind, TreeEditRequest,
        TreeEntrySpec, WriteGroupError, WriteOp, WriteSlice,
    };
    use std::{
        io::Read,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    #[derive(Default)]
    struct DummyFiles {
        calls: AtomicUsize,
        borrowed: AtomicUsize,
    }

    fn dummy_attrs(inode: u64) -> FileAttributes {
        FileAttributes {
            inode,
            generation: 1,
            kind: FileKind::File,
            size: 0,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            change: 1,
            atime: FileTime::default(),
            mtime: FileTime::default(),
            ctime: FileTime::default(),
            exclusive_verifier: None,
        }
    }

    impl FilesNamespaceReadPort for DummyFiles {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(FilesExportInfo {
                export_id: [7; 16],
                root: 1,
                dataset: 9,
                write_batch_limit: Some(8),
            })
        }
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            Ok(dummy_attrs(inode))
        }
        fn lookup(&self, _directory: u64, _name: &str) -> FilesResult<u64> {
            Ok(2)
        }
        fn parent(&self, _inode: u64) -> FilesResult<u64> {
            Ok(1)
        }
        fn readdir(
            &self,
            _directory: u64,
            _after_cookie: u64,
            _limit: usize,
        ) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            })
        }
        fn readdir_plus(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(DirPage {
                entries: vec![],
                eof: false,
            })
        }
        fn readdir_names(
            &self,
            directory: u64,
            _after_name: Option<&str>,
            _limit: usize,
        ) -> FilesResult<NameDirPage> {
            Ok(NameDirPage {
                directory: FileAttributes {
                    kind: FileKind::Directory,
                    ..dummy_attrs(directory)
                },
                entries: Vec::new(),
                eof: true,
            })
        }
        fn readlink(&self, _inode: u64) -> FilesResult<String> {
            Ok("target".into())
        }
    }

    impl FilesNamespaceWritePort for DummyFiles {
        fn create(
            &self,
            _directory: u64,
            _name: &str,
            _kind: FileKind,
            _attributes: &FileSetAttributes,
            _exclusive_verifier: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Ok(3)
        }
        fn remove(&self, _directory: u64, _name: &str) -> FilesResult<()> {
            Ok(())
        }
        fn remove_checked(
            &self,
            _directory: u64,
            _name: &str,
            _condition: EntryCondition,
        ) -> FilesResult<()> {
            Ok(())
        }
        fn rename(
            &self,
            _source_directory: u64,
            _source: &str,
            _target_directory: u64,
            _target: &str,
        ) -> FilesResult<()> {
            Ok(())
        }
        fn rename_checked(
            &self,
            _source_directory: u64,
            _source: &str,
            _target_directory: u64,
            _target: &str,
            _source_condition: EntryCondition,
            _target_condition: EntryCondition,
        ) -> FilesResult<()> {
            Ok(())
        }
        fn setattr(&self, _inode: u64, _attributes: &FileSetAttributes) -> FilesResult<()> {
            Ok(())
        }
        fn link(&self, _inode: u64, _directory: u64, _name: &str) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesHandlePort for DummyFiles {
        fn open(&self, _inode: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _inode: u64) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesReadIoPort for DummyFiles {
        fn read(&self, _inode: u64, _offset: u64, output: &mut [u8]) -> FilesResult<usize> {
            let n = output.len().min(2);
            output[..n].copy_from_slice(&b"ok"[..n]);
            Ok(n)
        }
        fn read_stream(
            &self,
            inode: u64,
            version: Option<(u64, u64)>,
            offset: u64,
            length: u64,
            output: &mut dyn std::io::Write,
        ) -> FilesResult<u64> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!((inode, version, offset, length), (7, Some((3, 9)), 2, 4));
            output.write_all(b"fast")?;
            Ok(4)
        }
        fn read_version(
            &self,
            inode: u64,
            _generation: u64,
            _change: u64,
            offset: u64,
            output: &mut [u8],
        ) -> FilesResult<usize> {
            self.read(inode, offset, output)
        }
    }

    impl FilesWriteIoPort for DummyFiles {
        fn commit(&self, _inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
            Ok(())
        }
        fn write(&self, _inode: u64, _offset: u64, input: &[u8]) -> FilesResult<usize> {
            Ok(input.len())
        }
        fn write_checked(
            &self,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            input: &[u8],
        ) -> FilesResult<usize> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!((inode, generation, change, offset), (7, 3, 9, 2));
            Ok(input.len())
        }
        fn replace_file(
            &self,
            _parent: u64,
            _name: &str,
            _condition: EntryCondition,
            _application_metadata: &[u8],
            _properties: Option<&[FileProperty]>,
            _input: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Ok(dummy_attrs(4))
        }
        fn write_group_slices(
            &self,
            ops: &[WriteSlice<'_>],
        ) -> Result<Vec<usize>, WriteGroupError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.borrowed
                .store(ops.as_ptr() as usize, Ordering::Relaxed);
            Ok(ops.iter().map(|op| op.data.len()).collect())
        }
        fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Ok(ops.iter().map(|o| o.data.len()).collect())
        }
    }

    impl FilesPropertyPort for DummyFiles {
        fn properties_get(&self, _inode: u64) -> FilesResult<Vec<FileProperty>> {
            Ok(Vec::new())
        }
        fn properties_patch(
            &self,
            _parent: u64,
            _name: &str,
            _condition: EntryCondition,
            _changes: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Ok(dummy_attrs(2))
        }
        fn metadata_for_version(
            &self,
            _inode: u64,
            _generation: u64,
            _change: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Ok((None, Vec::new()))
        }
    }

    impl FilesTreePort for DummyFiles {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(42)
        }
        fn tree_edit(
            &self,
            _request: &TreeEditRequest,
            _cancel: &AtomicBool,
        ) -> FilesResult<FileAttributes> {
            Ok(dummy_attrs(5))
        }
    }

    struct GuardedFiles {
        inner: DummyFiles,
        blocked: bool,
    }

    impl GuardedFiles {
        fn backend(&self) -> &DummyFiles {
            assert!(!self.blocked, "denied request reached the backend");
            &self.inner
        }

        fn check(&self) -> FilesResult<()> {
            if self.blocked {
                Err(FilesError::Permission)
            } else {
                Ok(())
            }
        }
    }

    crate::forward_files! {
        GuardedFiles, self => self.backend();
        guard (self.check())
        fn export_info(&self) -> FilesResult<FilesExportInfo> { self.inner.export_info() }
        fn close(&self, inode: u64) -> FilesResult<()> { self.inner.close(inode) }
    }

    #[derive(Default)]
    struct FallibleFiles {
        resolutions: AtomicUsize,
        inner: Option<Arc<DummyFiles>>,
    }

    impl FallibleFiles {
        fn current(&self) -> FilesResult<Arc<DummyFiles>> {
            self.resolutions.fetch_add(1, Ordering::Relaxed);
            self.inner.clone().ok_or(FilesError::Stale)
        }
    }

    crate::forward_files!(FallibleFiles, self => &*self.current()?;);

    #[test]
    fn files_port_delegation_macros_cover_direct_guarded_and_fallible_modes() {
        let blocked = GuardedFiles {
            inner: DummyFiles::default(),
            blocked: true,
        };
        assert_eq!(blocked.export_info().unwrap().dataset, 9);
        assert_eq!(blocked.getattr(1), Err(FilesError::Permission));
        assert_eq!(
            blocked.write_group(&[WriteOp {
                inode: 2,
                offset: 0,
                data: b"ab".to_vec(),
                precondition: None,
            }]),
            Err(WriteGroupError::Failed {
                error: FilesError::Permission,
            })
        );
        assert_eq!(
            blocked.write_group_slices(&[WriteSlice {
                inode: 2,
                offset: 0,
                data: b"ab",
                precondition: None,
            }]),
            Err(WriteGroupError::Failed {
                error: FilesError::Permission,
            })
        );
        assert_eq!(blocked.properties_get(1), Err(FilesError::Permission));
        assert_eq!(blocked.tree_epoch(), Err(FilesError::Permission));

        let allowed = GuardedFiles {
            inner: DummyFiles::default(),
            blocked: false,
        };
        assert_eq!(allowed.lookup(1, "x").unwrap(), 2);
        assert_eq!(allowed.write(2, 0, b"xyz").unwrap(), 3);
        assert_eq!(allowed.tree_epoch().unwrap(), 42);
        let tree_req = TreeEditRequest {
            kind: TreeEditKind::MoveTree,
            source: TreeEntrySpec {
                parent: 1,
                name: "a".into(),
                condition: EntryCondition::Any,
            },
            target: TreeEntrySpec {
                parent: 1,
                name: "b".into(),
                condition: EntryCondition::Missing,
            },
            epoch: 42,
            recursive: false,
        };
        assert_eq!(
            allowed
                .tree_edit(&tree_req, &AtomicBool::new(false))
                .unwrap()
                .inode,
            5
        );

        let stale = FallibleFiles::default();
        assert_eq!(stale.export_info(), Err(FilesError::Stale));
        assert_eq!(
            stale.write_group_slices(&[]),
            Err(WriteGroupError::Failed {
                error: FilesError::Stale
            })
        );
        assert_eq!(
            stale.write_group(&[]),
            Err(WriteGroupError::Failed {
                error: FilesError::Stale,
            })
        );
        assert_eq!(stale.resolutions.load(Ordering::Relaxed), 3);
        let live = FallibleFiles {
            inner: Some(Arc::default()),
            ..Default::default()
        };
        assert_eq!(live.tree_epoch().unwrap(), 42);
        assert_eq!(live.write_group(&[]).unwrap(), Vec::<usize>::new());
        assert_eq!(live.resolutions.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn specialized_calls_resolve_once_and_keep_the_borrowed_group() {
        let backend = Arc::<DummyFiles>::default();
        let live = FallibleFiles {
            inner: Some(backend.clone()),
            ..Default::default()
        };
        let guarded = GuardedFiles {
            inner: DummyFiles::default(),
            blocked: false,
        };
        let ops = [WriteSlice {
            inode: 7,
            offset: 2,
            data: b"test",
            precondition: None,
        }];
        let exercise = |port: &dyn crate::files::FilesPort, target: &DummyFiles| {
            let before = target.calls.load(Ordering::Relaxed);
            assert!(!port.readdir_plus(1, 0, 8).unwrap().eof);
            let mut out = Vec::new();
            assert_eq!(
                port.read_stream(7, Some((3, 9)), 2, 4, &mut out).unwrap(),
                4
            );
            assert_eq!(out, b"fast");
            assert_eq!(port.write_checked(7, 3, 9, 2, b"test").unwrap(), 4);
            assert_eq!(port.write_group_slices(&ops).unwrap(), [4]);
            assert_eq!(
                target.borrowed.load(Ordering::Relaxed),
                ops.as_ptr() as usize
            );
            assert_eq!(target.calls.load(Ordering::Relaxed) - before, 4);
        };
        exercise(&backend, &backend);
        exercise(&guarded, &guarded.inner);
        exercise(&live, &backend);
        assert_eq!(live.resolutions.load(Ordering::Relaxed), 4);
    }
}
