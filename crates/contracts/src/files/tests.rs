use super::*;
use std::io::Read;

fn sample_attrs(mode: u32) -> FileAttributes {
    let t = |seconds, nanos| FileTime { seconds, nanos };
    FileAttributes {
        inode: 7,
        generation: 3,
        kind: FileKind::File,
        size: 128,
        mode,
        uid: 1000,
        gid: 1000,
        nlink: 1,
        change: 9,
        atime: t(10, 1),
        mtime: t(20, 2),
        ctime: t(30, 3),
        exclusive_verifier: Some([1; 8]),
    }
}

#[test]
fn file_set_attributes_preserves_serde_wire_compatibility() {
    let empty = FileSetAttributes::default();
    assert!(empty.is_empty());
    let empty_json = serde_json::to_string(&empty).unwrap();
    assert_eq!(empty_json, r#"{"atime_now":false,"mtime_now":false}"#);
    assert_eq!(
        serde_json::from_str::<FileSetAttributes>("{}").unwrap(),
        empty
    );

    let full = FileSetAttributes {
        size: Some(4096),
        mode: Some(0o750),
        uid: Some(1000),
        gid: Some(2000),
        atime: Some(FileTime {
            seconds: 1_700_000_000,
            nanos: 123_456_789,
        }),
        mtime: Some(FileTime {
            seconds: 1_700_000_100,
            nanos: 987_654_321,
        }),
        atime_now: true,
        mtime_now: true,
        symlink_target: Some("/target/path".to_owned()),
    };
    assert!(!full.is_empty());
    let encoded = serde_json::to_string(&full).unwrap();
    assert_eq!(
        serde_json::from_str::<FileSetAttributes>(&encoded).unwrap(),
        full
    );
    assert!(serde_json::from_str::<FileSetAttributes>(r#"{"unknown":true}"#).is_err());
}

#[test]
fn write_precondition_checks_generation_kind_and_posix_bits() {
    let attrs = sample_attrs(0o640);
    let pre = |generation, uid, gids: &[u32]| WritePrecondition {
        expected_generation: Some(generation),
        require_regular_file: true,
        caller_uid: Some(uid),
        caller_gids: gids.to_vec(),
    };
    assert_eq!(pre(3, 1000, &[1000]).check(&attrs), Ok(()));
    assert_eq!(pre(2, 1000, &[1000]).check(&attrs), Err(FilesError::Stale));
    assert_eq!(pre(3, 2000, &[1000]).check(&attrs), Err(FilesError::Access));
    assert_eq!(pre(3, 0, &[]).check(&sample_attrs(0o000)), Ok(()));
    let mut dir = attrs;
    dir.kind = FileKind::Directory;
    assert_eq!(
        pre(3, 1000, &[1000]).check(&dir),
        Err(FilesError::IsDirectory)
    );
}

#[test]
fn files_subports_compose_into_object_safe_files_port_and_arc_blanket() {
    struct StubPort;
    impl FilesNamespaceReadPort for StubPort {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(FilesExportInfo {
                export_id: [1; 16],
                root: 1,
                dataset: 7,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, _: u64) -> FilesResult<FileAttributes> {
            Ok(sample_attrs(0o644))
        }
        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn parent(&self, _: u64) -> FilesResult<u64> {
            Ok(1)
        }
        fn readdir(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: vec![],
                eof: true,
            })
        }
        fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<NameDirPage> {
            Ok(NameDirPage {
                directory: FileAttributes {
                    kind: FileKind::Directory,
                    ..sample_attrs(0o755)
                },
                entries: vec![],
                eof: true,
            })
        }
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
    }

    impl FilesNamespaceWritePort for StubPort {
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

    impl FilesHandlePort for StubPort {
        fn open(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesReadIoPort for StubPort {
        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }
        fn read_version(&self, _: u64, _: u64, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }
    }

    impl FilesWriteIoPort for StubPort {
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Ok(())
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
            _: Option<&[FileProperty]>,
            _: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Ok(vec![])
        }
        fn write_group_slices(&self, _: &[WriteSlice<'_>]) -> Result<Vec<usize>, WriteGroupError> {
            Err(WriteGroupError::rejected(0, FilesError::Stale))
        }
    }

    impl FilesPropertyPort for StubPort {
        fn properties_get(&self, _: u64) -> FilesResult<Vec<FileProperty>> {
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
            Ok((None, vec![]))
        }
    }
    impl FilesTreePort for StubPort {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(42)
        }
        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
    }

    let port: Arc<dyn FilesPort> = Arc::new(StubPort);
    let wrapped = Arc::new(port.clone());
    assert_eq!(
        (&*port as &dyn FilesNamespaceReadPort)
            .export_info()
            .unwrap()
            .dataset,
        7
    );
    assert_eq!(
        (&*port as &dyn FilesReadIoPort)
            .read(7, 0, &mut [0; 4])
            .unwrap(),
        0
    );
    assert!(
        (&*port as &dyn FilesPropertyPort)
            .properties_get(7)
            .unwrap()
            .is_empty()
    );
    assert_eq!((&*port as &dyn FilesTreePort).tree_epoch().unwrap(), 42);
    assert_eq!(wrapped.tree_epoch().unwrap(), 42);
    let writes = [WriteSlice {
        inode: 7,
        offset: 0,
        data: b"data",
        precondition: None,
    }];
    assert_eq!(
        FilesWriteIoPort::write_group_slices(&wrapped, &writes),
        Err(WriteGroupError::rejected(0, FilesError::Stale))
    );
}

#[test]
fn read_only_files_port_and_composed_segregated_port_work_with_delegation_macros() {
    struct ReadOnlyFiles;

    impl FilesNamespaceReadPort for ReadOnlyFiles {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(FilesExportInfo {
                export_id: [2; 16],
                root: 1,
                dataset: 11,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, _: u64) -> FilesResult<FileAttributes> {
            Ok(sample_attrs(0o444))
        }
        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Ok(7)
        }
        fn parent(&self, _: u64) -> FilesResult<u64> {
            Ok(1)
        }
        fn readdir(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: vec![],
                eof: true,
            })
        }
        fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<NameDirPage> {
            Ok(NameDirPage {
                directory: FileAttributes {
                    kind: FileKind::Directory,
                    ..sample_attrs(0o755)
                },
                entries: vec![],
                eof: true,
            })
        }
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Ok("target".into())
        }
    }

    impl FilesReadIoPort for ReadOnlyFiles {
        fn read(&self, _: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
            let data = b"hello";
            let start = (offset as usize).min(data.len());
            let n = (data.len() - start).min(output.len());
            output[..n].copy_from_slice(&data[start..start + n]);
            Ok(n)
        }
        fn read_version(
            &self,
            inode: u64,
            _: u64,
            _: u64,
            offset: u64,
            output: &mut [u8],
        ) -> FilesResult<usize> {
            self.read(inode, offset, output)
        }
    }

    struct GuardedReadOnly {
        inner: ReadOnlyFiles,
        allow: bool,
    }
    impl GuardedReadOnly {
        fn check(&self) -> FilesResult<()> {
            if self.allow {
                Ok(())
            } else {
                Err(FilesError::Access)
            }
        }
    }
    impl FilesNamespaceReadPort for GuardedReadOnly {
        crate::delegate_files_namespace_read_port!(self => guard self.check() => self.inner; all);
    }
    impl FilesReadIoPort for GuardedReadOnly {
        crate::delegate_files_read_io_port!(self => guard self.check() => self.inner; all);
    }

    fn inspect_ro<P: FilesNamespaceReadPort + FilesReadIoPort>(port: &P) -> (u64, Vec<u8>) {
        let ds = port.export_info().unwrap().dataset;
        let mut out = Vec::new();
        port.read_stream(7, None, 0, 5, &mut out).unwrap();
        (ds, out)
    }

    let ro = GuardedReadOnly {
        inner: ReadOnlyFiles,
        allow: true,
    };
    assert_eq!(inspect_ro(&ro), (11, b"hello".to_vec()));
    assert_eq!(inspect_ro(&Arc::new(ro)), (11, b"hello".to_vec()));
    let denied = GuardedReadOnly {
        inner: ReadOnlyFiles,
        allow: false,
    };
    assert_eq!(denied.export_info(), Err(FilesError::Access));
}

#[test]
fn files_error_model_mapping_round_trips_every_lossless_kind() {
    let lossless = [
        FilesError::NotFound,
        FilesError::Exists,
        FilesError::NotDirectory,
        FilesError::IsDirectory,
        FilesError::NotEmpty,
        FilesError::Stale,
        FilesError::invalid("bad name"),
        FilesError::Access,
        FilesError::NoSpace,
        FilesError::resource("inode limit"),
        FilesError::conflict("version changed"),
        FilesError::io("disk"),
    ];
    for error in lossless {
        let model = model::Error::from(error.clone());
        assert_eq!(FilesError::from(model), error);
    }
    for (lossy, back) in [
        (FilesError::Permission, FilesError::Access),
        (FilesError::ReadOnly, FilesError::Access),
    ] {
        assert_eq!(FilesError::from(model::Error::from(lossy)), back);
    }
}

#[test]
fn files_error_model_mapping_preserves_kinds_and_messages() {
    use model::{Error, ErrorKind};
    let cases = [
        (FilesError::NotFound, ErrorKind::NotFound, None),
        (
            FilesError::Exists,
            ErrorKind::Conflict,
            Some(FilesError::EXISTS_MESSAGE),
        ),
        (
            FilesError::NotEmpty,
            ErrorKind::Conflict,
            Some(FilesError::NOT_EMPTY_MESSAGE),
        ),
        (
            FilesError::Stale,
            ErrorKind::Conflict,
            Some(FilesError::STALE_MESSAGE),
        ),
        (
            FilesError::conflict("raced"),
            ErrorKind::Conflict,
            Some("raced"),
        ),
        (
            FilesError::NotDirectory,
            ErrorKind::InvalidArgument,
            Some(FilesError::NOT_DIRECTORY_MESSAGE),
        ),
        (
            FilesError::IsDirectory,
            ErrorKind::InvalidArgument,
            Some(FilesError::IS_DIRECTORY_MESSAGE),
        ),
        (
            FilesError::invalid("bad"),
            ErrorKind::InvalidArgument,
            Some("bad"),
        ),
        (FilesError::Permission, ErrorKind::Unauthorized, None),
        (FilesError::Access, ErrorKind::Unauthorized, None),
        (FilesError::ReadOnly, ErrorKind::Unauthorized, None),
        (
            FilesError::NoSpace,
            ErrorKind::ResourceExhausted,
            Some(FilesError::NO_SPACE_MESSAGE),
        ),
        (
            FilesError::resource("quota"),
            ErrorKind::ResourceExhausted,
            Some("quota"),
        ),
        (FilesError::io("disk"), ErrorKind::Io, None),
    ];
    for (files, kind, message) in cases {
        let error = Error::from(files);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.message(), message);
    }
    assert_eq!(
        FilesError::from(Error::Io(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "full"
        ))),
        FilesError::NoSpace
    );
    assert_eq!(
        FilesError::from(Error::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied"
        ))),
        FilesError::Access
    );
}

#[test]
fn model_mapping_matches_sentinels_exactly_and_denials_are_access() {
    use model::Error;
    assert_eq!(FilesError::from(Error::Unauthorized), FilesError::Access);
    for (message, embedded) in [
        (FilesError::EXISTS_MESSAGE, "projection 'p' already exists"),
        (
            FilesError::NOT_EMPTY_MESSAGE,
            "target directory is not empty",
        ),
        (FilesError::STALE_MESSAGE, "stale file handle on inode 7"),
    ] {
        assert_ne!(
            FilesError::from(Error::conflict(message)),
            FilesError::conflict(message)
        );
        assert_eq!(
            FilesError::from(Error::conflict(embedded)),
            FilesError::conflict(embedded)
        );
    }
    for embedded in [
        "parent inode is not a directory",
        "cannot read directory inode",
    ] {
        assert_eq!(
            FilesError::from(Error::InvalidArgument(embedded.into())),
            FilesError::invalid(embedded)
        );
    }
}

#[test]
fn stale_sentinel_conflict_maps_back_to_stale() {
    assert_eq!(
        FilesError::from(model::Error::conflict(FilesError::STALE_MESSAGE)),
        FilesError::Stale
    );
}

#[test]
fn write_group_error_json_shape_is_pinned() {
    let cases = [
        (
            WriteGroupError::Rejected {
                inode: 7,
                error: FilesError::Stale,
            },
            r#"{"kind":"rejected","inode":7,"error":{"code":"stale"}}"#,
        ),
        (
            WriteGroupError::Failed {
                error: FilesError::Io {
                    message: "disk".into(),
                },
            },
            r#"{"kind":"failed","error":{"code":"io","message":"disk"}}"#,
        ),
    ];
    for (error, json) in cases {
        assert_eq!(serde_json::to_string(&error).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<WriteGroupError>(json).unwrap(),
            error
        );
    }
    assert!(
        serde_json::from_str::<WriteGroupError>(
            r#"{"kind":"failed","error":{"code":"stale"},"x":1}"#
        )
        .is_err()
    );
}

#[test]
fn write_group_error_map_error_preserves_classification() {
    let rejected = WriteGroupError::rejected(9, FilesError::Stale).map_error(|e| e.to_string());
    assert_eq!(
        rejected,
        WriteGroupError::Rejected {
            inode: 9,
            error: FilesError::Stale.to_string(),
        }
    );
    let failed = WriteGroupError::failed(FilesError::NoSpace).map_error(|_| 28u32);
    assert_eq!(failed, WriteGroupError::Failed { error: 28 });
    assert_eq!(failed.into_error(), 28);
}

#[test]
fn dir_entry_attrs_serde_compatibility_and_readdir_plus_forwarding() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let bare = DirEntry {
        cookie: 1,
        name: "alpha".into(),
        inode: 7,
        attrs: None,
    };
    let bare_json = serde_json::to_string(&bare).unwrap();
    assert_eq!(bare_json, r#"{"cookie":1,"name":"alpha","inode":7}"#);
    assert_eq!(serde_json::from_str::<DirEntry>(&bare_json).unwrap(), bare);

    let enriched = DirEntry {
        attrs: Some(sample_attrs(0o644)),
        ..bare
    };
    let enriched_json = serde_json::to_string(&enriched).unwrap();
    assert!(enriched_json.contains("\"attrs\""));
    assert_eq!(
        serde_json::from_str::<DirEntry>(&enriched_json).unwrap(),
        enriched
    );

    struct CountingReadPort {
        readdir_calls: AtomicUsize,
        readdir_plus_calls: AtomicUsize,
    }
    impl FilesNamespaceReadPort for CountingReadPort {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(FilesExportInfo {
                export_id: [3; 16],
                root: 1,
                dataset: 1,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, _: u64) -> FilesResult<FileAttributes> {
            Ok(sample_attrs(0o644))
        }
        fn lookup(&self, _: u64, _: &str) -> FilesResult<u64> {
            Ok(7)
        }
        fn parent(&self, _: u64) -> FilesResult<u64> {
            Ok(1)
        }
        fn readdir(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
            self.readdir_calls.fetch_add(1, Ordering::Relaxed);
            Ok(DirPage {
                entries: vec![DirEntry {
                    cookie: 1,
                    name: "alpha".into(),
                    inode: 7,
                    attrs: None,
                }],
                eof: true,
            })
        }
        fn readdir_plus(&self, _: u64, _: u64, _: usize) -> FilesResult<DirPage> {
            self.readdir_plus_calls.fetch_add(1, Ordering::Relaxed);
            Ok(DirPage {
                entries: vec![DirEntry {
                    cookie: 1,
                    name: "alpha".into(),
                    inode: 7,
                    attrs: Some(sample_attrs(0o644)),
                }],
                eof: true,
            })
        }
        fn readdir_names(&self, _: u64, _: Option<&str>, _: usize) -> FilesResult<NameDirPage> {
            Ok(NameDirPage {
                directory: FileAttributes {
                    kind: FileKind::Directory,
                    ..sample_attrs(0o755)
                },
                entries: vec![],
                eof: true,
            })
        }
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
    }
    impl FilesNamespaceWritePort for CountingReadPort {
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
    let direct = Arc::new(CountingReadPort {
        readdir_calls: AtomicUsize::new(0),
        readdir_plus_calls: AtomicUsize::new(0),
    });
    let page = FilesNamespaceReadPort::readdir_plus(direct.as_ref(), 1, 0, 16).unwrap();
    assert_eq!(page.entries[0].attrs, Some(sample_attrs(0o644)));
    let page = FilesNamespaceReadPort::readdir_plus(&direct, 1, 0, 16).unwrap();
    assert_eq!(page.entries[0].attrs, Some(sample_attrs(0o644)));
    assert_eq!(direct.readdir_plus_calls.load(Ordering::Relaxed), 2);
    assert_eq!(direct.readdir_calls.load(Ordering::Relaxed), 0);
}
