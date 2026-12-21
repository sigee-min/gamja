use contracts::{
    ObjectService,
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy},
    branch::{BranchId, BranchRef},
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FilesError, FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort,
        FilesNamespaceWritePort, FilesPropertyPort, FilesReadIoPort, FilesResult, FilesTreePort,
        FilesWriteIoPort, NameDirPage, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
    },
    rdb::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbDescribeResp,
        RdbError, RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult, RdbResultCap,
        RdbRoleAuthInfo, RdbRow, RdbSessionContext, RdbTxId, RdbValue,
    },
    sqs::{ListQueuesResp, SqsError},
    unified_view::{ProjectionId, ProjectionRef},
};
use model::{
    DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, PutOutcome, Result,
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

pub(super) struct RecordingObjects {
    group_tag: &'static str,
    pub(super) hits: Mutex<Vec<DatasetId>>,
    stored: Mutex<BTreeMap<(DatasetId, String), Vec<u8>>>,
}

impl RecordingObjects {
    pub(super) fn new(group_tag: &'static str) -> Arc<Self> {
        Arc::new(Self {
            group_tag,
            hits: Mutex::new(Vec::new()),
            stored: Mutex::new(BTreeMap::new()),
        })
    }

    fn load(&self, dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
        self.hits.lock().push(dataset);
        self.stored
            .lock()
            .get(&(dataset, key.to_owned()))
            .cloned()
            .ok_or(Error::NotFound)
    }
}

impl ObjectService for RecordingObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let bytes = self.load(dataset, key)?;
        let file_ref = FileReference {
            export_id: [7; 16],
            inode: 1,
            generation: 1,
            change: 1,
        };
        ObjectInfo::from_file(
            dataset,
            key.to_owned(),
            file_ref,
            bytes.len() as u64,
            None,
            self.group_tag.as_bytes().to_vec(),
            Some(1),
        )
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<PutOutcome> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        let stored_bytes = buf.len() as u64;
        self.hits.lock().push(dataset);
        self.stored.lock().insert((dataset, key.to_owned()), buf);
        Ok(PutOutcome::Committed {
            stored_bytes,
            info: self.head_object(dataset, key)?,
        })
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let bytes = self.load(object.dataset_id, &object.key)?;
        let start = offset as usize;
        let end = (start + length as usize).min(bytes.len());
        output.write_all(&bytes[start..end])?;
        Ok(())
    }

    fn delete_object(&self, dataset: DatasetId, key: &str, _: ObjectCondition) -> Result<()> {
        self.hits.lock().push(dataset);
        self.stored.lock().remove(&(dataset, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        _: &str,
        _: Option<&str>,
        _: usize,
    ) -> Result<ObjectPage> {
        self.hits.lock().push(dataset);
        Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        })
    }

    fn rename_object(&self, dataset: DatasetId, _: &str, _: &str) -> Result<()> {
        self.hits.lock().push(dataset);
        Ok(())
    }
}

pub(super) struct RecordingFiles {
    export_id: u64,
    pub(super) hits: AtomicUsize,
}

impl RecordingFiles {
    pub(super) fn new(export_id: u64) -> Arc<Self> {
        Arc::new(Self {
            export_id,
            hits: AtomicUsize::new(0),
        })
    }
}

macro_rules! stubs {
    ($ret:expr; $($name:ident($($arg:ty),*) -> $ty:ty;)*) => {
        $(fn $name(&self, $(_: $arg),*) -> FilesResult<$ty> { $ret })*
    };
}

impl FilesNamespaceReadPort for RecordingFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.hits.fetch_add(1, Ordering::Relaxed);
        Ok(FilesExportInfo {
            export_id: [self.export_id as u8; 16],
            root: self.export_id,
            dataset: self.export_id,
            write_batch_limit: None,
        })
    }
    fn readdir_plus(&self, dir: u64, after: u64, limit: usize) -> FilesResult<DirPage> {
        assert_eq!((dir, after, limit), (7, 8, 9));
        self.hits.fetch_add(1, Ordering::Relaxed);
        Ok(DirPage {
            entries: vec![],
            eof: true,
        })
    }
    stubs!(Err(FilesError::NotFound);
        getattr(u64) -> FileAttributes;
        lookup(u64, &str) -> u64;
        parent(u64) -> u64;
        readdir(u64, u64, usize) -> DirPage;
        readdir_names(u64, Option<&str>, usize) -> NameDirPage;
        readlink(u64) -> String;
    );
}

impl FilesNamespaceWritePort for RecordingFiles {
    stubs!(Err(FilesError::ReadOnly);
        create(u64, &str, FileKind, &FileSetAttributes, Option<[u8; 8]>) -> u64;
        remove(u64, &str) -> ();
        remove_checked(u64, &str, EntryCondition) -> ();
        rename(u64, &str, u64, &str) -> ();
        rename_checked(u64, &str, u64, &str, EntryCondition, EntryCondition) -> ();
        setattr(u64, &FileSetAttributes) -> ();
        link(u64, u64, &str) -> ();
    );
}

impl FilesHandlePort for RecordingFiles {
    stubs!(Ok(()); open(u64) -> (); close(u64) -> (););
}

impl FilesReadIoPort for RecordingFiles {
    stubs!(Ok(0);
        read(u64, u64, &mut [u8]) -> usize;
        read_version(u64, u64, u64, u64, &mut [u8]) -> usize;
    );
    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        assert_eq!(
            (inode, version, offset, length),
            (7, Some((2, 3)), 4, 70_000)
        );
        self.hits.fetch_add(1, Ordering::Relaxed);
        output.write_all(b"versioned")?;
        Ok(9)
    }
}

impl FilesWriteIoPort for RecordingFiles {
    fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
        Ok(())
    }
    stubs!(Err(FilesError::ReadOnly);
        write(u64, u64, &[u8]) -> usize;
        replace_file(
            u64, &str, EntryCondition, &[u8], Option<&[FileProperty]>, &mut dyn Read
        ) -> FileAttributes;
    );
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        assert_eq!((inode, generation, change, offset), (7, 2, 3, 4));
        assert_eq!(input, b"checked");
        self.hits.fetch_add(1, Ordering::Relaxed);
        Ok(input.len())
    }
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let got: Vec<_> = ops
            .iter()
            .map(|op| (op.inode, op.offset, op.data.as_slice()))
            .collect();
        assert_eq!(got, [(7, 4, b"abc".as_slice()), (8, 5, b"de".as_slice())]);
        self.hits.fetch_add(1, Ordering::Relaxed);
        Ok(vec![3, 2])
    }
}

impl FilesPropertyPort for RecordingFiles {
    stubs!(Ok(Vec::new()); properties_get(u64) -> Vec<FileProperty>;);
    stubs!(Err(FilesError::ReadOnly);
        properties_patch(u64, &str, EntryCondition, &[PropertyChange]) -> FileAttributes;
    );
    stubs!(Ok((None, Vec::new()));
        metadata_for_version(u64, u64, u64) -> (Option<[u8; 32]>, Vec<u8>);
    );
}

impl FilesTreePort for RecordingFiles {
    stubs!(Ok(1); tree_epoch() -> u64;);
    stubs!(Err(FilesError::ReadOnly);
        tree_edit(&TreeEditRequest, &AtomicBool) -> FileAttributes;
    );
}

pub(super) struct RecordingRdb {
    tag: &'static str,
    next_tx: AtomicU64,
    active_txs: Mutex<BTreeSet<RdbTxId>>,
}

impl RecordingRdb {
    pub(super) fn new(tag: &'static str, tx_base: u64) -> Arc<Self> {
        Arc::new(Self {
            tag,
            next_tx: AtomicU64::new(tx_base),
            active_txs: Mutex::new(BTreeSet::new()),
        })
    }

    fn finish_tx<'a>(
        &'a self,
        op: &'static str,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            if session.user == "fail_tx" {
                return Err(RdbError::internal(format!("{op} forced fail")));
            }
            if !self.active_txs.lock().remove(&tx_id) {
                return Err(RdbError::internal(format!(
                    "{op} tx {} missed group {}",
                    tx_id.0, self.tag
                )));
            }
            Ok(())
        })
    }
}

impl RdbPort for RecordingRdb {
    fn describe_statement<'a>(
        &'a self,
        _: &'a RdbSessionContext,
        _: &'a str,
        p: &'a [u32],
    ) -> RdbFuture<'a, RdbDescribeResp> {
        let param_oids = p.to_vec();
        Box::pin(async move {
            Ok(RdbDescribeResp {
                param_oids,
                columns: Vec::new(),
            })
        })
    }
    fn execute_statement_typed<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _: &'a str,
        _: &'a [RdbValue],
        _: &'a [u32],
        _: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async move {
            if let Some(tx) = session.tx_id
                && !self.active_txs.lock().contains(&tx)
            {
                return Err(RdbError::internal(format!(
                    "tx {} routed to wrong group {}",
                    tx.0, self.tag
                )));
            }
            Ok(RdbQueryResult {
                columns: Vec::new(),
                rows: vec![RdbRow {
                    values: vec![RdbValue::Text(self.tag.to_owned())],
                }],
                command_tag: RdbCommandTag::Select(1),
                rows_affected: 1,
                tx_id: session.tx_id,
                truncated: false,
            })
        })
    }
    fn batch_execute<'a>(
        &'a self,
        _: &'a RdbSessionContext,
        _: &'a str,
        _: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Ok(RdbBatchExecuteResp { results: vec![] }) })
    }
    fn begin_tx<'a>(
        &'a self,
        _: &'a RdbSessionContext,
        _: RdbIsolationLevel,
        _: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async move {
            let tx_id = RdbTxId(self.next_tx.fetch_add(1, Ordering::Relaxed));
            self.active_txs.lock().insert(tx_id);
            Ok(RdbBeginTxResp { tx_id })
        })
    }
    fn commit_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        self.finish_tx("commit", session, tx_id)
    }
    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        self.finish_tx("rollback", session, tx_id)
    }
    fn copy_in<'a>(
        &'a self,
        _: &'a RdbSessionContext,
        _: &'a str,
        _: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Ok(RdbQueryResult::empty(RdbCommandTag::Copy(0), None)) })
    }
    fn copy_out<'a>(
        &'a self,
        _: &'a RdbSessionContext,
        _: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async {
            Ok(RdbCopyOutResp {
                payload: vec![],
                rows_exported: 0,
            })
        })
    }
    fn get_role_auth_info<'a>(
        &'a self,
        _: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        Box::pin(async move {
            Ok(RdbRoleAuthInfo {
                role_name: role_name.to_owned(),
                can_login: true,
                is_superuser: false,
                has_rds_iam: true,
                scram_verifier: None,
            })
        })
    }
}

#[derive(Default)]
pub(super) struct RecordingGroupState {
    pub(super) sqs_queues: Mutex<BTreeMap<String, String>>,
    pub(super) sqs_frames: Mutex<Vec<Vec<u8>>>,
    pub(super) sqs_list_script: Mutex<VecDeque<std::result::Result<ListQueuesResp, SqsError>>>,
    pub(super) branches: Mutex<BTreeMap<BranchId, BranchRef>>,
    pub(super) projections: Mutex<BTreeMap<ProjectionId, ProjectionRef>>,
    pub(super) policies: Mutex<BTreeMap<String, AutoRagPolicy>>,
    pub(super) status_batches: Mutex<Vec<Vec<String>>>,
    pub(super) short_status_replies: Mutex<VecDeque<usize>>,
    pub(super) point_status_reads: AtomicUsize,
    pub(super) events: Mutex<Vec<Option<u64>>>,
    pub(super) autorag_calls: AtomicUsize,
    pub(super) autorag_dlq: Mutex<Vec<AutoRagDlqEntry>>,
    pub(super) autorag_script: Mutex<VecDeque<Result<contracts::auto_rag::rpc::AutoRagRpcResp>>>,
}
