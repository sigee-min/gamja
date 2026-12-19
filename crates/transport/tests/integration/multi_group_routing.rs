mod recorders {
    use contracts::{
        ObjectService,
        auto_rag::AutoRagPolicy,
        branch::{BranchId, BranchRef},
        files::{
            DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
            FilesError, FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort,
            FilesNamespaceWritePort, FilesPropertyPort, FilesReadIoPort, FilesResult,
            FilesTreePort, FilesWriteIoPort, NameDirPage, PropertyChange, TreeEditRequest,
            WriteGroupError, WriteOp,
        },
        rdb::{
            RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbError,
            RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult, RdbResultCap, RdbRoleAuthInfo,
            RdbRow, RdbSessionContext, RdbTxId, RdbValue,
        },
        unified_view::{ProjectionId, ProjectionRef},
    };
    use model::{
        DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, PutOutcome,
        Result,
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
        pub(super) hits: Arc<Mutex<Vec<DatasetId>>>,
        stored: Mutex<BTreeMap<(DatasetId, String), Vec<u8>>>,
    }

    impl RecordingObjects {
        pub(super) fn new(group_tag: &'static str) -> Arc<Self> {
            Arc::new(Self {
                group_tag,
                hits: Arc::new(Mutex::new(Vec::new())),
                stored: Mutex::new(BTreeMap::new()),
            })
        }
    }

    impl ObjectService for RecordingObjects {
        fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
            self.hits.lock().push(dataset);
            let bytes = self
                .stored
                .lock()
                .get(&(dataset, key.to_owned()))
                .cloned()
                .ok_or(Error::NotFound)?;
            ObjectInfo::from_file(
                dataset,
                key.to_owned(),
                FileReference {
                    export_id: [7; 16],
                    inode: 1,
                    generation: 1,
                    change: 1,
                },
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
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<PutOutcome> {
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            self.put_object_bytes(dataset, key, &buf, condition, metadata)
        }

        fn put_object_bytes(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &[u8],
            _condition: ObjectCondition,
            _metadata: &[u8],
        ) -> Result<PutOutcome> {
            self.hits.lock().push(dataset);
            self.stored
                .lock()
                .insert((dataset, key.to_owned()), input.to_vec());
            self.head_object(dataset, key)
                .map(|info| PutOutcome::Committed {
                    stored_bytes: input.len() as u64,
                    info,
                })
        }

        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            self.hits.lock().push(object.dataset_id);
            let bytes = self
                .stored
                .lock()
                .get(&(object.dataset_id, object.key.clone()))
                .cloned()
                .ok_or(Error::NotFound)?;
            let start = offset as usize;
            let end = (start + length as usize).min(bytes.len());
            output.write_all(&bytes[start..end])?;
            Ok(())
        }

        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            _condition: ObjectCondition,
        ) -> Result<()> {
            self.hits.lock().push(dataset);
            self.stored.lock().remove(&(dataset, key.to_owned()));
            Ok(())
        }

        fn list_objects(
            &self,
            dataset: DatasetId,
            _prefix: &str,
            _after: Option<&str>,
            _limit: usize,
        ) -> Result<ObjectPage> {
            self.hits.lock().push(dataset);
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }

        fn rename_object(&self, dataset: DatasetId, _src: &str, _dst: &str) -> Result<()> {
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
        fn getattr(&self, _inode: u64) -> FilesResult<FileAttributes> {
            Err(FilesError::NotFound)
        }
        fn lookup(&self, _dir: u64, _name: &str) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn parent(&self, _inode: u64) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn readdir(&self, _dir: u64, _after: u64, _limit: usize) -> FilesResult<DirPage> {
            Err(FilesError::NotFound)
        }
        fn readdir_plus(&self, dir: u64, after: u64, limit: usize) -> FilesResult<DirPage> {
            assert_eq!((dir, after, limit), (7, 8, 9));
            self.hits.fetch_add(1, Ordering::Relaxed);
            Ok(DirPage {
                entries: vec![],
                eof: true,
            })
        }
        fn readdir_names(
            &self,
            _dir: u64,
            _after: Option<&str>,
            _limit: usize,
        ) -> FilesResult<NameDirPage> {
            Err(FilesError::NotFound)
        }
        fn readlink(&self, _inode: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
    }

    impl FilesNamespaceWritePort for RecordingFiles {
        fn create(
            &self,
            _dir: u64,
            _name: &str,
            _kind: FileKind,
            _attrs: &FileSetAttributes,
            _excl: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Err(FilesError::ReadOnly)
        }
        fn remove(&self, _dir: u64, _name: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn remove_checked(&self, _dir: u64, _name: &str, _cond: EntryCondition) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename(&self, _sd: u64, _s: &str, _td: u64, _t: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename_checked(
            &self,
            _sd: u64,
            _s: &str,
            _td: u64,
            _t: &str,
            _sc: EntryCondition,
            _tc: EntryCondition,
        ) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn setattr(&self, _inode: u64, _attrs: &FileSetAttributes) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn link(&self, _inode: u64, _dir: u64, _name: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
    }

    impl FilesHandlePort for RecordingFiles {
        fn open(&self, _inode: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _inode: u64) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesReadIoPort for RecordingFiles {
        fn read(&self, _inode: u64, _offset: u64, _out: &mut [u8]) -> FilesResult<usize> {
            Ok(0)
        }
        fn read_version(
            &self,
            _inode: u64,
            _gen: u64,
            _chg: u64,
            _offset: u64,
            _out: &mut [u8],
        ) -> FilesResult<usize> {
            Ok(0)
        }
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
        fn commit(&self, _inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
            Ok(())
        }
        fn write(&self, _inode: u64, _offset: u64, _input: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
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
        fn replace_file(
            &self,
            _parent: u64,
            _name: &str,
            _cond: EntryCondition,
            _meta: &[u8],
            _props: Option<&[FileProperty]>,
            _input: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            assert_eq!(ops.len(), 2);
            assert_eq!(
                (ops[0].inode, ops[0].offset, ops[0].data.as_slice()),
                (7, 4, &b"abc"[..])
            );
            assert_eq!(
                (ops[1].inode, ops[1].offset, ops[1].data.as_slice()),
                (8, 5, &b"de"[..])
            );
            self.hits.fetch_add(1, Ordering::Relaxed);
            Ok(vec![3, 2])
        }
    }

    impl FilesPropertyPort for RecordingFiles {
        fn properties_get(&self, _inode: u64) -> FilesResult<Vec<FileProperty>> {
            Ok(Vec::new())
        }
        fn properties_patch(
            &self,
            _parent: u64,
            _name: &str,
            _cond: EntryCondition,
            _changes: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn metadata_for_version(
            &self,
            _inode: u64,
            _gen: u64,
            _chg: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Ok((None, Vec::new()))
        }
    }

    impl FilesTreePort for RecordingFiles {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(1)
        }
        fn tree_edit(
            &self,
            _req: &TreeEditRequest,
            _cancel: &AtomicBool,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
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
    }

    impl RdbPort for RecordingRdb {
        fn execute_statement_capped<'a>(
            &'a self,
            session: &'a RdbSessionContext,
            _sql: &'a str,
            _params: &'a [RdbValue],
            _result_cap: Option<RdbResultCap>,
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
            _session: &'a RdbSessionContext,
            _sql: &'a str,
            _param_sets: &'a [Vec<RdbValue>],
        ) -> RdbFuture<'a, RdbBatchExecuteResp> {
            Box::pin(async move {
                Ok(RdbBatchExecuteResp {
                    results: Vec::new(),
                })
            })
        }

        fn begin_tx<'a>(
            &'a self,
            _session: &'a RdbSessionContext,
            _isolation: RdbIsolationLevel,
            _read_only: bool,
        ) -> RdbFuture<'a, RdbBeginTxResp> {
            Box::pin(async move {
                let tx_id = RdbTxId(self.next_tx.fetch_add(1, Ordering::Relaxed));
                self.active_txs.lock().insert(tx_id);
                Ok(RdbBeginTxResp { tx_id })
            })
        }

        fn commit_tx<'a>(
            &'a self,
            _session: &'a RdbSessionContext,
            tx_id: RdbTxId,
        ) -> RdbFuture<'a, ()> {
            Box::pin(async move {
                if !self.active_txs.lock().remove(&tx_id) {
                    return Err(RdbError::internal(format!(
                        "commit tx {} missed group {}",
                        tx_id.0, self.tag
                    )));
                }
                Ok(())
            })
        }

        fn rollback_tx<'a>(
            &'a self,
            _session: &'a RdbSessionContext,
            tx_id: RdbTxId,
        ) -> RdbFuture<'a, ()> {
            Box::pin(async move {
                if !self.active_txs.lock().remove(&tx_id) {
                    return Err(RdbError::internal(format!(
                        "rollback tx {} missed group {}",
                        tx_id.0, self.tag
                    )));
                }
                Ok(())
            })
        }

        fn copy_in<'a>(
            &'a self,
            _session: &'a RdbSessionContext,
            _sql: &'a str,
            _payload: &'a [u8],
        ) -> RdbFuture<'a, RdbQueryResult> {
            Box::pin(async move { Ok(RdbQueryResult::empty(RdbCommandTag::Copy(0), None)) })
        }

        fn copy_out<'a>(
            &'a self,
            _session: &'a RdbSessionContext,
            _sql: &'a str,
        ) -> RdbFuture<'a, RdbCopyOutResp> {
            Box::pin(async move {
                Ok(RdbCopyOutResp {
                    payload: Vec::new(),
                    rows_exported: 0,
                })
            })
        }

        fn get_role_auth_info<'a>(
            &'a self,
            _cluster: &'a str,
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
        pub(super) branches: Mutex<BTreeMap<BranchId, BranchRef>>,
        pub(super) projections: Mutex<BTreeMap<ProjectionId, ProjectionRef>>,
        pub(super) policies: Mutex<BTreeMap<String, AutoRagPolicy>>,
        pub(super) status_batches: Mutex<Vec<Vec<String>>>,
        pub(super) short_status_replies: Mutex<VecDeque<usize>>,
        pub(super) point_status_reads: AtomicUsize,
        pub(super) events: Mutex<Vec<Option<u64>>>,
    }
}

mod dispatch {
    use super::recorders::RecordingGroupState;
    use bytes::Bytes;
    use contracts::{
        auto_rag::{
            AutoRagPolicy, AutoRagStatusReply,
            rpc::{
                AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp, MAX_AUTORAG_STATUS_BATCH,
                decode_autorag_rpc_req, encode_autorag_rpc_resp,
            },
        },
        branch::{BranchRef, BranchStatus},
        branch_rpc::{
            BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, decode_branch_rpc_req,
            encode_branch_rpc_resp,
        },
        projection_rpc::{
            MountedProjection, PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq,
            ProjectionRpcResp, decode_projection_rpc_req, encode_projection_rpc_resp,
        },
        sqs::{
            CreateQueueResp, GetQueueAttributesResp, GetQueueUrlResp, ListQueuesResp,
            SendMessageResp, SqsError, SqsOperation, SqsRpcRequest, SqsRpcResponse,
            decode_rpc_request, encode_rpc_response,
        },
        unified_view::ProjectionRef,
    };
    use model::{Error, Result};
    use std::{
        collections::BTreeMap,
        sync::{Arc, atomic::Ordering},
    };
    use transport::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter, RpcServiceExtension,
        ext_rpc::{PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ},
    };

    struct SyncFnHandler<F>(F);

    impl<F> CustomRouteHandler for SyncFnHandler<F>
    where
        F: Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
    {
        fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
            let out = (self.0)(&ctx.body).map(Bytes::from);
            Box::pin(async move { out })
        }
    }

    fn register_routes<'a>(
        router: &mut MultiplexRouter,
        paths: impl IntoIterator<Item = &'a str>,
        handler: impl Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<()> {
        let handler: Arc<dyn CustomRouteHandler> = Arc::new(SyncFnHandler(handler));
        for path in paths {
            router.register(ExtensionRoute::new(
                path,
                ExtensionRbacPolicy::AnyAuthenticatedPeer,
                Arc::clone(&handler),
            ))?;
        }
        Ok(())
    }

    fn register_sqs(
        router: &mut MultiplexRouter,
        tag: &'static str,
        state: Arc<RecordingGroupState>,
    ) -> Result<()> {
        let paths = [
            SqsOperation::CreateQueue,
            SqsOperation::GetQueueUrl,
            SqsOperation::GetQueueAttributes,
            SqsOperation::ListQueues,
            SqsOperation::SendMessage,
        ]
        .map(SqsOperation::rpc_path);
        register_routes(router, paths, move |body| {
            let req = decode_rpc_request(body)?;
            let mut queues = state.sqs_queues.lock();
            let missing = || SqsRpcResponse::SqsErr(SqsError::non_existent_queue());
            let resp = match req {
                SqsRpcRequest::CreateQueue(r) => {
                    let url = format!("https://sqs.local/{}/{}", r.namespace, r.queue_name);
                    let arn = format!("arn:aws:sqs:us-east-1:{}:{}", r.namespace, r.queue_name);
                    queues.insert(url.clone(), arn.clone());
                    SqsRpcResponse::CreateQueue(CreateQueueResp {
                        queue_url: url,
                        queue_arn: arn,
                    })
                }
                SqsRpcRequest::GetQueueUrl(r) => {
                    let url = format!("https://sqs.local/{}/{}", r.namespace, r.queue_name);
                    if queues.contains_key(&url) {
                        SqsRpcResponse::GetQueueUrl(GetQueueUrlResp { queue_url: url })
                    } else {
                        missing()
                    }
                }
                SqsRpcRequest::GetQueueAttributes(r) => {
                    if queues.contains_key(&r.queue_url) {
                        SqsRpcResponse::GetQueueAttributes(GetQueueAttributesResp {
                            generation: 1,
                            revision: 1,
                            attributes: BTreeMap::from([("GroupTag".into(), tag.into())]),
                        })
                    } else {
                        missing()
                    }
                }
                SqsRpcRequest::SendMessage(r) => {
                    if queues.contains_key(&r.queue_url) {
                        SqsRpcResponse::SendMessage(SendMessageResp {
                            message_id: format!("msg-{tag}"),
                            md5_of_message_body: "0".repeat(32),
                            ..Default::default()
                        })
                    } else {
                        missing()
                    }
                }
                SqsRpcRequest::ListQueues(_) => SqsRpcResponse::ListQueues(ListQueuesResp {
                    queue_urls: queues.keys().cloned().collect(),
                    next_token: None,
                }),
                _ => SqsRpcResponse::Ack,
            };
            drop(queues);
            encode_rpc_response(&resp)
        })
    }

    fn register_branch(
        router: &mut MultiplexRouter,
        state: Arc<RecordingGroupState>,
    ) -> Result<()> {
        register_routes(router, [PATH_BRANCH_CALL], move |body| {
            let req = decode_branch_rpc_req(body)?;
            let mut branches = state.branches.lock();
            let resp = match req {
                BranchRpcReq::CreateBranch(r) => {
                    let bref = BranchRef {
                        branch_id: r.branch_id.clone(),
                        parent_branch: r.parent_branch,
                        scope: r.scope,
                        base_generation: 1,
                        base_timestamp_ms: 1,
                        created_at_ms: 1,
                        overlay_key_count: 0,
                        status: BranchStatus::Active,
                        owner: r.owner,
                    };
                    branches.insert(r.branch_id, bref.clone());
                    BranchRpcResp::CreatedBranch(bref)
                }
                BranchRpcReq::GetBranch(id) => BranchRpcResp::Branch(branches.get(&id).cloned()),
                BranchRpcReq::ListBranches { .. } => {
                    BranchRpcResp::Branches(branches.values().cloned().collect())
                }
                _ => BranchRpcResp::Unit,
            };
            drop(branches);
            encode_branch_rpc_resp(&resp)
        })
    }

    fn register_projection(
        router: &mut MultiplexRouter,
        state: Arc<RecordingGroupState>,
    ) -> Result<()> {
        register_routes(
            router,
            [PATH_PROJECTION_READ, PATH_PROJECTION_WRITE],
            move |body| {
                let req = decode_projection_rpc_req(body)?;
                let mut projections = state.projections.lock();
                let resp = match req {
                    ProjectionRpcReq::Origin(_) | ProjectionRpcReq::CreateOverlay(..) => {
                        return Err(Error::Unauthorized);
                    }
                    ProjectionRpcReq::Inspect(id) => ProjectionRpcResp::Inspect(
                        projections.get(&id).cloned().map(|projection| {
                            Box::new(MountedProjection {
                                projection,
                                incarnation: 1,
                            })
                        }),
                    ),
                    ProjectionRpcReq::DeleteBound(r, 1) => {
                        projections
                            .remove(&r.projection_id)
                            .ok_or(Error::NotFound)?;
                        ProjectionRpcResp::Unit
                    }
                    ProjectionRpcReq::Delete(_) | ProjectionRpcReq::DeleteBound(..) => {
                        return Err(Error::conflict("stale incarnation"));
                    }
                    ProjectionRpcReq::Create(r) => {
                        let pref = ProjectionRef {
                            projection_id: r.spec.projection_id.clone(),
                            export_path: r.spec.export_path,
                            source: r.spec.source,
                            mode: r.spec.mode,
                            rbac: r.spec.rbac,
                            file_count: 0,
                            dir_count: 1,
                            total_bytes: 0,
                            copied_bytes: 0,
                            created_at_ms: 1,
                        };
                        projections.insert(r.spec.projection_id, pref.clone());
                        ProjectionRpcResp::Create(pref)
                    }
                    ProjectionRpcReq::Get(id) => {
                        ProjectionRpcResp::Get(projections.get(&id).cloned())
                    }
                    ProjectionRpcReq::List => {
                        ProjectionRpcResp::List(projections.values().cloned().collect())
                    }
                };
                drop(projections);
                encode_projection_rpc_resp(&resp)
            },
        )
    }

    fn register_autorag(
        router: &mut MultiplexRouter,
        state: Arc<RecordingGroupState>,
    ) -> Result<()> {
        register_routes(
            router,
            [PATH_AUTORAG_READ, PATH_AUTORAG_EVENT, PATH_AUTORAG_ADMIN],
            move |body| {
                let req = decode_autorag_rpc_req(body)?;
                let mut policies = state.policies.lock();
                let read_status = |policies: &BTreeMap<String, AutoRagPolicy>, policy_id: &str| {
                    policies.get(policy_id).cloned().map(|policy| {
                        Box::new(AutoRagStatusReply {
                            policy,
                            stats: Default::default(),
                            dlq_entries: Vec::new(),
                            dlq_next_cursor: None,
                        })
                    })
                };
                let resp = match req {
                    AutoRagRpcReq::UpsertPolicy(p) => {
                        policies.insert(p.policy_id.clone(), p);
                        AutoRagRpcResp::Unit
                    }
                    AutoRagRpcReq::GetStatus { policy_id } => {
                        state.point_status_reads.fetch_add(1, Ordering::Relaxed);
                        AutoRagRpcResp::Status(read_status(&policies, &policy_id))
                    }
                    AutoRagRpcReq::GetStatuses { policy_ids } => {
                        assert!((1..=MAX_AUTORAG_STATUS_BATCH).contains(&policy_ids.len()));
                        state.status_batches.lock().push(policy_ids.clone());
                        if policy_ids.iter().any(|id| id == "rag-read-error") {
                            return Err(Error::InvalidArgument("status read failed".into()));
                        }
                        match state.short_status_replies.lock().pop_front() {
                            Some(1) => {
                                AutoRagRpcResp::Status(read_status(&policies, &policy_ids[0]))
                            }
                            prefix => AutoRagRpcResp::Statuses(
                                policy_ids
                                    .iter()
                                    .take(prefix.unwrap_or(policy_ids.len()))
                                    .map(|id| read_status(&policies, id))
                                    .collect(),
                            ),
                        }
                    }
                    AutoRagRpcReq::ListPolicies => {
                        AutoRagRpcResp::Policies(policies.values().cloned().collect())
                    }
                    AutoRagRpcReq::EnqueueEvent {
                        dataset_hint_id, ..
                    } => {
                        state.events.lock().push(dataset_hint_id);
                        AutoRagRpcResp::Unit
                    }
                    AutoRagRpcReq::QueueStats => AutoRagRpcResp::QueueStats(AutoRagQueueStats {
                        enqueued_total: state.events.lock().len() as u64,
                        ..Default::default()
                    }),
                    _ => AutoRagRpcResp::Unit,
                };
                drop(policies);
                encode_autorag_rpc_resp(&resp)
            },
        )
    }

    pub(super) struct GroupMockExtension {
        pub(super) tag: &'static str,
        pub(super) state: Arc<RecordingGroupState>,
    }

    impl RpcServiceExtension for GroupMockExtension {
        fn name(&self) -> &str {
            "multi-group-mock"
        }

        fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
            register_sqs(router, self.tag, Arc::clone(&self.state))?;
            register_branch(router, Arc::clone(&self.state))?;
            register_projection(router, Arc::clone(&self.state))?;
            register_autorag(router, Arc::clone(&self.state))
        }
    }
}

mod checks {
    use super::recorders::{RecordingFiles, RecordingGroupState, RecordingObjects};
    use contracts::{
        ObjectService,
        auto_rag::{
            AutoRagPolicy,
            rpc::{AutoRagRpcReq, AutoRagRpcResp, MAX_AUTORAG_STATUS_BATCH},
        },
        branch::{BranchId, BranchOwner, BranchScope, CreateBranchReq},
        branch_rpc::{BranchRpcReq, BranchRpcResp},
        controller::ReplicaGroupRecord,
        events::{CloudEvent, EventSeverity},
        files::{FilesNamespaceReadPort, FilesReadIoPort, FilesWriteIoPort, WriteSlice},
        projection::DeleteProjectionReq,
        projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
        rdb::{RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
        replication::{ReplicaGroupId, ReplicaId},
        sqs::{
            CreateQueueReq, GetQueueAttributesReq, GetQueueUrlReq, ListQueuesReq, SendMessageReq,
            SqsPort,
        },
        unified_view::{
            CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode,
            ProjectionRbacScope, ProjectionSource,
        },
    };
    use model::{DatasetId, Error, ObjectCondition, Result};
    use std::{
        collections::BTreeSet,
        net::{Ipv4Addr, SocketAddr},
        sync::{Arc, atomic::Ordering},
    };
    use transport::{AgentEndpoint, AgentPool, AutoRagClient};

    pub(super) fn verify_objects(
        pool: &AgentPool,
        primary_addr: SocketAddr,
        obj_a: &RecordingObjects,
        obj_b: &RecordingObjects,
    ) -> Result<()> {
        let objects = pool.pooled_objects(None, Some("user"))?;
        let mut obj_groups_seen = BTreeSet::new();
        for ds_id in 1..=32u64 {
            let ds = DatasetId(ds_id);
            let put = objects
                .put_object_bytes(ds, "k", b"payload", ObjectCondition::Any, &[])?
                .into_info();
            let head = objects.head_object(ds, "k")?;
            assert_eq!(put.application_metadata, head.application_metadata);
            let expected_tag =
                if pool.group_endpoint_for_key(&ds.0.to_be_bytes())?.address == primary_addr {
                    b"group-a".as_slice()
                } else {
                    b"group-b".as_slice()
                };
            assert_eq!(head.application_metadata.as_slice(), expected_tag);
            obj_groups_seen.insert(head.application_metadata);
        }
        assert_eq!(
            obj_groups_seen.len(),
            2,
            "DatasetIds must distribute across both groups"
        );
        assert!(!obj_a.hits.lock().is_empty() && !obj_b.hits.lock().is_empty());
        Ok(())
    }

    pub(super) fn verify_files(
        pool: &AgentPool,
        primary_addr: SocketAddr,
        files_a: &RecordingFiles,
        files_b: &RecordingFiles,
    ) -> Result<()> {
        let base_files = pool.pooled_files(None);
        let mut roots_seen = BTreeSet::new();
        for ds_id in 1..=32u64 {
            let ds = DatasetId(ds_id);
            let info = base_files.for_dataset(ds).export_info().unwrap();
            let expected_root =
                if pool.group_endpoint_for_key(&ds.0.to_be_bytes())?.address == primary_addr {
                    101
                } else {
                    202
                };
            assert_eq!(info.root, expected_root);
            roots_seen.insert(info.root);
        }
        assert_eq!(
            roots_seen.len(),
            2,
            "Files datasets must distribute across both groups"
        );
        assert!(
            files_a.hits.load(Ordering::Relaxed) > 0 && files_b.hits.load(Ordering::Relaxed) > 0
        );

        // Exercise specialized calls through both Arc and the live pooled client.
        let files = Arc::new(base_files.for_dataset(DatasetId(1)));
        let hits = || files_a.hits.load(Ordering::Relaxed) + files_b.hits.load(Ordering::Relaxed);
        let before = hits();
        assert!(files.readdir_plus(7, 8, 9).unwrap().eof);
        let mut out = Vec::new();
        assert_eq!(
            files
                .read_stream(7, Some((2, 3)), 4, 70_000, &mut out)
                .unwrap(),
            9
        );
        assert_eq!(out, b"versioned");
        assert_eq!(files.write_checked(7, 2, 3, 4, b"checked").unwrap(), 7);
        assert_eq!(
            files
                .write_group_slices(&[
                    WriteSlice {
                        inode: 7,
                        offset: 4,
                        data: b"abc",
                        precondition: None
                    },
                    WriteSlice {
                        inode: 8,
                        offset: 5,
                        data: b"de",
                        precondition: None
                    },
                ])
                .unwrap(),
            [3, 2]
        );
        assert_eq!(hits() - before, 4);
        Ok(())
    }

    pub(super) fn verify_sqs(
        rt: &tokio::runtime::Runtime,
        pool: &AgentPool,
        state_a: &RecordingGroupState,
        state_b: &RecordingGroupState,
    ) -> Result<()> {
        let sqs = pool.sqs_client()?;
        rt.block_on(async {
            let mut expected_urls = BTreeSet::new();
            for i in 0..20 {
                let name = format!("orders-queue-{i}");
                let created = sqs
                    .create_queue(&CreateQueueReq {
                        namespace: "root".into(),
                        queue_name: name.clone(),
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                let fetched = sqs
                    .get_queue_url(&GetQueueUrlReq {
                        namespace: "root".into(),
                        queue_name: name,
                        queue_owner_aws_account_id: None,
                    })
                    .await
                    .unwrap();
                assert_eq!(created.queue_url, fetched.queue_url);
                let sent = sqs
                    .send_message(&SendMessageReq {
                        queue_url: created.queue_url.clone(),
                        message_body: "hello".into(),
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                let attrs = sqs
                    .get_queue_attributes(&GetQueueAttributesReq {
                        queue_url: created.queue_url.clone(),
                        attribute_names: vec!["All".into()],
                    })
                    .await
                    .unwrap();
                assert_eq!(
                    format!("msg-{}", attrs.attributes["GroupTag"]),
                    sent.message_id
                );
                expected_urls.insert(created.queue_url);
            }
            assert!(
                !state_a.sqs_queues.lock().is_empty() && !state_b.sqs_queues.lock().is_empty(),
                "SQS queues must distribute across both leaders"
            );
            let listed = sqs
                .list_queues(&ListQueuesReq {
                    namespace: "root".into(),
                    ..Default::default()
                })
                .await
                .unwrap();
            let listed_set: BTreeSet<String> = listed.queue_urls.into_iter().collect();
            assert_eq!(listed_set, expected_urls);
        });
        Ok(())
    }

    pub(super) fn verify_rdb(
        rt: &tokio::runtime::Runtime,
        pool: &AgentPool,
        ep_a: &AgentEndpoint,
        ep_b: &AgentEndpoint,
        groups: &[ReplicaGroupRecord],
    ) -> Result<()> {
        let rdb = pool.rdb_client()?;
        rt.block_on(async {
            let mut rdb_groups = BTreeSet::new();
            for i in 0..20 {
                let mut session = RdbSessionContext {
                    cluster: "prod".into(),
                    database: format!("app_db_{i}"),
                    ..Default::default()
                };
                let beg = rdb
                    .begin_tx(&session, RdbIsolationLevel::ReadCommitted, false)
                    .await
                    .unwrap();
                session.tx_id = Some(beg.tx_id);
                if i == 0 {
                    // Mid-tx topology update adding a 3rd group must NOT break tx affinity!
                    let ep_c = AgentEndpoint {
                        node_id: "agent-g3".into(),
                        replica_id: Some(ReplicaId([3; 16])),
                        address: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                        is_primary: false,
                        ready: true,
                    };
                    let mut expanded_groups = groups.to_vec();
                    expanded_groups.push(ReplicaGroupRecord {
                        group_id: ReplicaGroupId([3; 16]),
                        leader_replica: ReplicaId([3; 16]),
                        members: vec![ReplicaId([3; 16])],
                        ..groups[0].clone()
                    });
                    pool.replace_topology(
                        2,
                        vec![ep_a.clone(), ep_b.clone(), ep_c],
                        &expanded_groups,
                    )
                    .unwrap();
                }
                let res = rdb
                    .execute_statement(&session, "SELECT 1", &[])
                    .await
                    .unwrap();
                if let RdbValue::Text(tag) = &res.rows[0].values[0] {
                    rdb_groups.insert(tag.clone());
                }
                if i % 2 == 0 {
                    rdb.commit_tx(&session, beg.tx_id).await.unwrap();
                } else {
                    rdb.rollback_tx(&session, beg.tx_id).await.unwrap();
                }
                if i == 0 {
                    pool.replace_topology(3, vec![ep_a.clone(), ep_b.clone()], groups)
                        .unwrap();
                }
            }
            assert_eq!(
                rdb_groups.len(),
                2,
                "RDB databases must distribute across both leaders"
            );
        });
        Ok(())
    }

    pub(super) fn verify_branches(
        pool: &AgentPool,
        state_a: &RecordingGroupState,
        state_b: &RecordingGroupState,
    ) -> Result<()> {
        let branch_cli = pool.branch_client()?;
        for i in 0..16 {
            let id = BranchId::parse(format!("feat/b-{i}"))?;
            branch_cli.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
                branch_id: id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("photos".into()),
                as_of: None,
                owner: None,
            }))?;
            let fetched = branch_cli.call(&BranchRpcReq::GetBranch(id))?;
            assert!(matches!(fetched, BranchRpcResp::Branch(Some(_))));
        }
        assert!(!state_a.branches.lock().is_empty() && !state_b.branches.lock().is_empty());
        let BranchRpcResp::Branches(all_branches) =
            branch_cli.call(&BranchRpcReq::ListBranches { scope: None })?
        else {
            panic!("expected Branches");
        };
        assert_eq!(all_branches.len(), 16);
        let mut duplicate = state_a.branches.lock().values().next().unwrap().clone();
        duplicate.owner = Some(BranchOwner::parse("v1 https://issuer root sub bob")?);
        let id = duplicate.branch_id.clone();
        assert!(
            state_b
                .branches
                .lock()
                .insert(id.clone(), duplicate)
                .is_none()
        );
        assert!(matches!(
            branch_cli.call(&BranchRpcReq::ListBranches { scope: None }),
            Err(Error::Conflict(_))
        ));
        state_b.branches.lock().remove(&id);
        Ok(())
    }

    pub(super) fn verify_projections(
        pool: &AgentPool,
        state_a: &RecordingGroupState,
        state_b: &RecordingGroupState,
    ) -> Result<()> {
        let proj_cli = pool.projection_client()?;
        for i in 0..16 {
            let pid = ProjectionId::parse(format!("proj-{i}"))?;
            proj_cli.call(&ProjectionRpcReq::Create(Box::new(
                CreateProjectionReq::new(MountProjectionSpec {
                    projection_id: pid.clone(),
                    export_path: format!("/mnt/p-{i}"),
                    source: ProjectionSource::S3Bucket {
                        bucket: "photos".into(),
                        prefix: String::new(),
                    },
                    mode: ProjectionMode::ReadOnly,
                    rbac: ProjectionRbacScope {
                        owner_principal: "alice".into(),
                        allowed_principals: Vec::new(),
                        allow_read_roles: Vec::new(),
                        allow_write_roles: Vec::new(),
                        read_only_for_non_owners: true,
                    },
                    entries: Vec::new(),
                }),
            )))?;
            assert!(matches!(
                proj_cli.call(&ProjectionRpcReq::Get(pid))?,
                ProjectionRpcResp::Get(Some(_))
            ));
        }
        assert!(!state_a.projections.lock().is_empty() && !state_b.projections.lock().is_empty());
        let ProjectionRpcResp::List(all_projs) = proj_cli.call(&ProjectionRpcReq::List)? else {
            panic!("expected ProjectionList");
        };
        assert_eq!(all_projs.len(), 16);
        let id = all_projs[0].projection_id.clone();
        let ProjectionRpcResp::Inspect(Some(mount)) =
            proj_cli.call(&ProjectionRpcReq::Inspect(id.clone()))?
        else {
            panic!("missing projection")
        };
        assert_eq!(mount.projection, all_projs[0]);
        assert_eq!(mount.incarnation, 1);
        let delete = DeleteProjectionReq {
            projection_id: id.clone(),
        };
        assert!(matches!(
            proj_cli.call(&ProjectionRpcReq::DeleteBound(delete.clone(), 2)),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            proj_cli.call(&ProjectionRpcReq::DeleteBound(delete, mount.incarnation))?,
            ProjectionRpcResp::Unit
        );
        assert_eq!(
            proj_cli.call(&ProjectionRpcReq::Get(id))?,
            ProjectionRpcResp::Get(None)
        );
        Ok(())
    }

    pub(super) fn verify_autorag(
        pool: &AgentPool,
        primary_addr: SocketAddr,
        state_a: &RecordingGroupState,
        state_b: &RecordingGroupState,
    ) -> Result<()> {
        let rag_cli = pool.autorag_client()?;
        for i in 0..16 {
            let policy_id = format!("policy-{i}");
            rag_cli.call(&AutoRagRpcReq::UpsertPolicy(AutoRagPolicy {
                source_owner: None,
                binding: None,
                policy_id: policy_id.clone(),
                source_bucket: "docs".into(),
                prefix_filter: String::new(),
                target_table: "rag_chunks".into(),
                vector_index_name: None,
                sparse_index_name: None,
                chunk_tokens: 512,
                chunk_overlap: 64,
                sparse_bm25: true,
                provider_dims: None,
                provider_id: None,
                include_prefixes: Vec::new(),
                include_suffixes: Vec::new(),
                max_object_bytes: 1 << 20,
                enabled: true,
                created_at_ms: 1,
                updated_at_ms: 1,
            }))?;
            assert!(matches!(
                rag_cli.call(&AutoRagRpcReq::GetStatus { policy_id })?,
                AutoRagRpcResp::Status(Some(_))
            ));
            rag_cli.call(&AutoRagRpcReq::EnqueueEvent {
                event: CloudEvent::new(
                    format!("ev-{i}"),
                    "s3",
                    "s3.put",
                    1,
                    format!("docs/doc-{i}.txt"),
                    EventSeverity::Info,
                    serde_json::json!({}),
                ),
                dataset_hint_id: Some(i as u64 + 1),
            })?;
        }
        assert!(!state_a.policies.lock().is_empty() && !state_b.policies.lock().is_empty());
        assert!(!state_a.events.lock().is_empty() && !state_b.events.lock().is_empty());
        let AutoRagRpcResp::Policies(all_policies) = rag_cli.call(&AutoRagRpcReq::ListPolicies)?
        else {
            panic!("expected Policies");
        };
        assert_eq!(all_policies.len(), 16);
        let AutoRagRpcResp::QueueStats(stats) = rag_cli.call(&AutoRagRpcReq::QueueStats)? else {
            panic!("expected QueueStats");
        };
        assert_eq!(stats.enqueued_total, 16);
        verify_autorag_status_batches(pool, primary_addr, state_a, state_b, &all_policies[0])?;
        verify_autorag_status_batch_continuations(&rag_cli, state_a)
    }

    fn verify_autorag_status_batches(
        pool: &AgentPool,
        primary_addr: SocketAddr,
        first: &RecordingGroupState,
        second: &RecordingGroupState,
        template: &AutoRagPolicy,
    ) -> Result<()> {
        // Seed directly so the test measures read calls without issuing 1,024 writes.
        const CATALOG_SIZE: usize = 1024;
        first.policies.lock().clear();
        second.policies.lock().clear();
        for index in (0..CATALOG_SIZE).rev() {
            let policy_id = format!("rag-batch-{index:04}");
            let endpoint =
                pool.group_endpoint_for_key(format!("autorag\0{policy_id}").as_bytes())?;
            let owner = if endpoint.address == primary_addr {
                first
            } else {
                second
            };
            owner.policies.lock().insert(
                policy_id.clone(),
                AutoRagPolicy {
                    policy_id,
                    ..template.clone()
                },
            );
        }
        let client = pool.autorag_client()?;
        let AutoRagRpcResp::Policies(policies) = client.call(&AutoRagRpcReq::ListPolicies)? else {
            panic!("expected Policies");
        };
        let mut policy_ids: Vec<_> = policies
            .into_iter()
            .map(|policy| policy.policy_id)
            .collect();
        assert_eq!(policy_ids.len(), CATALOG_SIZE);
        let deleted_id = &policy_ids[CATALOG_SIZE / 2];
        first.policies.lock().remove(deleted_id);
        second.policies.lock().remove(deleted_id);
        let point_reads_before = first.point_status_reads.load(Ordering::Relaxed)
            + second.point_status_reads.load(Ordering::Relaxed);

        let AutoRagRpcResp::Statuses(statuses) = client.call(&AutoRagRpcReq::GetStatuses {
            policy_ids: policy_ids.clone(),
        })?
        else {
            panic!("expected Statuses");
        };
        let first_batches = first.status_batches.lock();
        let second_batches = second.status_batches.lock();
        assert!(!first_batches.is_empty() && !second_batches.is_empty());
        assert_eq!(
            first_batches
                .iter()
                .chain(second_batches.iter())
                .map(Vec::len)
                .sum::<usize>(),
            CATALOG_SIZE
        );
        assert!(
            first_batches.len() + second_batches.len()
                <= CATALOG_SIZE.div_ceil(MAX_AUTORAG_STATUS_BATCH) + 1
        );
        drop(first_batches);
        drop(second_batches);
        assert_eq!(
            first.point_status_reads.load(Ordering::Relaxed)
                + second.point_status_reads.load(Ordering::Relaxed),
            point_reads_before,
        );
        assert_eq!(statuses.len(), CATALOG_SIZE);
        for (expected, status) in policy_ids.iter().zip(statuses) {
            assert_eq!(
                status.as_ref().map(|reply| &reply.policy.policy_id),
                (expected != deleted_id).then_some(expected),
            );
        }

        policy_ids.push("rag-read-error".into());
        assert!(matches!(
            client.call(&AutoRagRpcReq::GetStatuses { policy_ids }),
            Err(Error::InvalidArgument(message)) if message.as_ref() == "status read failed"
        ));
        Ok(())
    }

    fn verify_autorag_status_batch_continuations(
        client: &AutoRagClient,
        owner: &RecordingGroupState,
    ) -> Result<()> {
        // All five IDs route to the same agent, including the two deleted below.
        let policy_ids = {
            let mut policies = owner.policies.lock();
            let ids: Vec<_> = policies.keys().take(5).cloned().collect();
            assert_eq!(ids.len(), 5);
            policies.remove(&ids[1]);
            policies.remove(&ids[4]);
            ids
        };
        owner.status_batches.lock().clear();
        owner.short_status_replies.lock().extend([2, 1]);
        let point_reads = owner.point_status_reads.load(Ordering::Relaxed);

        let AutoRagRpcResp::Statuses(statuses) = client.call(&AutoRagRpcReq::GetStatuses {
            policy_ids: policy_ids.clone(),
        })?
        else {
            panic!("expected combined Statuses");
        };

        assert_eq!(
            *owner.status_batches.lock(),
            [
                policy_ids.clone(),
                policy_ids[2..].to_vec(),
                policy_ids[3..].to_vec()
            ],
        );
        assert_eq!(
            statuses
                .iter()
                .map(|status| status.as_ref().map(|reply| &reply.policy.policy_id))
                .collect::<Vec<_>>(),
            [
                Some(&policy_ids[0]),
                None,
                Some(&policy_ids[2]),
                Some(&policy_ids[3]),
                None
            ],
        );
        assert_eq!(
            owner.point_status_reads.load(Ordering::Relaxed),
            point_reads
        );
        Ok(())
    }
}

use crate::common::TestCerts;
use contracts::{
    controller::ReplicaGroupRecord,
    rdb::RdbPort,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use dispatch::GroupMockExtension;
use model::Result;
use pki::PeerRole;
use recorders::{RecordingFiles, RecordingGroupState, RecordingObjects, RecordingRdb};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, FilesServices, MultiplexServices, ObjectServices,
    RdbRpcExtension, ServerConfig, ServerHandle,
};

struct LeaderNode {
    server: ServerHandle,
    endpoint: AgentEndpoint,
    objects: Arc<RecordingObjects>,
    files: Arc<RecordingFiles>,
    state: Arc<RecordingGroupState>,
}

fn start_leader(
    certs: &TestCerts,
    node_id: &str,
    tag: &'static str,
    export_id: u64,
    tx_base: u64,
    replica_byte: u8,
    is_primary: bool,
) -> Result<LeaderNode> {
    let cert = certs.issue(PeerRole::Agent, node_id)?;
    let objects = RecordingObjects::new(tag);
    let files = RecordingFiles::new(export_id);
    let rdb = RecordingRdb::new(tag, tx_base);
    let state = Arc::new(RecordingGroupState::default());
    let svcs = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("user", objects.clone()))
        .with_files(FilesServices::single(files.clone()))
        .with_extension(&RdbRpcExtension::new(rdb as Arc<dyn RdbPort>))?
        .with_extension(&GroupMockExtension {
            tag,
            state: Arc::clone(&state),
        })?;
    let server = cert.serve(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
    )?;
    let endpoint = AgentEndpoint {
        node_id: node_id.into(),
        replica_id: Some(ReplicaId([replica_byte; 16])),
        address: server.address(),
        is_primary,
        ready: true,
    };
    Ok(LeaderNode {
        server,
        endpoint,
        objects,
        files,
        state,
    })
}

fn group_record(group_byte: u8, leader_byte: u8) -> ReplicaGroupRecord {
    ReplicaGroupRecord {
        group_id: ReplicaGroupId([group_byte; 16]),
        leader_replica: ReplicaId([leader_byte; 16]),
        term: AuthorityTerm(1),
        members: vec![ReplicaId([leader_byte; 16])],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    }
}

fn build_pool(
    certs: &TestCerts,
    role: PeerRole,
    cn: &str,
    ep_a: &AgentEndpoint,
    ep_b: &AgentEndpoint,
    groups: &[ReplicaGroupRecord],
) -> Result<AgentPool> {
    let bundle = certs.issue(role, cn)?;
    let pool = AgentPool::new(
        vec![ep_a.clone(), ep_b.clone()],
        AgentPoolConfig::mtls(&bundle.ca_pem, &bundle.cert_pem, &bundle.key_pem)?,
    )?;
    // 1-group / 0-group fast path resolves zero-overhead to primary.
    assert!(!pool.is_multi_group());
    assert_eq!(pool.group_endpoint_for_key(b"any")?.address, ep_a.address);
    assert_eq!(pool.all_group_leader_endpoints()?.len(), 1);

    pool.replace_topology(1, vec![ep_a.clone(), ep_b.clone()], groups)?;
    assert!(pool.is_multi_group());
    assert_eq!(pool.all_group_leader_endpoints()?.len(), 2);
    Ok(pool)
}

#[test]
fn multi_replica_group_sharded_routing_distributes_deterministically_across_leaders() -> Result<()>
{
    let certs = TestCerts::new("multi-group-routing-ca")?;
    let leader_a = start_leader(&certs, "agent-g1", "group-a", 101, 1_000, 1, true)?;
    let leader_b = start_leader(&certs, "agent-g2", "group-b", 202, 2_000, 2, false)?;
    let groups = [group_record(1, 1), group_record(2, 2)];
    let mk_pool = |role, cn| {
        build_pool(
            &certs,
            role,
            cn,
            &leader_a.endpoint,
            &leader_b.endpoint,
            &groups,
        )
    };
    let primary_addr = leader_a.endpoint.address;

    let console_pool = mk_pool(PeerRole::Console, "console-1")?;
    checks::verify_objects(
        &console_pool,
        primary_addr,
        &leader_a.objects,
        &leader_b.objects,
    )?;

    let nfs_pool = mk_pool(PeerRole::GatewayNfs, "gw-nfs-1")?;
    checks::verify_files(&nfs_pool, primary_addr, &leader_a.files, &leader_b.files)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let sqs_pool = mk_pool(PeerRole::GatewaySqs, "gw-sqs-1")?;
    checks::verify_sqs(&rt, &sqs_pool, &leader_a.state, &leader_b.state)?;

    let rdb_pool = mk_pool(PeerRole::GatewayRdb, "gw-rdb-1")?;
    checks::verify_rdb(
        &rt,
        &rdb_pool,
        &leader_a.endpoint,
        &leader_b.endpoint,
        &groups,
    )?;

    checks::verify_branches(&console_pool, &leader_a.state, &leader_b.state)?;
    checks::verify_projections(&console_pool, &leader_a.state, &leader_b.state)?;
    checks::verify_autorag(
        &console_pool,
        primary_addr,
        &leader_a.state,
        &leader_b.state,
    )?;

    leader_a.server.shutdown()?;
    leader_b.server.shutdown()?;
    Ok(())
}
