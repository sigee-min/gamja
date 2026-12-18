mod failover;
mod operations;
use super::{
    ReconcileReport, SagaFaultAction, SagaFaultPoint, StackBranchDeps, StackBranchService,
};
use crate::{
    catalog::{AgentBranchRpc, BranchObjectRouter, Catalog, MicroStoreBranchRouter},
    runtime::microstore_routing::{MicroStoreObjectRouter, MicroStoreTableRouter},
    table_runtime::TableRuntimeConfig,
};
use contracts::{
    ObjectService,
    branch::{AsOfPoint, BranchSelector},
    branch_cow::{
        BRANCH_ANCHOR_PREFIX, BRANCH_HIST_PREFIX, BRANCH_META_PREFIX, BRANCH_OVERLAY_PREFIX,
        BRANCH_STATE_PREFIX,
    },
    branch_rpc::{StackBranchRpcReq, StackBranchRpcResp},
    branch_stack::{
        CreateStackReq, DeleteStackReq, ListStackReq, MemberService, MemberSpec, PageReq,
        STACK_SAGA_LEASE_MS, StackAuthContext, StackBranchError, StackBranchPort, StackState,
    },
    containers::{Create as CreateContainer, Directory, Kind as ContainerKind, UploadActivity},
    slab::SlabPort,
    table::{
        AttributeType, AttributeValue, DistanceMetric, GetItemReq, Item, KeyAttribute, KeyScalar,
        KeySchema, PlatformTableEnsurePort, ProvisionedThroughput, PutItemReq, QuantizationKind,
        ReturnValues, TableBranchContext, TableKey, TablePort, TableSpec, VectorIndexSpec,
        VectorQueryReq,
    },
};
use model::{DatasetId, Error, ObjectCondition, Result, time::Clock};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};
use transport::BranchRpcHandler;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct FakeClock(AtomicU64);
impl FakeClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }
    fn advance(&self, delta_ms: u64) -> u64 {
        self.0.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }
}

pub(in crate::catalog) struct K4Parts {
    workers: crate::lifecycle::ApprovalWorkers,
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    table_router: Arc<MicroStoreTableRouter>,
    pub(in crate::catalog) branch_router: Arc<MicroStoreBranchRouter>,
    objects: Arc<BranchObjectRouter>,
    slab: Arc<dyn SlabPort>,
    stack: Arc<StackBranchService>,
}

pub(in crate::catalog) struct K4Fixture {
    parts: Option<K4Parts>,
    root: std::path::PathBuf,
    clock: Arc<FakeClock>,
    _dir: tempfile::TempDir,
}

impl std::ops::Deref for K4Fixture {
    type Target = K4Parts;

    fn deref(&self) -> &Self::Target {
        self.parts
            .as_ref()
            .expect("K4Fixture parts must be initialized")
    }
}

impl K4Fixture {
    pub(in crate::catalog) fn tables(&self) -> Arc<MicroStoreTableRouter> {
        self.table_router.clone()
    }

    pub(in crate::catalog) fn open_new(start_ms: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let clock = FakeClock::new(start_ms);
        let parts = Self::open_at(&root, Arc::clone(&clock), None);
        Self {
            parts: Some(parts),
            root,
            clock,
            _dir: dir,
        }
    }

    fn open_at(
        root: &Path,
        clock: Arc<FakeClock>,
        fault_hook: Option<super::SagaFaultHook>,
    ) -> K4Parts {
        Self::open_at_with_clock(root, clock, fault_hook, None)
    }

    fn open_at_with_clock(
        root: &Path,
        clock: Arc<FakeClock>,
        fault_hook: Option<super::SagaFaultHook>,
        decision_clock: Option<Arc<dyn Clock>>,
    ) -> K4Parts {
        let fabric = Arc::new(
            replication::slab::SlabFabric::open_embedded_image(
                root.join("slabs.img"),
                volume::block_container::MIN_CONTAINER_CAPACITY,
                None,
            )
            .unwrap(),
        );
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        let disks: Vec<DiskSpec> = (0..4)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: root.join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let mut store_cfg = MicroStoreConfig::default();
        if let Some(decision_clock) = decision_clock {
            store_cfg.runtime_profile.decision_clock = decision_clock;
        }
        let router = Arc::new(
            MicroStoreRouter::open_with_fabric(store_cfg, disks, 16 << 20, Some(fabric)).unwrap(),
        );
        assert_eq!(router.shards().len(), 4);
        let workers = {
            let shards_guard = router.shards();
            let owner_specs: Vec<(&pool::approval::Owner, usize)> = shards_guard
                .iter()
                .map(|shard| (shard.owner.as_ref(), 1))
                .collect();
            crate::lifecycle::ApprovalWorkers::start(&owner_specs).unwrap()
        };
        let config = toml::from_str("devices = []").unwrap();
        let catalog = Catalog::open(
            Arc::clone(&router.primary_shard().owner),
            Arc::clone(&router),
            &config,
            None,
            Arc::new(NoUploads),
        )
        .unwrap();
        let table_router = Arc::new(MicroStoreTableRouter::new(
            Arc::clone(&router),
            TableRuntimeConfig::default(),
            Arc::clone(&slab),
            None,
        ));
        let branch_router = Arc::new(MicroStoreBranchRouter::new(
            Arc::clone(&router),
            Arc::clone(&catalog),
            Arc::clone(&table_router),
        ));
        let local_objects: Arc<dyn ObjectService> =
            Arc::new(MicroStoreObjectRouter::new(Arc::clone(&router)));
        let objects = Arc::new(BranchObjectRouter::with_microstore(
            local_objects,
            Arc::clone(&router),
        ));
        let table_port: Arc<dyn TablePort> = Arc::clone(&table_router) as Arc<dyn TablePort>;
        let ensure_port: Arc<dyn PlatformTableEnsurePort> =
            Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>;
        let mut svc = StackBranchService::new(StackBranchDeps {
            branch_router: Arc::clone(&branch_router),
            catalog: Arc::clone(&catalog),
            table_router: Arc::clone(&table_router),
            table_port,
            ensure_port,
        })
        .with_clock(clock as Arc<dyn Clock>);
        if let Some(hook) = fault_hook {
            svc = svc.with_fault_hook(hook);
        }
        K4Parts {
            workers,
            router,
            catalog,
            table_router,
            branch_router,
            objects,
            slab,
            stack: Arc::new(svc),
        }
    }

    pub(in crate::catalog) fn reopen_clean(&mut self) {
        let root = self.root.clone();
        let clock = Arc::clone(&self.clock);
        // Shut down approval workers & drop every pre-crash storage owner before reopening
        // on-disk images, matching a freshly restarted process.
        if let Some(mut parts) = self.parts.take() {
            let slab_weak = Arc::downgrade(&parts.slab);
            let router_weak = Arc::downgrade(&parts.router);
            let table_router_weak = Arc::downgrade(&parts.table_router);
            // Match node shutdown: detach cached table runtimes before joining approval workers.
            parts.table_router.shutdown();
            parts
                .workers
                .shutdown()
                .expect("pre-crash approval workers must stop cleanly");
            drop(parts);
            assert!(
                slab_weak.strong_count() == 0
                    && router_weak.strong_count() == 0
                    && table_router_weak.strong_count() == 0,
                "reopen_clean requires all pre-crash handles to be dropped (slab={}, router={}, table_router={})",
                slab_weak.strong_count(),
                router_weak.strong_count(),
                table_router_weak.strong_count(),
            );
        }

        self.parts = Some(Self::open_at(&root, clock, None));
    }

    fn create_bucket(&self, name: &str) -> DatasetId {
        self.catalog
            .create(CreateContainer {
                kind: ContainerKind::Bucket,
                name: name.to_owned(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })
            .unwrap();
        self.catalog.bucket(name).unwrap()
    }

    fn create_kv_table(&self, name: &str) -> contracts::table::TableId {
        self.table_router
            .create_table(&TableSpec {
                name: name.to_owned(),
                ownership: contracts::table::TableOwnership::user("root"),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                lsis: Vec::new(),
                gsis: Vec::new(),
                vector_indexes: Vec::new(),
                sparse_indexes: Vec::new(),
                payload_indexes: Vec::new(),
                multi_vector_indexes: Vec::new(),
                ttl: None,
                throughput: ProvisionedThroughput {
                    read_capacity_units: 0,
                    write_capacity_units: 0,
                },
                created_at_ms: 0,
                incarnation: 0,
                stream_specification: None,
            })
            .unwrap()
            .id
    }

    fn create_vector_table(&self, name: &str) -> contracts::table::TableId {
        self.table_router
            .create_table(&Self::vector_spec(name))
            .unwrap()
            .id
    }

    fn vector_spec(name: &str) -> TableSpec {
        TableSpec {
            name: name.to_owned(),
            ownership: contracts::table::TableOwnership::user("root"),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: vec![VectorIndexSpec {
                name: "emb_idx".into(),
                vector_attr: "emb".into(),
                dimension: 4,
                metric: DistanceMetric::Cosine,
                quantization: QuantizationKind::Float32,
                nlist: 1,
            }],
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 0,
                write_capacity_units: 0,
            },
            created_at_ms: 0,
            incarnation: 0,
            stream_specification: None,
        }
    }

    fn put_table_str(&self, table_id: contracts::table::TableId, pk: &str, val: &str) {
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S(pk.to_owned()));
        item.insert("val".into(), AttributeValue::S(val.to_owned()));
        self.table_router
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    fn put_vector_item(&self, table_id: contracts::table::TableId, pk: &str, emb: Vec<f32>) {
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S(pk.to_owned()));
        item.insert("emb".into(), AttributeValue::V(emb));
        self.table_router
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    fn read_object_bytes(&self, ds: DatasetId, key: &str) -> Result<Vec<u8>> {
        let reply = self.objects.open_read(ds, key).ok_or(Error::NotFound)??;
        let mut buf = Vec::new();
        reply.body.copy(0, reply.object.size, &mut buf)?;
        Ok(buf)
    }

    fn kv_key_set_across_all_shards(&self) -> BTreeSet<(u32, Vec<u8>)> {
        let mut keys = BTreeSet::new();
        for shard in self.router.shards().iter() {
            let snap = shard.raw_store().snapshot().unwrap();
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page = snap.scan_prefix(b"", cursor.as_deref(), 128).unwrap();
                for (k, _) in &page.entries {
                    keys.insert((shard.shard_id, k.clone()));
                }
                let Some(next) = page.next_cursor.clone() else {
                    break;
                };
                cursor = Some(next);
            }
        }
        keys
    }
}

fn alice_ctx() -> StackAuthContext {
    alice_in("https://issuer.test", "root", "us-east-1")
}

fn alice_in(issuer: &str, account: &str, region: &str) -> StackAuthContext {
    StackAuthContext::new(
        "alice",
        contracts::branch::BranchOwner::parse(format!("v1 {issuer} {account} sub alice")).unwrap(),
        region,
    )
}

#[test]
fn ac1_stack_point_in_time_isolation_across_s3_table_and_vector_k4() {
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let bucket_ds = fx.create_bucket("photos");
    let orders_tid = fx.create_kv_table("orders");
    let vec_tid = fx.create_vector_table("embeddings");

    // Pre-branch writes on `main`.
    fx.objects
        .put_object_bytes(
            bucket_ds,
            "doc.txt",
            b"v1-before",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    fx.put_table_str(orders_tid, "ord-1", "v1-before");
    fx.put_vector_item(vec_tid, "vec-1", vec![1.0, 0.0, 0.0, 0.0]);

    fx.clock.advance(1_000);
    let ctx = alice_ctx();
    let created = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "snap-1".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "photos"),
                    MemberSpec::new(MemberService::Table, "orders"),
                    MemberSpec::new(MemberService::Vector, "embeddings"),
                ],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap();

    assert_eq!(created.state, StackState::Ready);
    assert_eq!(created.members.len(), 3);
    assert_eq!(created.arn, "arn:gamja:branch:us-east-1:root:stack/snap-1");
    for member in &created.members {
        assert_eq!(
            member.base_timestamp_ms, created.as_of_ms,
            "every member base_timestamp_ms must equal stack.as_of_ms"
        );
    }

    // Post-as_of writes to `main` across all three services.
    fx.clock.advance(2_000);
    fx.objects
        .put_object_bytes(bucket_ds, "after.txt", b"v2-new", ObjectCondition::Any, &[])
        .unwrap();
    fx.objects
        .put_object_bytes(
            bucket_ds,
            "doc.txt",
            b"v2-overwritten",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    fx.put_table_str(orders_tid, "ord-2", "v2-new");
    fx.put_table_str(orders_tid, "ord-1", "v2-overwritten");
    fx.put_vector_item(vec_tid, "vec-2", vec![0.0, 1.0, 0.0, 0.0]);

    // Verify S3 member branch isolation.
    let s3_member = created
        .members
        .iter()
        .find(|m| m.service == MemberService::S3)
        .unwrap();
    let s3_sel = BranchSelector {
        branch_name: Some(s3_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let br_doc = filesystem::objects::encode_branch_object_key(&s3_sel, "doc.txt").unwrap();
    let br_after = filesystem::objects::encode_branch_object_key(&s3_sel, "after.txt").unwrap();
    assert_eq!(
        fx.read_object_bytes(bucket_ds, &br_doc).unwrap(),
        b"v1-before"
    );
    assert!(matches!(
        fx.objects.head_object(bucket_ds, &br_after),
        Err(Error::NotFound)
    ));
    let br_prefix = filesystem::objects::encode_branch_object_key(&s3_sel, "").unwrap();
    let br_list = fx
        .objects
        .list_objects(bucket_ds, &br_prefix, None, 32)
        .unwrap();
    assert_eq!(br_list.objects.len(), 1);
    assert!(br_list.objects[0].key.ends_with("doc.txt"));

    // Verify Table member branch isolation.
    let tbl_member = created
        .members
        .iter()
        .find(|m| m.service == MemberService::Table)
        .unwrap();
    let tbl_rt = fx.table_router.engine_for_table(orders_tid).unwrap();
    let tbl_ctx = TableBranchContext {
        branch_name: Some(tbl_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let ord1 = tbl_rt
        .engine()
        .get_item_branch(
            &GetItemReq {
                table_id: orders_tid,
                key: TableKey {
                    pk: KeyScalar::String("ord-1".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&tbl_ctx),
        )
        .unwrap()
        .item
        .expect("ord-1 must exist on branch");
    assert_eq!(
        ord1.get("val"),
        Some(&AttributeValue::S("v1-before".into()))
    );
    let ord2 = tbl_rt
        .engine()
        .get_item_branch(
            &GetItemReq {
                table_id: orders_tid,
                key: TableKey {
                    pk: KeyScalar::String("ord-2".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&tbl_ctx),
        )
        .unwrap()
        .item;
    assert!(
        ord2.is_none(),
        "post-as_of table write must be invisible on branch"
    );

    // Verify Vector table member branch isolation (point get + vector search).
    let vec_member = created
        .members
        .iter()
        .find(|m| m.service == MemberService::Vector)
        .unwrap();
    let vec_rt = fx.table_router.engine_for_table(vec_tid).unwrap();
    let vec_ctx = TableBranchContext {
        branch_name: Some(vec_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let v2 = vec_rt
        .engine()
        .get_item_branch(
            &GetItemReq {
                table_id: vec_tid,
                key: TableKey {
                    pk: KeyScalar::String("vec-2".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&vec_ctx),
        )
        .unwrap()
        .item;
    assert!(
        v2.is_none(),
        "post-as_of vector item must be invisible on branch"
    );
    let vq = vec_rt
        .engine()
        .vector_query_branch(
            &VectorQueryReq {
                table_id: vec_tid,
                index_name: "emb_idx".into(),
                partition_key: None,
                vector: vec![0.0, 1.0, 0.0, 0.0],
                top_k: 5,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: true,
                include_vector: false,
                include_item: true,
            },
            Some(&vec_ctx),
        )
        .unwrap();
    assert!(
        vq.hits.iter().all(|h| {
            h.item.as_ref().and_then(|item| item.get("pk"))
                != Some(&AttributeValue::S("vec-2".into()))
        }),
        "post-as_of vector must not appear in branch vector_query"
    );

    // List with prefix & cursor pagination + /v1/branch/stack RPC round-trip.
    fx.stack
        .create(
            &ctx,
            CreateStackReq {
                name: "snap-2".into(),
                members: vec![MemberSpec::new(MemberService::S3, "photos")],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap();
    let page1 = fx
        .stack
        .list(
            &ctx,
            ListStackReq {
                prefix: Some("snap-".into()),
                page: PageReq {
                    limit: Some(1),
                    cursor: None,
                },
            },
        )
        .unwrap();
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].name, "snap-1");
    assert!(page1.next_cursor.is_some());
    let page2 = fx
        .stack
        .list(
            &ctx,
            ListStackReq {
                prefix: Some("snap-".into()),
                page: PageReq {
                    limit: Some(1),
                    cursor: page1.next_cursor,
                },
            },
        )
        .unwrap();
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].name, "snap-2");
    assert!(page2.next_cursor.is_none());

    // Verify AgentBranchRpc::handle_stack_branch delegates cleanly.
    let rpc = AgentBranchRpc::new(
        Arc::clone(&fx.branch_router),
        Arc::clone(&fx.slab),
        Arc::clone(&fx.table_router),
        Arc::new(crate::table_runtime::AgentAutoRagRpc::new(Arc::clone(
            &fx.table_router,
        ))),
        None,
        Arc::clone(&fx.stack),
    );
    match rpc
        .handle_stack_branch(StackBranchRpcReq::Get {
            ctx: ctx.clone(),
            name: "snap-1".into(),
        })
        .unwrap()
    {
        StackBranchRpcResp::Stack(Ok(s)) => assert_eq!(s.name, "snap-1"),
        other => panic!("unexpected RPC reply: {other:?}"),
    }

    // Delete both stacks -> zero leftover rows and zero leftover member branches.
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name("snap-1"))
        .unwrap();
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name("snap-2"))
        .unwrap();
    assert!(matches!(
        fx.stack.get(&ctx, "snap-1"),
        Err(StackBranchError::StackNotFound(_))
    ));
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());
}

#[test]
fn ac2_step2_fault_compensates_and_step1_crash_resumes_after_lease() {
    let mut fx = K4Fixture::open_new(1_700_000_010_000);
    fx.create_bucket("photos");
    let orders_tid = fx.create_kv_table("orders");
    fx.create_vector_table("embeddings");
    fx.put_table_str(orders_tid, "k1", "before-crash");

    let ctx = alice_ctx();
    let members = vec![
        MemberSpec::new(MemberService::S3, "photos"),
        MemberSpec::new(MemberService::Table, "orders"),
        MemberSpec::new(MemberService::Vector, "embeddings"),
    ];

    // Part A: failure injected at step 2 leaves no member branches behind and stack is Failed.
    let failing_svc = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(|point| match point {
        SagaFaultPoint::CreateMember(2, _) => {
            SagaFaultAction::Fail("injected disk fault at step 2".into())
        }
        _ => SagaFaultAction::Continue,
    }));

    let err = failing_svc
        .create(
            &ctx,
            CreateStackReq {
                name: "fault-step2".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, StackBranchError::MemberCreateFailed { .. }));

    drop(failing_svc);
    let failed = fx.stack.get(&ctx, "fault-step2").unwrap();
    assert_eq!(failed.state, StackState::Failed);
    assert!(
        failed
            .error
            .as_deref()
            .is_some_and(|m| m.contains("injected disk fault at step 2")),
        "Failed stack must preserve error: {:?}",
        failed.error
    );
    assert!(
        fx.branch_router.list_branches(None).unwrap().is_empty(),
        "step-2 failure compensation must leave 0 member branches"
    );
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name("fault-step2"))
        .unwrap();

    // Part B1: crash after step 1 -> process restart -> resumed to Ready by next `get` after 15s lease.
    let crashing_svc = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(|point| match point {
        SagaFaultPoint::CreateMember(1, _) => SagaFaultAction::SimulateCrash,
        _ => SagaFaultAction::Continue,
    }));
    let crash_err = crashing_svc
        .create(
            &ctx,
            CreateStackReq {
                name: "crash-get".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap_err();
    assert!(matches!(crash_err, StackBranchError::Internal(_)));
    drop(crashing_svc);

    // Simulate process restart on the same disk directory.
    fx.reopen_clean();
    // Mutate `orders` on `main` during the crash window (after `as_of_ms`).
    let orders_after_reopen = fx
        .table_router
        .get_table_schema_by_name(&contracts::table::TableName::parse("orders").unwrap())
        .unwrap()
        .id;
    fx.put_table_str(orders_after_reopen, "k-during-crash", "must-not-appear");

    // Before 15s lease expires, `get` observes `Creating` at step 1.
    fx.clock.advance(5_000);
    let mid = fx.stack.get(&ctx, "crash-get").unwrap();
    assert_eq!(mid.state, StackState::Creating);
    assert_eq!(mid.step, 1);

    // After 15s lease expires, next `get` resumes saga to Ready!
    fx.clock.advance(STACK_SAGA_LEASE_MS);
    let resumed = fx.stack.get(&ctx, "crash-get").unwrap();
    assert_eq!(resumed.state, StackState::Ready);
    assert_eq!(resumed.members.len(), 3);
    for m in &resumed.members {
        assert_eq!(m.base_timestamp_ms, resumed.as_of_ms);
    }
    // Even member 1 (created AFTER the crash) must not see writes made during the crash window.
    let tbl_member = resumed
        .members
        .iter()
        .find(|m| m.service == MemberService::Table)
        .unwrap();
    let leak = fx
        .table_router
        .engine_for_table(orders_after_reopen)
        .unwrap()
        .engine()
        .get_item_branch(
            &GetItemReq {
                table_id: orders_after_reopen,
                key: TableKey {
                    pk: KeyScalar::String("k-during-crash".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&TableBranchContext {
                branch_name: Some(tbl_member.branch_id.to_string()),
                as_of_ms: None,
            }),
        )
        .unwrap()
        .item;
    assert!(
        leak.is_none(),
        "write during crash window must remain invisible to resumed member"
    );

    // Part B2: crash after step 1 -> resumed to Ready by `reconcile_once()` after 15s lease.
    let crashing_svc2 = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(|point| match point {
        SagaFaultPoint::CreateMember(1, _) => SagaFaultAction::SimulateCrash,
        _ => SagaFaultAction::Continue,
    }));
    let _ = crashing_svc2
        .create(
            &ctx,
            CreateStackReq {
                name: "crash-tick".into(),
                members,
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap_err();
    drop(crashing_svc2);

    // The worker must recover the existing registry without an in-memory table id.
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1_000);
    let report = fx.stack.reconcile_once().unwrap();
    assert_eq!(
        report,
        ReconcileReport {
            resumed_creating: 1,
            resumed_compensating: 0,
            resumed_deleting: 0,
            resumed_merging: 0,
            resumed_rollback: 0,
            errors: 0,
        }
    );
    let ready = fx.stack.get(&ctx, "crash-tick").unwrap();
    assert_eq!(ready.state, StackState::Ready);
}

#[test]
fn ac3_concurrent_creates_same_name_exactly_one_succeeds() {
    let fx = K4Fixture::open_new(1_700_000_020_000);
    fx.create_bucket("photos");
    fx.create_kv_table("orders");

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let svc = Arc::clone(&fx.stack);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let ctx = alice_ctx();
            let req = CreateStackReq {
                name: "race-stack".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "photos"),
                    MemberSpec::new(MemberService::Table, "orders"),
                ],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            };
            b.wait();
            svc.create(&ctx, req)
        }));
    }

    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let exists_count = results
        .iter()
        .filter(|r| matches!(r, Err(StackBranchError::StackExists(n)) if n == "race-stack"))
        .count();
    assert_eq!(ok_count, 1, "expected exactly 1 winner, got {results:?}");
    assert_eq!(
        exists_count, 1,
        "expected exactly 1 StackExists loser, got {results:?}"
    );
}

#[test]
fn finding4_lease_takeover_fences_stale_worker_and_recreate_fences_incarnation() {
    assert_lease_takeover_fences_worker(false);
}

fn assert_lease_takeover_fences_worker(pause_before_anchor: bool) {
    let fx = K4Fixture::open_new(1_700_000_070_000);
    fx.create_bucket("fence-photos");
    fx.create_kv_table("fence-orders");

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let entered_tx = Arc::new(parking_lot::Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(parking_lot::Mutex::new(release_rx));

    // Pause the stale worker either before its initial anchor or after its first member.
    let slow_svc = Arc::new(
        StackBranchService::new(StackBranchDeps {
            branch_router: Arc::clone(&fx.branch_router),
            catalog: Arc::clone(&fx.catalog),
            table_router: Arc::clone(&fx.table_router),
            table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
            ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
        })
        .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
        .with_fault_hook(Arc::new(move |point| {
            let pause = if pause_before_anchor {
                matches!(point, SagaFaultPoint::AnchorShard(_))
            } else {
                matches!(point, SagaFaultPoint::CreateMember(1, _))
            };
            if pause && let Some(tx) = entered_tx.lock().take() {
                tx.send(()).unwrap();
                release_rx.lock().recv().unwrap();
            }
            SagaFaultAction::Continue
        })),
    );

    let ctx = alice_ctx();
    let slow_handle = {
        let svc = Arc::clone(&slow_svc);
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            svc.create(
                &ctx_c,
                CreateStackReq {
                    name: "fenced-stack".into(),
                    members: vec![
                        MemberSpec::new(MemberService::S3, "fence-photos"),
                        MemberSpec::new(MemberService::Table, "fence-orders"),
                    ],
                    as_of: AsOfPoint::Latest,
                    creation_token: None,
                },
            )
        })
    };

    entered_rx
        .recv_timeout(std::time::Duration::from_secs(15))
        .unwrap();

    // Advance clock past lease expiry and let the healthy worker take over and finish!
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1_000);
    let winner = fx.stack.get(&ctx, "fenced-stack").unwrap();
    assert_eq!(winner.state, StackState::Ready);
    assert_eq!(winner.members.len(), 2);

    // Release slow worker -> it MUST be fenced (`StackBusy`), leaving the Ready stack intact.
    release_tx.send(()).unwrap();
    let stale_res = slow_handle.join().unwrap();
    assert!(
        matches!(stale_res, Err(StackBranchError::StackBusy { .. })),
        "stale worker after lease takeover must be fenced with StackBusy, got {stale_res:?}"
    );
    let after = fx.stack.get(&ctx, "fenced-stack").unwrap();
    assert_eq!(after.stack_id, winner.stack_id);
    assert_eq!(after.state, StackState::Ready);
    assert_eq!(fx.branch_router.list_branches(None).unwrap().len(), 2);

    for shard in fx.router.shards().iter() {
        assert!(
            shard
                .branch_store()
                .get_snapshot_anchor(&winner.stack_id)
                .unwrap()
                .is_none()
        );
        let expected_pins = winner
            .members
            .iter()
            .filter(|member| member.shard_id == shard.shard_id)
            .count();
        assert_eq!(
            pool::branch::active_pin_count(&shard.snapshot().unwrap()).unwrap(),
            expected_pins as u64
        );
    }

    // Part B: delete + recreate same name -> new `stack_id`, fresh `row_etag = 1`;
    // stale registry CAS with the OLD `stack_id` and `etag = 1` MUST be rejected!
    let old_stack_id = after.stack_id.clone();
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name("fenced-stack"))
        .unwrap();
    let recreated = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "fenced-stack".into(),
                members: vec![MemberSpec::new(MemberService::S3, "fence-photos")],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap();
    assert_ne!(recreated.stack_id, old_stack_id);

    let reg = super::registry::StackRegistry::new(
        Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
        Arc::clone(&fx.table_router),
    );
    let current_row = reg.get(&ctx, "fenced-stack").unwrap().unwrap();
    let mut forged_old = current_row.clone();
    forged_old.stack.stack_id = old_stack_id;
    assert!(matches!(
        fx.stack.resume_deleting_row(forged_old.clone()),
        Err(StackBranchError::StackBusy { .. })
    ));
    assert!(
        matches!(
            reg.cas_update(&forged_old, current_row.row_etag),
            Err(StackBranchError::StackBusy { .. })
        ),
        "CAS update with stale stack_id incarnation must fail closed"
    );
    assert!(
        matches!(
            reg.cas_delete(&forged_old),
            Err(StackBranchError::StackBusy { .. })
        ),
        "CAS delete with stale stack_id incarnation must fail closed"
    );
    assert_eq!(
        fx.stack.get(&ctx, "fenced-stack").unwrap().stack_id,
        recreated.stack_id
    );
}

fn scoped_req(name: &str) -> CreateStackReq {
    CreateStackReq {
        name: name.into(),
        members: vec![MemberSpec::new(MemberService::S3, "scope-photos")],
        as_of: AsOfPoint::Latest,
        creation_token: None,
    }
}

thread_local! {
    pub(super) static BEFORE_PLAN_READ: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    pub(super) static BEFORE_DELETE_CLAIM: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    pub(super) static INDEX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static WRITES: std::cell::RefCell<Vec<(bool, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(super) fn measure_write(item: &Item) {
    use contracts::table::{encode_item_into, platform_specs::branch_stack_attrs as attrs};
    let mut bytes = Vec::new();
    encode_item_into(item, &mut bytes).unwrap();
    let plan = item.contains_key(attrs::MEMBERS_JSON) || item.contains_key(attrs::SHARD_CUTS_JSON);
    WRITES.with_borrow_mut(|writes| writes.push((plan, bytes.len())));
}

fn crash_service(fx: &K4Fixture, crash: fn(SagaFaultPoint<'_>) -> bool) -> StackBranchService {
    StackBranchService::new(StackBranchDeps {
        branch_router: fx.branch_router.clone(),
        catalog: fx.catalog.clone(),
        table_router: fx.table_router.clone(),
        table_port: fx.table_router.clone(),
        ensure_port: fx.table_router.clone(),
    })
    .with_clock(fx.clock.clone())
    .with_fault_hook(Arc::new(move |point| {
        if crash(point) {
            SagaFaultAction::SimulateCrash
        } else {
            SagaFaultAction::Continue
        }
    }))
}

fn measured<T>(decode: impl FnOnce() -> T) -> (T, allocation_counter::AllocationInfo) {
    let mut output = None;
    let stats = allocation_counter::measure(|| output = Some(decode()));
    (output.unwrap(), stats)
}

#[test]
fn bounded_stack_create_decoding_on_http_and_sealed_rpc() {
    use contracts::{
        branch_rpc::decode_stack_branch_rpc_req, branch_stack::MAX_STACK_MEMBERS,
        rpc_wire::encode_rpc_wire,
    };
    use model::binary::Magic;
    use serde_json::value::RawValue;
    use transport::http_json::parse_json_body;

    let ctx = alice_ctx();
    let decode = |label: &str, json: &str, expected: Option<&CreateStackReq>| {
        let envelope = format!(
            r#"{{"Create":{{"ctx":{},"req":{json}}}}}"#,
            serde_json::to_string(&ctx).unwrap()
        );
        let raw: &RawValue = serde_json::from_str(&envelope).unwrap();
        let frame = encode_rpc_wire(Magic::BranchStackRpcWire, &raw).unwrap();
        let (http, h) = measured(|| parse_json_body::<CreateStackReq>(json.as_bytes()));
        let (rpc, r) = measured(|| decode_stack_branch_rpc_req(&frame));
        eprintln!("{label} ({} JSON bytes): HTTP {h:?}, RPC {r:?}", json.len());
        if let Some(req) = expected {
            assert_eq!(&http.unwrap(), req);
            assert_eq!(
                rpc.unwrap(),
                StackBranchRpcReq::Create {
                    ctx: ctx.clone(),
                    req: req.clone()
                }
            );
        } else {
            assert!(http.unwrap_err().to_string().len() < 128);
            assert!(rpc.unwrap_err().to_string().len() < 128);
        }
        [h, r]
    };
    let mut req = scoped_req("bounded");
    let base = serde_json::to_string(&req).unwrap();
    let selector = |raw: &str| base.replace(r#"{"kind":"latest"}"#, raw);
    for (kind, point) in [
        ("timestamp_ms", AsOfPoint::TimestampMs(u64::MAX)),
        ("generation", AsOfPoint::Generation(u64::MAX)),
    ] {
        let expected = CreateStackReq {
            as_of: point,
            ..req.clone()
        };
        let reversed = selector(&format!(
            r#"{{"value":{},"extra":true,"kind":"{kind}"}}"#,
            u64::MAX
        ));
        decode("reversed scalar", &reversed, Some(&expected));
        decode(
            "canonical scalar",
            &serde_json::to_string(&expected).unwrap(),
            Some(&expected),
        );
    }
    for raw in [
        r#"{"kind":"latest","value":1}"#,
        r#"{"kind":"timestamp_ms"}"#,
        r#"{"value":null,"kind":"timestamp_ms"}"#,
        r#"{"value":{},"kind":"generation"}"#,
        r#"{"value":false,"kind":"timestamp_ms"}"#,
        r#"{"value":-1,"kind":"timestamp_ms"}"#,
        r#"{"value":1,"kind":"unknown"}"#,
        r#"{"value":1,"value":2,"kind":"timestamp_ms"}"#,
        r#"{"value":1,"kind":"timestamp_ms","kind":"latest"}"#,
    ] {
        decode("invalid selector", &selector(raw), None);
    }
    for value_first in [false, true] {
        let rejected = |n: usize| {
            let array = format!("[{}0]", "0,".repeat(n - 1));
            let raw = if value_first {
                format!(r#"{{"value":{array},"kind":"timestamp_ms"}}"#)
            } else {
                format!(r#"{{"kind":"timestamp_ms","value":{array}}}"#)
            };
            decode(
                if value_first {
                    "value first"
                } else {
                    "kind first"
                },
                &selector(&raw),
                None,
            )
        };
        let small = rejected(4);
        for n in [4096, 65536] {
            for (actual, baseline) in rejected(n).into_iter().zip(small) {
                assert_eq!(actual.count_total, baseline.count_total);
                assert_eq!(actual.bytes_total, baseline.bytes_total);
            }
        }
    }

    req.members = (0..MAX_STACK_MEMBERS)
        .map(|i| MemberSpec::new(MemberService::S3, format!("{i:03}{}", "a".repeat(252))))
        .collect();
    req.validate().unwrap();
    let json = serde_json::to_string(&req).unwrap();
    let escaped = json.replacen(&"a".repeat(252), &r"\u0061".repeat(252), 1);
    let full = decode("64 x 255", &json, Some(&req));
    decode("64 x 255 escaped", &escaped, Some(&req));
    let too_many = json.replacen(']', ",null]", 1);
    let mut excess = req.clone();
    excess
        .members
        .push(MemberSpec::new(MemberService::Table, "last"));
    assert!(
        serde_json::from_str::<CreateStackReq>(&too_many)
            .unwrap_err()
            .to_string()
            .contains("too many stack members")
    );
    let null = decode("65th null", &too_many, None);
    let extra = decode(
        "65th member",
        &serde_json::to_string(&excess).unwrap(),
        None,
    );
    for ((accepted, rejected), sentinel) in full.into_iter().zip(extra).zip(null) {
        // Member 65 must cost the same as a null token, with only error
        // handling overhead above the last accepted member (no Vec growth).
        assert_eq!(rejected.bytes_total, sentinel.bytes_total);
        assert!(rejected.bytes_total <= accepted.bytes_total + 1024);
    }
    let bad = |n: usize| json.replacen(&"a".repeat(252), &r"\u0061".repeat(n - 3), 1);
    let plain = decode(
        "256",
        &json.replacen(&"a".repeat(252), &"x".repeat(253), 1),
        None,
    );
    let escaped_limit = decode("256 escaped", &bad(256), None);
    decode(
        "257 UTF-8 bytes",
        &json.replacen(&"a".repeat(252), &r"\u00e9".repeat(127), 1),
        None,
    );
    for stats in plain.into_iter().chain(escaped_limit) {
        assert!(stats.bytes_total < 2048, "{stats:?}");
    }
    // Above the encoded token bound even serde_json's unescape scratch
    // space must stay independent of the input length.
    for n in [4096, 65536, 524288] {
        let stats = decode(&format!("{n} escaped"), &bad(n), None);
        for (actual, baseline) in stats.into_iter().zip(plain) {
            assert!(
                actual.bytes_total <= baseline.bytes_total + 128,
                "{actual:?}"
            );
        }
    }
    req.members[0].resource = "x".repeat(65536);
    assert!(req.validate().unwrap_err().to_string().len() < 128);
}

#[test]
fn branch_slot_split_import_rollback_and_purge_preserve_frames_and_fence_stale_writes() -> Result<()>
{
    use contracts::{
        branch::{BranchId, BranchOwner, BranchScope, CreateBranchReq, DeleteBranchReq},
        table::{
            PlatformTableClient, SplitPurgeReq, SplitSealReq, TransactWriteAction,
            TransactWriteReq,
            platform_specs::{console_owners_spec, tx_decisions_spec},
        },
    };
    let fx = K4Fixture::open_new(1_700_000_000_000);
    fx.router.mount_writer(fx.tables())?;
    let tables = PlatformTableClient::new(fx.tables(), fx.tables());
    let id = BranchId::parse("split-preserved")?;
    let tid = tables.ensure_table(&console_owners_spec())?;
    let source = fx.tables().engine_for_table(tid)?;
    let src = source.engine();
    let row = |kind: &str| {
        Item::from([
            ("resource_kind".into(), AttributeValue::S(kind.into())),
            ("resource_id".into(), AttributeValue::S(id.as_str().into())),
            ("val".into(), AttributeValue::B(b"alice".to_vec())),
        ])
    };
    let write = PutItemReq {
        table_id: tid,
        item: row("table"),
        condition: None,
        return_values: ReturnValues::None,
    };
    src.put_item(&write)?;
    let replace = TransactWriteReq::untokenized(vec![
        TransactWriteAction::Delete {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("table".into()),
                sk: Some(KeyScalar::String(id.as_str().into())),
            },
            condition: None,
        },
        TransactWriteAction::Put {
            table_id: tid,
            item: row("volume"),
            condition: None,
        },
    ]);
    let cut = KeyScalar::String("b".into()).encode_order_key()?;
    let frame = source.branch_store().create_branch(&CreateBranchReq {
        branch_id: id.clone(),
        parent_branch: None,
        scope: BranchScope::Table("inventory".into()),
        as_of: None,
        owner: Some(BranchOwner::parse("v1 https://issuer.test root sub alice")?),
    })?;
    for op in [11, 12] {
        let peer = K4Fixture::open_new(1_700_000_000_000);
        let destination = peer.tables().engine_for_table(tid)?;
        let dst = destination.engine();
        let (page, next) =
            src.export_range_snapshot_page(tid, &cut, None, None, 4 * 1024 * 1024)?;
        assert!(next.is_none());
        assert_eq!(dst.import_range_snapshot_for_op(&page, op)?, 1);
        assert!(matches!(
            destination.branch_store().get_branch(&frame.branch_id),
            Err(Error::NotFound)
        ));
        src.seal_split_range(
            &SplitSealReq::conditional(tid, vec![], Some(cut.clone()), 0, op).with_op_id(op),
        )?;
        assert!(src.put_item(&write).is_err());
        assert!(src.transact_write(&replace).is_err());
        if op == 11 {
            dst.seal_split_range(&SplitSealReq::target_abort(tid, cut.clone(), None, op))?;
            src.seal_split_range(&SplitSealReq::source_abort(tid, vec![], None, op, op))?;
            src.put_item(&write)?;
        } else {
            let (final_page, _) =
                src.export_range_snapshot_page(tid, &cut, None, None, 4 * 1024 * 1024)?;
            dst.import_range_snapshot_for_op(&final_page, op)?;
            dst.seal_split_range(&SplitSealReq::target_seal(tid, cut.clone(), None, op))?;
            assert!(
                src.purge_fenced_out_split_range(&SplitPurgeReq {
                    table_id: tid,
                    keep_start_pk: vec![],
                    keep_end_pk: Some(cut.clone()),
                    after_row_key: None,
                    op_id: op
                })?
                .complete
            );
            assert!(src.transact_write(&replace).is_err());
            dst.transact_write(&replace)?;
        }
        assert_eq!(source.branch_store().get_branch(&frame.branch_id)?, frame);
        assert!(matches!(
            destination.branch_store().get_branch(&frame.branch_id),
            Err(Error::NotFound)
        ));
    }
    let decision = tables.ensure_table(&tx_decisions_spec())?;
    let home = fx.tables().engine_for_table(decision)?;
    let bucket = contracts::table::decision::BranchDecision::Read(id.as_str().into()).bucket();
    let fence = KeyScalar::Binary(vec![bucket]).encode_order_key()?;
    home.engine().seal_split_range(
        &SplitSealReq::conditional(decision, vec![], Some(fence), 0, 13).with_op_id(13),
    )?;
    let delete = DeleteBranchReq {
        branch_id: id.clone(),
    };
    assert!(source.branch_store().delete_branch(&delete).is_err());
    assert_eq!(source.branch_store().get_branch(&id)?, frame);
    home.engine()
        .seal_split_range(&SplitSealReq::source_abort(decision, vec![], None, 13, 13))?;
    source.branch_store().delete_branch(&delete)?;
    assert!(matches!(
        source.branch_store().get_branch(&id),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn conditional_delete_enforces_expected_stack_id_in_cas_and_resumption() {
    let fx = K4Fixture::open_new(1_700_000_300_000);
    fx.create_bucket("cond-a");
    fx.create_bucket("cond-b");
    let ctx = alice_ctx();
    let make_req = || CreateStackReq {
        name: "cond-del".into(),
        members: vec![
            MemberSpec::new(MemberService::S3, "cond-a"),
            MemberSpec::new(MemberService::S3, "cond-b"),
        ],
        as_of: AsOfPoint::Latest,
        creation_token: None,
    };

    let first = fx.stack.create(&ctx, make_req()).unwrap();
    assert_eq!(
        fx.stack
            .delete(&ctx, DeleteStackReq::expected("cond-del", "wrong-stack-id")),
        Err(StackBranchError::StackIdMismatch {
            name: "cond-del".into(),
            expected: "wrong-stack-id".into(),
            actual: first.stack_id.clone(),
        })
    );
    assert_eq!(
        fx.stack.get(&ctx, "cond-del").unwrap().stack_id,
        first.stack_id
    );

    // Replace the branch between lookup and the CAS moving the row to Deleting.
    let svc = fx.stack.clone();
    let replacement_id = Arc::new(parking_lot::Mutex::new(String::new()));
    let captured = replacement_id.clone();
    BEFORE_DELETE_CLAIM.set(Some(Box::new(move || {
        svc.delete(&alice_ctx(), DeleteStackReq::by_name("cond-del"))
            .unwrap();
        let replacement = svc.create(&alice_ctx(), make_req()).unwrap();
        *captured.lock() = replacement.stack_id;
    })));
    let err = fx
        .stack
        .delete(&ctx, DeleteStackReq::expected("cond-del", &first.stack_id))
        .unwrap_err();
    let second_id = replacement_id.lock().clone();
    assert_ne!(second_id, first.stack_id);
    assert_eq!(
        err,
        StackBranchError::StackIdMismatch {
            name: "cond-del".into(),
            expected: first.stack_id.clone(),
            actual: second_id.clone(),
        }
    );
    let intact = fx.stack.get(&ctx, "cond-del").unwrap();
    assert_eq!(intact.stack_id, second_id);
    assert_eq!(intact.state, StackState::Ready);
    for member in &intact.members {
        assert!(
            fx.branch_router
                .get_branch(&member.branch_id)
                .unwrap()
                .is_some(),
            "replacement member branch {} must remain intact",
            member.branch_id
        );
    }

    // Interrupt Deleting mid-cleanup; retries must still check expected_stack_id in the CAS.
    assert!(
        crash_service(&fx, |p| matches!(p, SagaFaultPoint::DeleteMember(0, _)))
            .delete(&ctx, DeleteStackReq::expected("cond-del", &second_id))
            .is_err()
    );
    let deleting = fx.stack.registry.get(&ctx, "cond-del").unwrap().unwrap();
    assert_eq!(deleting.stack.state, StackState::Deleting);
    assert_eq!(deleting.stack.stack_id, second_id);
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);

    // Stale expected_stack_id cannot resume cleanup of second_id.
    assert_eq!(
        fx.stack
            .delete(&ctx, DeleteStackReq::expected("cond-del", &first.stack_id)),
        Err(StackBranchError::StackIdMismatch {
            name: "cond-del".into(),
            expected: first.stack_id.clone(),
            actual: second_id.clone(),
        })
    );
    assert_eq!(
        fx.stack
            .registry
            .get(&ctx, "cond-del")
            .unwrap()
            .unwrap()
            .row_etag,
        deleting.row_etag
    );

    // Matching expected_stack_id resumes and finishes cleanup of second_id.
    fx.stack
        .delete(&ctx, DeleteStackReq::expected("cond-del", &second_id))
        .unwrap();
    assert_eq!(
        fx.stack
            .delete(&ctx, DeleteStackReq::expected("cond-del", &second_id)),
        Err(StackBranchError::StackNotFound("cond-del".into()))
    );
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());

    // Delete absent between lookup and CAS reports StackNotFound (idempotent no-op for caller).
    let third = fx.stack.create(&ctx, make_req()).unwrap();
    let svc = fx.stack.clone();
    BEFORE_DELETE_CLAIM.set(Some(Box::new(move || {
        svc.delete(&alice_ctx(), DeleteStackReq::by_name("cond-del"))
            .unwrap();
    })));
    assert_eq!(
        fx.stack
            .delete(&ctx, DeleteStackReq::expected("cond-del", &third.stack_id)),
        Err(StackBranchError::StackNotFound("cond-del".into()))
    );
}
