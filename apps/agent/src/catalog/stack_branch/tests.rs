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
        BRANCH_ANCHOR_PREFIX, BRANCH_HIST_PREFIX, BRANCH_META_PREFIX, BRANCH_OBJ_PREFIX,
        BRANCH_OVERLAY_PREFIX, BRANCH_PIN_PREFIX, BRANCH_STATE_PREFIX, BRANCH_TS_PREFIX,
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
        let router = Arc::new(
            MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                disks,
                16 << 20,
                Some(fabric),
            )
            .unwrap(),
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
                ownership: Default::default(),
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
            ownership: Default::default(),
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

    fn assert_empty_cas(&self) {
        for shard in self.router.shards().iter() {
            let blob = shard.pool().blob();
            let fabric = blob.fabric().unwrap();
            let cas = fabric.cas_index();
            assert_eq!(cas.live_bytes(), 0, "shard {}", shard.shard_id);
            for id in fabric
                .directory()
                .list_slab_ids(None, usize::MAX)
                .into_iter()
                .chain([fabric.active_slab_id()])
            {
                assert_eq!(
                    cas.slab_live_extents(id).unwrap_or_default(),
                    0,
                    "shard {} slab {id:?} retained references",
                    shard.shard_id
                );
            }
        }
    }

    fn provision_decisions(&self) -> contracts::table::TableId {
        self.table_router
            .ensure_platform_tables(&contracts::table::EnsurePlatformTablesRequest {
                tables: vec![contracts::table::platform_specs::tx_decisions_spec()],
            })
            .unwrap()
            .tables[0]
            .table_id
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

#[test]
fn branch_row_decoders_share_classification_and_snapshot_scope() -> Result<()> {
    use crate::table_runtime::BranchRows;
    use pool::branch::TableBranchDecoder;
    use table::keys;

    let fx = K4Fixture::open_new(1000);
    let routed = BranchRows::Routed(fx.tables());
    let key = TableKey {
        pk: KeyScalar::String("same".into()),
        sk: None,
    };
    let pk = Item::from([("pk".into(), AttributeValue::S("same".into()))]);
    let mut previous = None;
    for name in ["orders", "customers"] {
        let id = fx.create_kv_table(name);
        fx.put_table_str(id, "same", name);
        let rt = fx.tables().engine_for_table(id)?;
        let snap = rt.store.snapshot()?;
        let direct = BranchRows::Direct(Arc::new(rt.engine().clone()));
        let raw = keys::row_key(id, &key)?;
        let bytes = snap
            .get_with(&raw, |v| Ok(v.to_vec()))?
            .ok_or(Error::NotFound)?;
        if let Some(other) = previous {
            assert!(matches!(
                keys::decode_row_key(other, &raw),
                Err(Error::Corruption(_))
            ));
        }
        previous = Some(id);
        for decoder in [&direct, &routed] {
            for payload in [Some(bytes.as_slice()), None] {
                let row = decoder
                    .decode_row(&snap, &raw, payload)?
                    .ok_or(Error::NotFound)?;
                assert_eq!((row.table_id, row.table_name.as_str()), (id, name));
                assert_eq!(row.key, key);
                assert_eq!(row.pk, pk);
                assert_eq!(
                    row.item,
                    payload.map(|_| {
                        let mut item = pk.clone();
                        item.insert("val".into(), AttributeValue::S(name.into()));
                        item
                    })
                );
            }
            for derived in [
                keys::lsi_table_prefix(id)?,
                keys::gsi_table_prefix(id)?,
                keys::ttl_prefix(id)?,
                keys::cdc_prefix(id)?,
                raw[1..].to_vec(),
                raw[..contracts::table::TABLE_KEY_PREFIX.len() + 7].to_vec(),
            ] {
                assert!(decoder.decode_row(&snap, &derived, Some(&[255]))?.is_none());
            }
            assert!(
                decoder
                    .decode_row(&snap, &keys::row_prefix(id)?, None)
                    .is_err()
            );
        }
    }
    Ok(())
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
fn reconcile_unprovisioned_registry_is_read_only() {
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let name =
        contracts::table::TableName::parse(contracts::table::platform_specs::BRANCH_STACKS_TABLE)
            .unwrap();
    assert!(matches!(
        fx.table_router.get_table_schema_by_name(&name),
        Err(Error::NotFound)
    ));
    let before = fx.kv_key_set_across_all_shards();

    assert_eq!(
        fx.stack.reconcile_once().unwrap(),
        ReconcileReport::default()
    );
    assert!(matches!(
        fx.table_router.get_table_schema_by_name(&name),
        Err(Error::NotFound)
    ));
    assert_eq!(fx.kv_key_set_across_all_shards(), before);
    let reg = &fx.stack.registry;
    let probes = || reg.discovery.lock().probes;
    assert_eq!(probes(), 4);
    for i in 1..=8 {
        assert_eq!(
            fx.stack.reconcile_once().unwrap(),
            ReconcileReport::default()
        );
        assert_eq!(probes(), 4 + i);
    }
    assert_eq!(fx.kv_key_set_across_all_shards(), before);
    // The next probe is shard zero. A failing lookup must not record a miss.
    let key =
        table::keys::global_meta_key(format!("table_names/{}", name.as_str()).as_bytes()).unwrap();
    let shard = fx.router.primary_shard();
    let write = |op| {
        shard
            .raw_store()
            .commit_kv_ops(&[op], std::time::Duration::from_secs(5))
            .unwrap()
    };
    write(volume::KvOp::Put(&key, b"bad"));
    for _ in 0..2 {
        assert!(matches!(
            fx.stack.reconcile_once(),
            Err(StackBranchError::Internal(_))
        ));
    }
    write(volume::KvOp::Delete(&key));
    assert_eq!(reg.existing_table_id().unwrap(), None);
    let before = probes();
    fx.router
        .add_disk(DiskSpec {
            disk_id: "more".into(),
            control_path: fx.root.join("more"),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
        .unwrap();
    assert_eq!(reg.existing_table_id().unwrap(), None);
    assert_eq!(probes(), before + 5);
    assert_eq!(reg.existing_table_id().unwrap(), None);
    assert_eq!(probes(), before + 6);
}

#[test]
fn idle_registry_observes_external_provisioning_on_next_sweep() -> Result<()> {
    use contracts::table::{
        EnsurePlatformTablesRequest,
        platform_specs::{BRANCH_STACKS_TABLE, branch_platform_table_specs},
    };
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let reg = &fx.stack.registry;
    assert_eq!(reg.existing_table_id()?, None);
    let provisioned = fx
        .table_router
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: branch_platform_table_specs(),
        })?;
    let id = provisioned
        .tables
        .iter()
        .find(|t| t.name == BRANCH_STACKS_TABLE)
        .unwrap()
        .table_id;
    assert_eq!(reg.existing_table_id()?, Some(id));
    assert_eq!(fx.stack.reconcile_once()?, ReconcileReport::default());
    Ok(())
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
    let br_doc = objects::encode_branch_object_key(&s3_sel, "doc.txt").unwrap();
    let br_after = objects::encode_branch_object_key(&s3_sel, "after.txt").unwrap();
    assert_eq!(
        fx.read_object_bytes(bucket_ds, &br_doc).unwrap(),
        b"v1-before"
    );
    assert!(matches!(
        fx.objects.head_object(bucket_ds, &br_after),
        Err(Error::NotFound)
    ));
    let br_prefix = objects::encode_branch_object_key(&s3_sel, "").unwrap();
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
fn ac6_five_member_stack_touches_o_members_metadata_keys_and_copies_no_data() {
    let measure = |items_per_member: usize| {
        let fx = K4Fixture::open_new(1_700_000_040_000);
        let b1 = fx.create_bucket("bucket-1");
        let b2 = fx.create_bucket("bucket-2");
        let t1 = fx.create_kv_table("table-1");
        let t2 = fx.create_kv_table("table-2");
        let v1 = fx.create_vector_table("vector-1");

        let payload = vec![b'X'; 4096];
        for i in 0..items_per_member {
            let k = format!("item-{i:03}");
            fx.objects
                .put_object_bytes(b1, &k, &payload, ObjectCondition::Any, &[])
                .unwrap();
            fx.objects
                .put_object_bytes(b2, &k, &payload, ObjectCondition::Any, &[])
                .unwrap();
            fx.put_table_str(t1, &k, "payload-data");
            fx.put_table_str(t2, &k, "payload-data");
            fx.put_vector_item(v1, &k, vec![1.0, i as f32 * 0.01, 0.0, 0.0]);
        }

        // Warm up `_gamja.branch.stacks` table schema so we measure stack creation itself.
        let ctx = alice_ctx();
        let _ = fx.stack.list(&ctx, ListStackReq::default()).unwrap();
        let stacks_tid = fx
            .table_router
            .get_table_schema_by_name(
                &contracts::table::TableName::parse(
                    contracts::table::platform_specs::BRANCH_STACKS_TABLE,
                )
                .unwrap(),
            )
            .unwrap()
            .id;

        let decisions = fx.provision_decisions();
        let p_decisions = table::keys::table_prefix(decisions).unwrap();
        let p_stacks = table::keys::table_prefix(stacks_tid).unwrap();
        let p_t1 = table::keys::table_prefix(t1).unwrap();
        let p_t2 = table::keys::table_prefix(t2).unwrap();
        let p_v1 = table::keys::table_prefix(v1).unwrap();

        // Settle fixture object writes before measuring. Stack creation also drains
        // the approval journal, and checkpointing can add pre-images under active retention.
        for shard in fx.router.shards().iter() {
            shard.owner.runtime().settle_all_pending_objects().unwrap();
        }

        let before = fx.kv_key_set_across_all_shards();
        let created = fx
            .stack
            .create(
                &ctx,
                CreateStackReq {
                    name: "five-members".into(),
                    members: vec![
                        MemberSpec::new(MemberService::S3, "bucket-1"),
                        MemberSpec::new(MemberService::S3, "bucket-2"),
                        MemberSpec::new(MemberService::Table, "table-1"),
                        MemberSpec::new(MemberService::Table, "table-2"),
                        MemberSpec::new(MemberService::Vector, "vector-1"),
                    ],
                    as_of: AsOfPoint::Latest,
                    creation_token: None,
                },
            )
            .unwrap();
        let after = fx.kv_key_set_across_all_shards();
        assert_eq!(created.state, StackState::Ready);
        assert_eq!(created.members.len(), 5);

        let mut branch_meta = 0usize;
        let mut stack_rows = 0usize;
        let mut branch_hist = 0usize;
        use contracts::table::decision::{
            BranchDecision, BranchPhase, BranchReservation, BranchReservationPort,
        };
        let home = fx
            .router
            .shard_for_key_healthy(&decisions.0.to_be_bytes())
            .unwrap();
        let snap = home.snapshot().unwrap();
        let mut stamps = BTreeSet::new();
        let mut rows = BTreeSet::new();
        let mut generations = BTreeSet::new();
        let mut history = BTreeSet::new();
        let counters = table::keys::meta_key(decisions, b"counters").unwrap();
        for member in &created.members {
            let id = &member.branch_id;
            let key = BranchReservation::stamp_key(id);
            let stamp = fx
                .router
                .shard_by_id(member.shard_id)
                .unwrap()
                .snapshot()
                .unwrap()
                .get_with(&key, BranchReservation::decode)
                .unwrap()
                .unwrap();
            assert_eq!(stamp.branch, id.as_str());
            assert_eq!(stamp.phase, BranchPhase::Creating);
            assert_eq!(stamp.placement.shard, member.shard_id);
            assert!(stamps.insert((member.shard_id, key)));
            let query = BranchDecision::Read(id.as_str().to_owned());
            let row = table::keys::row_key(
                decisions,
                &TableKey {
                    pk: KeyScalar::Binary(vec![query.bucket()]),
                    sk: Some(KeyScalar::Binary(query.key())),
                },
            )
            .unwrap();
            let live = fx.tables().branch_decision(query).unwrap().unwrap();
            assert_eq!(stamp.successor(BranchPhase::Live).unwrap(), live);
            // Each generation has its own preimage. Verify the transitions
            // before attributing any timestamp to the reservation protocol.
            let prefix = contracts::branch_cow::branch_hist_prefix(&row).unwrap();
            let page = snap.scan_prefix(&prefix, None, 4).unwrap();
            assert_eq!(page.entries.len(), 3);
            assert!(page.next_cursor.is_none());
            let mut previous = None;
            for ((key, value), phase) in page.entries.iter().zip([
                None,
                Some(BranchPhase::Inspect),
                Some(BranchPhase::Creating),
            ]) {
                let generation = u64::from_be_bytes(
                    key.strip_prefix(prefix.as_slice())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                assert!(generations.insert(generation));
                history.insert(key.clone());
                history
                    .insert(contracts::branch_cow::branch_hist_key(&counters, generation).unwrap());
                match value.as_slice() {
                    [contracts::branch_cow::OVERLAY_TOMBSTONE] => assert!(phase.is_none()),
                    [contracts::branch_cow::OVERLAY_LIVE, raw @ ..] => {
                        let item = table::engine::codec::decode_row_from_snapshot(
                            &snap,
                            fx.slab.as_ref(),
                            raw,
                        )
                        .unwrap();
                        let AttributeValue::B(bytes) = &item["evidence"] else {
                            panic!("missing decision evidence")
                        };
                        let record = BranchReservation::decode(bytes).unwrap();
                        assert_eq!(Some(record.phase), phase);
                        assert!(record.follows(previous.as_ref()));
                        previous = Some(record);
                    }
                    _ => panic!("invalid decision preimage"),
                }
            }
            assert_eq!(previous, Some(stamp));
            assert!(rows.insert(row));
        }
        let cost = (stamps.len(), generations.len(), rows.len(), history.len());
        assert_eq!(cost, (5, 15, 5, 30));
        let mut member_data_copies = 0usize;
        let mut timestamps = BTreeSet::new();
        for entry @ (shard, k) in after.difference(&before) {
            if stamps.remove(entry) {
                continue;
            }
            if *shard == home.shard_id {
                if let Some(cut) = k.strip_prefix(BRANCH_TS_PREFIX) {
                    let (time, encoded) = cut.split_at(8);
                    let generation = u64::from_be_bytes(encoded.try_into().unwrap());
                    if generations.contains(&generation) {
                        assert!(timestamps.insert(generation));
                        assert_eq!(
                            k,
                            &contracts::branch_cow::branch_ts_key(
                                u64::from_be_bytes(time.try_into().unwrap()),
                                generation
                            )
                        );
                        assert_eq!(snap.get(k).unwrap().unwrap().as_slice(), encoded);
                        continue;
                    }
                }
                if history.remove(k) || rows.remove(k) {
                    continue;
                }
            }
            assert!(!k.starts_with(&p_decisions));
            assert!(!k.starts_with(&[BRANCH_STATE_PREFIX, b"\0reservation/"].concat()));
            if k.starts_with(BRANCH_META_PREFIX)
                || k.starts_with(BRANCH_PIN_PREFIX)
                || k.starts_with(BRANCH_STATE_PREFIX)
                || k.starts_with(BRANCH_TS_PREFIX)
                || k.starts_with(BRANCH_ANCHOR_PREFIX)
            {
                branch_meta += 1;
            } else if k.starts_with(&p_stacks) {
                stack_rows += 1;
            } else if k.starts_with(BRANCH_HIST_PREFIX) {
                assert!(
                    k.starts_with(&contracts::branch_cow::history_namespace(&p_stacks)),
                    "stack creation wrote history outside the registry: {k:?}"
                );
                branch_hist += 1;
            } else if k.starts_with(BRANCH_OVERLAY_PREFIX)
                || k.starts_with(BRANCH_OBJ_PREFIX)
                || k.starts_with(&p_t1)
                || k.starts_with(&p_t2)
                || k.starts_with(&p_v1)
            {
                member_data_copies += 1;
            }
        }
        assert_eq!(timestamps, generations);
        assert!(stamps.is_empty() && rows.is_empty() && history.is_empty());
        eprintln!(
            "items={items_per_member} raw_meta={} raw_history={} reservation={cost:?}",
            branch_meta + cost.0 + cost.1,
            branch_hist + cost.3
        );
        let branch_core = after
            .difference(&before)
            .filter(|(_, k)| k.starts_with(BRANCH_META_PREFIX))
            .count();
        (
            branch_core,
            branch_meta,
            stack_rows,
            branch_hist,
            member_data_copies,
            cost,
        )
    };

    // Compare 2 items/member (10 items) vs 40 items/member (200 items, 20x data):
    // stack creation must copy 0 data keys and touch only O(members) metadata keys.
    let (core_s, meta_s, rows_s, hist_s, copies_s, costs_s) = measure(2);
    let (core_l, meta_l, rows_l, hist_l, copies_l, costs_l) = measure(40);
    assert_eq!(costs_s, costs_l);
    assert_eq!(core_s, 5, "expected exactly 1 branch meta key per member");
    assert_eq!(core_l, 5, "expected exactly 1 branch meta key per member");
    assert_eq!(
        rows_s, 5,
        "expected checkpoint + members + cuts + 2 GSI rows"
    );
    assert_eq!(
        rows_l, 5,
        "expected checkpoint + members + cuts + 2 GSI rows"
    );
    assert_eq!(copies_s, 0, "stack create must copy zero member data keys");
    assert_eq!(copies_l, 0, "stack create must copy zero member data keys");
    assert!(
        meta_s <= 35 && meta_l <= 35,
        "branch metadata keys must be O(members) <= 35 (small={meta_s}, large={meta_l})"
    );
    // Retention on the registry shard preserves saga row, index, and counter pre-images.
    assert_eq!(
        hist_s, hist_l,
        "history must be independent of member data volume"
    );
    assert!(
        hist_l <= 45,
        "stack-row history must stay bounded for five members: {hist_l}"
    );
}

#[test]
fn finding2_all_production_object_publication_paths_isolated_on_stack_branch() {
    let fx = K4Fixture::open_new(1_700_000_050_000);
    let ds = fx.create_bucket("pub-paths");

    // Seed pre-stack objects across every publication path.
    let put = |key: &str, bytes: &[u8]| {
        fx.objects
            .put_object_bytes(ds, key, bytes, ObjectCondition::Any, &[])
            .unwrap()
            .into_info()
    };
    let _ = put("prep.txt", b"prep-v1");
    let _ = put("once.txt", b"once-v1");
    let _ = put("clone.txt", b"clone-v1");
    let _ = put("compose.txt", b"compose-v1");
    let _ = put("del.txt", b"del-v1");
    let _ = put("ren-src.txt", b"ren-src-v1");
    let _ = put("ren-dst.txt", b"ren-dst-v1");
    let src_a = put("src-a.txt", b"AAAA");
    let src_b = put("src-b.txt", b"BBBB");

    // Create stack branch across `pub-paths`.
    let ctx = alice_ctx();
    let created = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "pub-snap".into(),
                members: vec![MemberSpec::new(MemberService::S3, "pub-paths")],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap();
    assert_eq!(created.state, StackState::Ready);
    let s3_member = &created.members[0];
    assert!(!s3_member.resource_id.is_empty());

    // Mutate `main` via EVERY production publication path AFTER stack creation.
    // 1. Prepared put (`prepare_put` + `put_verified_buffered`).
    let prep_v2 = b"prep-v2-streaming";
    let obj_arc: Arc<dyn ObjectService> = Arc::clone(&fx.objects) as Arc<dyn ObjectService>;
    match Arc::clone(&obj_arc)
        .prepare_put(ds, "prep.txt", prep_v2.len())
        .unwrap()
    {
        Some(contracts::puts::PutPreparation::Buffered(buf)) => {
            buf.publish(prep_v2.to_vec(), ObjectCondition::Any, &[])
                .unwrap();
        }
        _ => {
            fx.objects
                .put_object_bytes(ds, "prep.txt", prep_v2, ObjectCondition::Any, &[])
                .unwrap();
        }
    }

    // 2. Idempotent `put_object_once` + replay.
    let pub_svc = fx
        .objects
        .publication()
        .expect("BranchObjectRouter must expose ObjectPublication");
    let pub_req = model::PublicationRequest {
        dataset_id: ds,
        request_id: model::ChunkId(*blake3::hash(b"once-req-9001").as_bytes()),
        signature: model::ChunkId(*blake3::hash(b"once-sig-9001").as_bytes()),
        key: "once.txt".into(),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
    };
    let mut c1 = std::io::Cursor::new(b"once-v2");
    pub_svc.put_object_once(&pub_req, &mut c1).unwrap();
    let mut c2 = std::io::Cursor::new(b"once-v2");
    assert_eq!(
        pub_svc
            .put_object_once(&pub_req, &mut c2)
            .unwrap()
            .info()
            .mutation,
        Some(model::ObjectMutation::Replayed)
    );

    // 3. Zero-copy `clone_object` and `compose_objects`.
    let clone_svc = fx
        .objects
        .cloning()
        .expect("BranchObjectRouter must expose ObjectCloning");
    let domain = clone_svc.domain_id();
    clone_svc
        .clone_object(domain, &src_a, "clone.txt", ObjectCondition::Any, &[])
        .unwrap();
    clone_svc
        .compose_objects(
            domain,
            &[src_a, src_b],
            "compose.txt",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();

    // 4. `delete_object` & `rename_object`.
    fx.objects
        .delete_object(ds, "del.txt", ObjectCondition::Any)
        .unwrap();
    fx.objects
        .rename_object(ds, "ren-src.txt", "ren-dst.txt")
        .unwrap();

    // Verify `main` reflects all mutations while the stack branch sees exact pre-stack bytes!
    assert_eq!(fx.read_object_bytes(ds, "prep.txt").unwrap(), prep_v2);
    assert_eq!(fx.read_object_bytes(ds, "once.txt").unwrap(), b"once-v2");
    assert_eq!(fx.read_object_bytes(ds, "clone.txt").unwrap(), b"AAAA");
    assert_eq!(
        fx.read_object_bytes(ds, "compose.txt").unwrap(),
        b"AAAABBBB"
    );
    assert!(matches!(
        fx.objects.head_object(ds, "del.txt"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        fx.objects.head_object(ds, "ren-src.txt"),
        Err(Error::NotFound)
    ));
    assert_eq!(
        fx.read_object_bytes(ds, "ren-dst.txt").unwrap(),
        b"ren-src-v1"
    );

    let sel = BranchSelector {
        branch_name: Some(s3_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let read_branch = |key: &str| {
        let env = objects::encode_branch_object_key(&sel, key).unwrap();
        fx.read_object_bytes(ds, &env).unwrap()
    };
    assert_eq!(read_branch("prep.txt"), b"prep-v1");
    assert_eq!(read_branch("once.txt"), b"once-v1");
    assert_eq!(read_branch("clone.txt"), b"clone-v1");
    assert_eq!(read_branch("compose.txt"), b"compose-v1");
    assert_eq!(read_branch("del.txt"), b"del-v1");
    assert_eq!(read_branch("ren-src.txt"), b"ren-src-v1");
    assert_eq!(read_branch("ren-dst.txt"), b"ren-dst-v1");
}

#[test]
fn stack_selector_authority_rejects_external_generations_before_placement() {
    let fx = K4Fixture::open_new(1_700_000_060_000);
    for point in [
        AsOfPoint::Latest,
        AsOfPoint::TimestampMs(0),
        AsOfPoint::TimestampMs(u64::MAX),
        AsOfPoint::Generation(1),
    ] {
        let req = CreateStackReq {
            as_of: point,
            ..scoped_req("selector")
        };
        let plan = fx.stack.initial_shard_cuts(point, BTreeSet::new());
        if let AsOfPoint::Generation(_) = point {
            let error = req.validate().unwrap_err();
            assert!(matches!(error, StackBranchError::InvalidArgument(_)));
            assert_eq!(plan.unwrap_err(), error);
            assert_eq!(fx.stack.create(&alice_ctx(), req).unwrap_err(), error);
        } else {
            req.validate().unwrap();
            assert_eq!(
                plan.unwrap().0,
                if let AsOfPoint::TimestampMs(ts) = point {
                    ts
                } else {
                    0
                }
            );
        }
    }
}

#[test]
fn timestamp_recovery_rechecks_only_unpinned_shards() -> Result<()> {
    let ctx = alice_ctx();
    for anchored in [false, true] {
        let mut fx = K4Fixture::open_new(1_700_000_060_000);
        let mut members = BTreeMap::new();
        for i in 0..64 {
            let name = format!("history-{i}");
            let id = fx.create_bucket(&name);
            let shard = fx.router.shard_for_dataset_healthy(id)?;
            members.insert(shard.shard_id, MemberSpec::new(MemberService::S3, &name));
            if members.len() == 4 {
                break;
            }
        }
        assert_eq!(members.len(), 4);
        let point = AsOfPoint::TimestampMs(1234);
        let stamp = |shard: &pool::MicroStoreShard, generation| -> Result<()> {
            shard.raw_store().commit_kv_ops(
                &[volume::KvOp::Put(
                    &contracts::branch_cow::branch_ts_key(1234, generation),
                    &[],
                )],
                std::time::Duration::from_secs(5),
            )?;
            Ok(())
        };
        for shard in fx.router.shards().iter() {
            stamp(
                shard,
                shard.branch_store().put_main(b"cut-key", b"original")?,
            )?;
        }
        let svc = if anchored {
            crash_service(&fx, |p| matches!(p, SagaFaultPoint::CreateMember(0, _)))
        } else {
            crash_service(&fx, |p| matches!(p, SagaFaultPoint::Claimed))
        };
        let name = "historical";
        let result = svc.create(
            &ctx,
            CreateStackReq {
                name: name.into(),
                members: members.into_values().collect(),
                as_of: point,
                creation_token: None,
            },
        );
        assert!(
            matches!(result, Err(StackBranchError::Internal(_))),
            "{result:?}"
        );
        drop(svc);
        let row = fx.stack.registry.get(&ctx, name)?.unwrap();
        assert_eq!(row.anchored_count, if anchored { 4 } else { 0 });
        for cut in &row.shard_cuts {
            let store = fx.router.shard_by_id(cut.shard_id).unwrap().branch_store();
            let overwrite = store.put_main(b"cut-key", b"later")?;
            if !anchored {
                stamp(&fx.router.shard_by_id(cut.shard_id).unwrap(), overwrite)?;
                // The same timestamp now points to another generation, even
                // before pruning has raised the history floor.
                assert!(matches!(
                    store.activate_stack_cut(&row.stack.stack_id, cut, row.lease_epoch, &[], true),
                    Err(Error::NotFound)
                ));
            }
            store.prune_history_through(Some(overwrite))?;
            assert_ne!(store.resolve_as_of(point).ok(), Some(cut.base_generation));
        }
        fx.reopen_clean();
        fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
        fx.stack.reconcile_once()?;
        let stack = fx.stack.get(&ctx, name)?;
        assert_eq!(
            stack.state,
            if anchored {
                StackState::Ready
            } else {
                StackState::Failed
            }
        );
        if anchored {
            for m in stack.members {
                let store = fx.router.shard_by_id(m.shard_id).unwrap().branch_store();
                assert_eq!(
                    store
                        .open_view(&m.branch_id, None)?
                        .get(b"cut-key")?
                        .as_deref(),
                    Some(b"original".as_slice())
                );
            }
        }
        fx.stack.delete(&ctx, DeleteStackReq::by_name(name))?;
        for shard in fx.router.shards().iter() {
            assert!(
                shard
                    .branch_store()
                    .get_snapshot_anchor(&row.stack.stack_id)?
                    .is_none()
            );
            for prefix in [
                BRANCH_PIN_PREFIX,
                contracts::branch_cow::pins::PREFIX,
                BRANCH_META_PREFIX,
            ] {
                assert!(
                    shard
                        .raw_store()
                        .snapshot()?
                        .scan_prefix(prefix, None, 1)?
                        .entries
                        .is_empty()
                );
            }
        }
    }
    Ok(())
}

#[test]
fn finding3_partial_anchor_crash_and_concurrent_main_writes_preserve_immutable_cut() {
    let mut fx = K4Fixture::open_new(1_700_000_060_000);
    let b_ds = fx.create_bucket("cut-bucket");
    let t1_id = fx.create_kv_table("cut-orders");
    let t2_id = fx.create_kv_table("cut-ledger");
    fx.objects
        .put_object_bytes(b_ds, "obj", b"v1-pre-anchor", ObjectCondition::Any, &[])
        .unwrap();
    fx.put_table_str(t1_id, "k1", "v1-pre-anchor");
    fx.put_table_str(t2_id, "k1", "v1-pre-anchor");

    // Inject crash on the SECOND shard anchor call (before ANY member branch is created).
    let anchor_calls = Arc::new(AtomicU64::new(0));
    let anchor_calls_hook = Arc::clone(&anchor_calls);
    let crashing_svc = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(move |point| match point {
        SagaFaultPoint::AnchorShard(_) => {
            if anchor_calls_hook.fetch_add(1, Ordering::SeqCst) == 1 {
                SagaFaultAction::SimulateCrash
            } else {
                SagaFaultAction::Continue
            }
        }
        _ => SagaFaultAction::Continue,
    }));

    let ctx = alice_ctx();
    let err = crashing_svc
        .create(
            &ctx,
            CreateStackReq {
                name: "partial-anchor".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "cut-bucket"),
                    MemberSpec::new(MemberService::Table, "cut-orders"),
                    MemberSpec::new(MemberService::Table, "cut-ledger"),
                ],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, StackBranchError::Internal(_)));
    drop(crashing_svc);

    // Record the first anchored shard's persisted `base_generation` before restart.
    let pre_restart_anchors: Vec<(u32, u64)> = fx
        .router
        .shards()
        .iter()
        .filter_map(|s| {
            let stack = fx.stack.get(&ctx, "partial-anchor").unwrap();
            s.branch_store()
                .get_snapshot_anchor(&stack.stack_id)
                .unwrap()
                .map(|a| (s.shard_id, a.base_generation))
        })
        .collect();
    assert_eq!(
        pre_restart_anchors.len(),
        1,
        "exactly one shard must be anchored before the partial-anchor crash"
    );
    let (anchored_shard_id, anchored_gen) = pre_restart_anchors[0];

    let shard = fx.router.shard_for_dataset_healthy(b_ds).unwrap();
    let snapshot = shard.read_snapshot().snapshot().unwrap();
    let rows = snapshot
        .scan_prefix(contracts::branch_cow::pins::PREFIX, None, 16)
        .unwrap();
    assert!(
        rows.entries.iter().any(|(key, value)| {
            let pin = contracts::branch_cow::pins::decode(key, value).unwrap();
            pin.dataset == b_ds && pin.kind == contracts::branch_cow::pins::HistoryPinKind::PitSaga
        }),
        "the S3 dataset must have a durable pin before resume"
    );
    drop((snapshot, shard));

    // Simulate process restart, then mutate `main` across ALL members BEFORE resume.
    fx.reopen_clean();
    let b_ds_reopen = fx.catalog.bucket("cut-bucket").unwrap();
    let t1_reopen = fx
        .table_router
        .get_table_schema_by_name(&contracts::table::TableName::parse("cut-orders").unwrap())
        .unwrap()
        .id;
    let t2_reopen = fx
        .table_router
        .get_table_schema_by_name(&contracts::table::TableName::parse("cut-ledger").unwrap())
        .unwrap()
        .id;
    fx.objects
        .put_object_bytes(
            b_ds_reopen,
            "obj",
            b"v2-during-crash",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    fx.put_table_str(t1_reopen, "k1", "v2-during-crash");
    fx.put_table_str(t2_reopen, "k1", "v2-during-crash");

    // Advance lease and resume via `reconcile_once()`.
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1_000);
    let report = fx.stack.reconcile_once().unwrap();
    assert_eq!(report.resumed_creating, 1);
    assert_eq!(report.errors, 0);

    let ready = fx.stack.get(&ctx, "partial-anchor").unwrap();
    assert_eq!(ready.state, StackState::Ready);
    // Every member on `anchored_shard_id` MUST have kept the exact pre-crash `anchored_gen`!
    for m in ready
        .members
        .iter()
        .filter(|m| m.shard_id == anchored_shard_id)
    {
        assert_eq!(
            m.base_generation, anchored_gen,
            "recovery must never substitute a later generation on an already-anchored shard"
        );
    }
    let mut checked_unanchored = false;
    for member in &ready.members {
        checked_unanchored |= member.shard_id != anchored_shard_id;
        match member.service {
            MemberService::S3 => {
                let key = objects::encode_branch_object_key(
                    &BranchSelector {
                        branch_name: Some(member.branch_id.to_string()),
                        as_of_ms: None,
                    },
                    "obj",
                )
                .unwrap();
                assert_eq!(
                    fx.read_object_bytes(b_ds_reopen, &key).unwrap(),
                    b"v1-pre-anchor"
                );
            }
            MemberService::Table => {
                let table_id = if member.resource == "cut-orders" {
                    t1_reopen
                } else {
                    t2_reopen
                };
                let item = fx
                    .table_router
                    .engine_for_table(table_id)
                    .unwrap()
                    .get_item_branch(
                        &GetItemReq {
                            table_id,
                            key: TableKey {
                                pk: KeyScalar::String("k1".into()),
                                sk: None,
                            },
                            consistent_read: true,
                            projection_expr: None,
                            expr_attr_names: BTreeMap::new(),
                        },
                        Some(&TableBranchContext {
                            branch_name: Some(member.branch_id.to_string()),
                            as_of_ms: None,
                        }),
                    )
                    .unwrap()
                    .item
                    .unwrap();
                assert_eq!(
                    item.get("val"),
                    Some(&AttributeValue::S("v1-pre-anchor".into()))
                );
            }
            service => panic!("unexpected member service {service:?}"),
        }
    }
    assert!(
        checked_unanchored,
        "fixture must exercise a previously unanchored shard"
    );

    // Verify anchor keys were released cleanly upon Ready.
    for shard in fx.router.shards().iter() {
        assert!(
            shard
                .branch_store()
                .get_snapshot_anchor(&ready.stack_id)
                .unwrap()
                .is_none(),
            "anchor must be released once stack reaches Ready"
        );
    }
}

#[test]
fn finding4_lease_takeover_fences_stale_worker_and_recreate_fences_incarnation() {
    assert_lease_takeover_fences_worker(false);
}

#[test]
fn lease_takeover_fences_a_worker_before_its_first_anchor() {
    assert_lease_takeover_fences_worker(true);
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

#[test]
fn finding5_failed_compensation_deletion_persists_compensating_and_retries_after_restart() {
    let mut fx = K4Fixture::open_new(1_700_000_080_000);
    fx.create_bucket("comp-photos");
    fx.create_kv_table("comp-orders");
    fx.create_vector_table("comp-vecs");

    // Step 2 fails AND compensation delete of step 0 transiently fails!
    let fault_svc = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::clone(&fx.branch_router),
        catalog: Arc::clone(&fx.catalog),
        table_router: Arc::clone(&fx.table_router),
        table_port: Arc::clone(&fx.table_router) as Arc<dyn TablePort>,
        ensure_port: Arc::clone(&fx.table_router) as Arc<dyn PlatformTableEnsurePort>,
    })
    .with_clock(Arc::clone(&fx.clock) as Arc<dyn Clock>)
    .with_fault_hook(Arc::new(|point| match point {
        SagaFaultPoint::CreateMember(2, _) => SagaFaultAction::Fail("step-2 write error".into()),
        SagaFaultPoint::CompensateDelete(0, _) => {
            SagaFaultAction::Fail("transient cleanup I/O error".into())
        }
        _ => SagaFaultAction::Continue,
    }));

    let ctx = alice_ctx();
    let err = fault_svc
        .create(
            &ctx,
            CreateStackReq {
                name: "comp-retry".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "comp-photos"),
                    MemberSpec::new(MemberService::Table, "comp-orders"),
                    MemberSpec::new(MemberService::Vector, "comp-vecs"),
                ],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, StackBranchError::Internal(_)));
    drop(fault_svc);

    // Stack MUST be durably persisted in `Compensating` (NOT `Failed` with residual branches!).
    let mid = fx.stack.get(&ctx, "comp-retry").unwrap();
    assert_eq!(mid.state, StackState::Compensating);
    assert!(
        !fx.branch_router.list_branches(None).unwrap().is_empty(),
        "step 0 member branch still awaits retryable compensation"
    );

    // Simulate process restart, advance lease, and run `reconcile_once()`.
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1_000);
    let west = StackAuthContext::new("alice", ctx.owner.clone(), "us-west-2");
    let missing = StackBranchError::StackNotFound(mid.name.clone());
    assert_eq!(fx.stack.get(&west, &mid.name), Err(missing.clone()));
    assert_eq!(
        fx.stack.delete(&west, DeleteStackReq::by_name(&mid.name)),
        Err(missing)
    );
    assert_eq!(
        fx.stack
            .registry
            .get(&ctx, &mid.name)
            .unwrap()
            .unwrap()
            .stack,
        mid
    );
    assert!(!fx.branch_router.list_branches(None).unwrap().is_empty());
    let report = fx.stack.reconcile_once().unwrap();
    assert_eq!(
        report,
        ReconcileReport {
            resumed_creating: 0,
            resumed_compensating: 1,
            resumed_deleting: 0,
            resumed_merging: 0,
            resumed_rollback: 0,
            errors: 0,
        }
    );

    // Now compensation completed cleanly: stack is Failed with ZERO residual member branches & anchors.
    let done = fx.stack.get(&ctx, "comp-retry").unwrap();
    assert_eq!(done.state, StackState::Failed);
    assert!(
        done.error
            .as_deref()
            .is_some_and(|e| e.contains("step-2 write error")),
        "original failure reason must be preserved across compensation retries: {:?}",
        done.error
    );
    assert!(
        fx.branch_router.list_branches(None).unwrap().is_empty(),
        "zero residual member branches after compensation completes"
    );
    for shard in fx.router.shards().iter() {
        assert!(
            shard
                .branch_store()
                .get_snapshot_anchor(&done.stack_id)
                .unwrap()
                .is_none(),
            "zero residual shard anchors after compensation completes"
        );
    }
}

#[test]
fn placement_uses_catalog_bindings_and_keeps_fallback_out_of_stack_plans() -> Result<()> {
    use MemberService::*;
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("photos");
    let old = fx.create_kv_table("orders");
    fx.create_vector_table("vectors");
    let check = |kind, name: &str| -> Result<()> {
        let member = fx
            .stack
            .resolve_existing_member("root", &MemberSpec::new(kind, name))?;
        let scope = super::saga::member_scope(kind, name);
        assert_eq!(
            member.shard_id,
            fx.branch_router.shard_for_scope(&scope)?.shard_id
        );
        Ok(())
    };
    check(S3, "photos")?;
    check(Table, "orders")?;
    check(Vector, "vectors")?;
    fx.table_router.delete_table(old)?;
    for (service, name) in [(S3, "dataset-123"), (Table, "orders"), (Vector, "missing")] {
        let scope = super::saga::member_scope(service, name);
        fx.branch_router.shard_for_scope(&scope)?;
        assert!(matches!(
            fx.stack
                .resolve_existing_member("root", &MemberSpec::new(service, name)),
            Err(StackBranchError::MemberNotFound { .. })
        ));
    }
    assert_ne!(fx.create_kv_table("orders"), old);
    check(Table, "orders")?;
    assert!(matches!(
        fx.stack
            .resolve_existing_member("root", &MemberSpec::new(Kv, "unknown")),
        Err(StackBranchError::MemberNotFound { service: Kv, .. })
    ));
    let (stack, _db) = operations::sql_stack(
        fx.router.clone(),
        fx.slab.clone(),
        fx.tables(),
        fx.catalog.clone(),
        &fx.clock,
    );
    let session = contracts::rdb::RdbSessionContext::default();
    let (_, owner) = stack
        .branch_router
        .database_port(&session)?
        .stack_identity(&session.database)?;
    let sql = stack.resolve_existing_member("root", &MemberSpec::new(Rdb, &session.database))?;
    assert_eq!(
        fx.router.shard_by_id(sql.shard_id).unwrap().store_id(),
        owner
    );
    assert!(
        stack
            .resolve_existing_member("root", &MemberSpec::new(Rdb, "missing"))
            .is_err()
    );
    Ok(())
}

#[test]
fn finding8_member_identity_persisted_and_verified_across_recovery() {
    let mut fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("id-photos");
    let orig_tid = fx.create_kv_table("id-orders");

    // Crash after step 0 (bucket created), before step 1 (`id-orders` table).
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

    let ctx = alice_ctx();
    let _ = crashing_svc
        .create(
            &ctx,
            CreateStackReq {
                name: "id-check".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "id-photos"),
                    MemberSpec::new(MemberService::Table, "id-orders"),
                ],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap_err();
    drop(crashing_svc);

    // Verify stable `(shard_id, resource_id)` was persisted in registry before crash.
    let mid = fx.stack.get(&ctx, "id-check").unwrap();
    assert_eq!(mid.state, StackState::Creating);
    let tbl_member = mid
        .members
        .iter()
        .find(|m| m.service == MemberService::Table)
        .unwrap();
    assert_eq!(tbl_member.resource_id, format!("table:{}", orig_tid.0));

    // Drop & recreate `id-orders` so the name now resolves to a DIFFERENT `TableId` incarnation!
    fx.table_router.delete_table(orig_tid).unwrap();
    let new_tid = fx.create_kv_table("id-orders");
    assert_ne!(new_tid, orig_tid);

    // Reopen, expire lease, and run `reconcile_once()` -> MUST detect identity drift and compensate!
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1_000);
    let _ = fx.stack.reconcile_once().unwrap();
    let after = fx.stack.get(&ctx, "id-check").unwrap();
    assert_eq!(
        after.state,
        StackState::Failed,
        "resumed saga must fail closed & compensate when member identity changes"
    );
    assert!(
        after
            .error
            .as_deref()
            .is_some_and(|e| e.contains("identity changed")),
        "expected identity mismatch error, got {:?}",
        after.error
    );
    assert!(
        fx.branch_router.list_branches(None).unwrap().is_empty(),
        "compensation after identity mismatch must leave 0 member branches"
    );
}

#[test]
fn historical_stack_cut_requires_retained_history_and_preserves_read_errors() -> Result<()> {
    use contracts::branch_cow::BRANCH_MAIN_LAST_GEN;
    use std::time::Duration;
    let fx = K4Fixture::open_new(1_700_000_100_000);
    let dataset = fx.create_bucket("scope-photos");
    let shard = fx.router.shard_for_dataset_healthy(dataset)?;
    let store = shard.raw_store();
    let ctx = alice_ctx();
    let create = |ts| {
        fx.stack.create(
            &ctx,
            CreateStackReq {
                as_of: AsOfPoint::TimestampMs(ts),
                ..scoped_req("at-cut")
            },
        )
    };
    let unavailable = |ts| {
        StackBranchError::InvalidArgument(format!(
            "stack history unavailable at timestamp {ts} on shard {}",
            shard.shard_id
        ))
    };
    let ts = 1234;
    assert_eq!(create(ts).unwrap_err(), unavailable(ts));
    let generation = shard.branch_store().record_timestamp(ts)?;
    assert_eq!(create(ts - 1).unwrap_err(), unavailable(ts - 1));
    let (_, cuts) = fx
        .stack
        .initial_shard_cuts(AsOfPoint::TimestampMs(ts), [shard.shard_id].into())?;
    assert_eq!(cuts[0].base_generation, generation);
    assert_eq!(cuts[0].base_timestamp_ms, ts);
    assert!(!cuts[0].latest);
    let stack = create(ts)?;
    assert_eq!(stack.members[0].base_generation, generation);
    fx.stack.delete(&ctx, DeleteStackReq::by_name("at-cut"))?;
    // Force the storage reader through the corrupt generation path.
    store.commit_kv_ops(
        &[volume::KvOp::Put(BRANCH_MAIN_LAST_GEN, b"bad")],
        Duration::from_secs(5),
    )?;
    assert!(
        matches!(create(ts),Err(StackBranchError::Internal(msg)) if msg.contains("last_write_gen"))
    );
    Ok(())
}

fn scoped_req(name: &str) -> CreateStackReq {
    CreateStackReq {
        name: name.into(),
        members: vec![MemberSpec::new(MemberService::S3, "scope-photos")],
        as_of: AsOfPoint::Latest,
        creation_token: None,
    }
}

fn crashing_stack(fx: &K4Fixture) -> StackBranchService {
    crash_service(fx, |point| {
        matches!(
            point,
            SagaFaultPoint::DeleteMember(..) | SagaFaultPoint::CreateMember(..)
        )
    })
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

#[test]
fn typed_pin_targets_round_trip_each_service_and_reject_invalid_plans() {
    use super::cut::{PlanIndex, ResolvedMember, ResourceId};
    use MemberService::*;
    use contracts::branch_stack::{StackMember, StackShardCut, stack_member_branch_id};
    let cuts = [StackShardCut {
        latest: false,
        proof: None,
        shard_id: 7,
        anchored: false,
        base_generation: 1,
        base_timestamp_ms: 42,
    }];
    let rows = [
        (
            S3,
            ResourceId::Dataset(DatasetId(u64::MAX)),
            "dataset:18446744073709551615",
        ),
        (
            Table,
            ResourceId::Table(contracts::table::TableId(42)),
            "table:42",
        ),
        (
            Vector,
            ResourceId::Table(contracts::table::TableId(8)),
            "table:8",
        ),
        (Rdb, ResourceId::Database(u32::MAX), "database:4294967295"),
        (S3, ResourceId::Dataset(DatasetId(1)), "dataset:1"),
    ];
    let initial = PlanIndex::placements(
        rows.iter().map(|&(_, resource_id, _)| {
            Ok(ResolvedMember {
                shard_id: 7,
                resource_id,
            })
        }),
        &cuts,
    )
    .unwrap();
    let mut members: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(i, &(service, id, text))| {
            assert_eq!(id.to_string(), text);
            StackMember {
                service,
                resource: "r".into(),
                resource_id: text.into(),
                shard_id: 7,
                branch_id: stack_member_branch_id("test", service, i).unwrap(),
                base_generation: 0,
                base_timestamp_ms: 42,
            }
        })
        .collect();
    let recovered = PlanIndex::build(&members, &cuts).unwrap();
    assert_eq!(initial.identities, recovered.identities);
    assert_eq!(initial.targets, recovered.targets);
    assert_eq!(
        initial.targets[0].datasets,
        [DatasetId(1), DatasetId(u64::MAX)]
    );
    assert!(initial.targets[0].non_dataset);
    for (kind, id) in [
        (S3, "dataset:01"),
        (Table, "dataset:42"),
        (Vector, "table:x"),
        (Rdb, "database:4294967296"),
        (Kv, "table:x"),
    ] {
        members[0].service = kind;
        members[0].resource_id = id.into();
        assert!(PlanIndex::build(&members, &cuts).is_err());
    }
}

#[test]
fn indexed_targets_match_ordered_traversal_for_shared_and_distinct_shards() {
    use super::cut::PlanIndex;
    use contracts::branch_stack::{StackMember, StackShardCut, stack_member_branch_id};
    for size in [1, 8, 64] {
        for shards in [1, size] {
            let cuts: Vec<_> = (0..shards)
                .rev()
                .map(|i| StackShardCut {
                    latest: false,
                    proof: None,
                    shard_id: i * 7,
                    anchored: false,
                    base_generation: u64::from(i) + 1,
                    base_timestamp_ms: 42,
                })
                .collect();
            let members: Vec<_> = (0..size)
                .map(|i| {
                    let service = if i % 4 == 3 {
                        MemberService::Table
                    } else {
                        MemberService::S3
                    };
                    StackMember {
                        service,
                        resource: format!("resource-{i}"),
                        shard_id: (i % shards) * 7,
                        resource_id: if service == MemberService::S3 {
                            format!("dataset:{}", size - i / 2)
                        } else {
                            format!("table:{i}")
                        },
                        branch_id: stack_member_branch_id("test", service, i as usize).unwrap(),
                        base_timestamp_ms: 42,
                        base_generation: 0,
                    }
                })
                .collect();
            for _ in 0..2 {
                let index = PlanIndex::build(&members, &cuts).unwrap();
                assert_eq!(index.visits, (cuts.len(), members.len()));
                for (cut, targets) in cuts.iter().zip(&index.targets) {
                    let ids: BTreeSet<_> = members
                        .iter()
                        .filter(|m| m.shard_id == cut.shard_id)
                        .map(|m| {
                            m.resource_id
                                .strip_prefix("dataset:")
                                .map(|raw| DatasetId(raw.parse().unwrap()))
                        })
                        .collect();
                    assert_eq!(targets.non_dataset, ids.contains(&None));
                    assert_eq!(
                        targets.datasets,
                        ids.into_iter().flatten().collect::<Vec<_>>()
                    );
                }
                for (i, m) in members.iter().enumerate() {
                    assert_eq!(
                        Some(&cuts[index.member_cuts[i]]),
                        cuts.iter().find(|c| c.shard_id == m.shard_id)
                    );
                }
            }
        }
    }
}

#[test]
fn compact_checkpoints_survive_reopen_and_replay_without_plan_writes() {
    use contracts::table::platform_specs::StackPlanPart;
    let ctx = alice_ctx();
    let mut fx = K4Fixture::open_new(1_700_000_100_000);
    let mut members = Vec::new();
    for size in [1, 8, 64] {
        while members.len() < size {
            let name = format!("plan-bucket-{:02}", members.len());
            fx.create_bucket(&name);
            members.push(MemberSpec::new(MemberService::S3, &name));
        }
        let name = "checkpoint";
        let svc = StackBranchService::new(StackBranchDeps {
            branch_router: fx.branch_router.clone(),
            catalog: fx.catalog.clone(),
            table_router: fx.table_router.clone(),
            table_port: fx.table_router.clone(),
            ensure_port: fx.table_router.clone(),
        })
        .with_clock(fx.clock.clone())
        .with_fault_hook(Arc::new(move |point| {
            if matches!(point, SagaFaultPoint::CreateMember(i, _) if i == size / 2) {
                SagaFaultAction::SimulateCrash
            } else {
                SagaFaultAction::Continue
            }
        }));
        INDEX_BUILDS.set(0);
        WRITES.take();
        assert!(
            svc.create(
                &ctx,
                CreateStackReq {
                    name: name.into(),
                    members: members.clone(),
                    as_of: AsOfPoint::Latest,
                    creation_token: None,
                }
            )
            .is_err()
        );
        drop(svc);
        assert_eq!(INDEX_BUILDS.get(), 1);
        let initial = WRITES.take();
        let (plan, mut progress): (Vec<_>, Vec<_>) =
            initial.into_iter().partition(|(plan, _)| *plan);
        assert_eq!(plan.len(), 2);
        let stale = fx.stack.registry.get(&ctx, name).unwrap().unwrap();
        assert_eq!(stale.stack.step as usize, size / 2);
        fx.reopen_clean();
        fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
        INDEX_BUILDS.set(0);
        assert_eq!(fx.stack.reconcile_once().unwrap().resumed_creating, 1);
        assert_eq!(INDEX_BUILDS.get(), 1);
        assert_eq!(fx.stack.reconcile_once().unwrap().resumed_creating, 0);
        let replay = WRITES.take();
        assert_eq!(replay.len(), size - size / 2 + 2); // takeover, remaining members, Ready
        progress.extend(replay);
        assert!(progress.iter().all(|(plan, bytes)| !plan && *bytes < 512));
        eprintln!(
            "members={size} publication={plan:?} checkpoint bytes={:?}",
            progress.iter().map(|(_, n)| n).collect::<BTreeSet<_>>()
        );
        fx.reopen_clean();
        let reg = &fx.stack.registry;
        let ready = reg.get(&ctx, name).unwrap().unwrap();
        assert_eq!(ready.stack.state, StackState::Ready);
        assert_eq!(ready.index.targets, stale.index.targets);
        assert_eq!(ready.index.identities, stale.index.identities);
        assert_eq!(ready.stack.members.len(), size);
        assert_eq!(ready.shard_cuts, stale.shard_cuts);
        for (i, m) in ready.stack.members.iter().enumerate() {
            assert_eq!(m.branch_id, stale.stack.members[i].branch_id);
            assert_eq!(
                m.base_generation,
                ready.shard_cuts[ready.index.member_cuts[i]].base_generation
            );
        }
        assert!(matches!(
            reg.cas_update(&stale, ready.row_etag),
            Err(StackBranchError::StackBusy { .. })
        ));
        fx.stack
            .delete(&ctx, DeleteStackReq::by_name(name))
            .unwrap();
        for part in [StackPlanPart::Members, StackPlanPart::Cuts] {
            let resp = fx
                .table_router
                .get_item(&GetItemReq {
                    table_id: reg.existing_table_id().unwrap().unwrap(),
                    key: TableKey {
                        pk: KeyScalar::String(part.pk(&ready.stack.stack_id)),
                        sk: None,
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                })
                .unwrap();
            assert!(resp.item.is_none());
        }
    }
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

#[test]
fn expired_foreign_stack_is_absent_before_recovery_or_delete() {
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("scope-photos");
    let east = alice_ctx();
    let west = alice_in("https://issuer.test", "root", "us-west-2");
    let other = alice_in("https://issuer.test", "other", "us-east-1");
    let foreign = alice_in("https://foreign.test", "root", "us-east-1");
    let name = "scope-crash";
    let reg = &fx.stack.registry;
    let initial = fx.kv_key_set_across_all_shards();
    assert!(reg.get(&east, name).unwrap().is_none());
    assert_eq!(fx.kv_key_set_across_all_shards(), initial);
    // Provision the persistent registry before measuring.
    assert!(
        fx.stack
            .list(&east, ListStackReq::default())
            .unwrap()
            .items
            .is_empty()
    );
    let decisions = fx.provision_decisions();
    let decision_shard = fx
        .router
        .shard_for_key_healthy(&decisions.0.to_be_bytes())
        .unwrap()
        .shard_id;
    let mut expected_keys = fx.kv_key_set_across_all_shards();
    fx.assert_empty_cas();
    let mut check_cleanup = |stack: &contracts::branch_stack::StackRef| {
        // Pool retains one Released fence per incarnation. The history watermark
        // and child index readiness marker belong to the shard.
        // No pin, proof, member or registry row may remain.
        let [member] = stack.members.as_slice() else {
            panic!("expected one bucket member");
        };
        let shard = fx.router.shard_by_id(member.shard_id).unwrap();
        let branches = shard.branch_store();
        assert!(
            branches
                .get_snapshot_anchor(&stack.stack_id)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            branches.anchor_snapshot_cut(&stack.stack_id, AsOfPoint::Latest, None, u64::MAX),
            Err(Error::Conflict(_))
        ));
        assert!(expected_keys.insert((
            member.shard_id,
            contracts::branch_cow::branch_anchor_key(&stack.stack_id),
        )));
        let watermark = contracts::branch_cow::BRANCH_MAIN_LAST_GEN;
        expected_keys.insert((member.shard_id, watermark.to_vec()));
        expected_keys.insert((
            member.shard_id,
            contracts::branch_cow::HIST_GEN_MARKER.to_vec(),
        ));
        let ready = contracts::branch_cow::BRANCH_CHILD_READY;
        expected_keys.insert((member.shard_id, ready.to_vec()));
        // No later main writes in this fixture, so the exact cut must survive release.
        let snap = shard.raw_store().snapshot().unwrap();
        assert_eq!(snap.get(ready).unwrap().as_deref(), Some([].as_slice()));
        assert_eq!(
            snap.get(watermark).unwrap().as_deref(),
            Some(member.base_generation.to_be_bytes().as_slice())
        );
        use contracts::table::decision::{
            BranchDecision, BranchPhase, BranchReservation, BranchReservationPort,
        };
        let query = BranchDecision::Read(member.branch_id.as_str().to_owned());
        let key = table::keys::row_key(
            decisions,
            &TableKey {
                pk: KeyScalar::Binary(vec![query.bucket()]),
                sk: Some(KeyScalar::Binary(query.key())),
            },
        )
        .unwrap();
        assert!(expected_keys.insert((decision_shard, key)));
        let key = BranchReservation::stamp_key(&member.branch_id);
        let fence = snap
            .get_with(&key, BranchReservation::decode)
            .unwrap()
            .unwrap();
        assert_eq!(fence.phase, BranchPhase::Deleting);
        assert_eq!(
            fx.tables().branch_decision(query).unwrap(),
            Some(fence.successor(BranchPhase::Vacant).unwrap())
        );
        assert!(expected_keys.insert((member.shard_id, key)));
        assert_eq!(fx.kv_key_set_across_all_shards(), expected_keys);
        fx.assert_empty_cas();
    };
    let crashing = crashing_stack(&fx);
    crashing.create(&east, scoped_req(name)).unwrap_err();
    let before = reg.get(&east, name).unwrap().unwrap();
    assert_eq!(before.stack.state, StackState::Creating);
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    assert_eq!(before.stack.qualified_owner().unwrap(), &east.owner);
    for denied in [&west, &other, &foreign] {
        let absent = StackBranchError::StackNotFound(name.into());
        assert_eq!(fx.stack.get(denied, name), Err(absent.clone()));
        assert_eq!(
            fx.stack.delete(denied, DeleteStackReq::by_name(name)),
            Err(absent)
        );
        assert!(
            fx.stack
                .list(denied, ListStackReq::default())
                .unwrap()
                .items
                .is_empty()
        );
    }
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());
    let unchanged = reg.get(&east, name).unwrap().unwrap();
    assert_eq!(unchanged.row_etag, before.row_etag);
    assert_eq!(unchanged.stack, before.stack);
    assert_eq!(fx.stack.get(&east, name).unwrap().state, StackState::Ready);
    assert_eq!(
        fx.stack.create(&west, scoped_req(name)),
        Err(StackBranchError::StackExists(name.into()))
    );
    let stale = reg.get(&east, name).unwrap().unwrap();
    crashing
        .delete(&east, DeleteStackReq::by_name(name))
        .unwrap_err();
    let deleting = reg.get(&east, name).unwrap().unwrap();
    assert_eq!(deleting.stack.state, StackState::Deleting);
    assert_eq!(deleting.lease_epoch, stale.lease_epoch + 1);
    assert_eq!(deleting.row_etag, stale.row_etag + 1);
    assert!(matches!(
        fx.stack.resume_deleting_row(stale.clone()),
        Err(StackBranchError::StackBusy { .. })
    ));
    fx.clock.advance(STACK_SAGA_LEASE_MS - 1);
    assert_eq!(
        fx.stack.delete(&east, DeleteStackReq::by_name(name)),
        Err(StackBranchError::StackBusy {
            state: StackState::Deleting
        })
    );
    fx.clock.advance(1);
    let absent = StackBranchError::StackNotFound(name.into());
    assert_eq!(fx.stack.get(&west, name), Err(absent.clone()));
    assert_eq!(
        fx.stack.delete(&west, DeleteStackReq::by_name(name)),
        Err(absent.clone())
    );
    assert_eq!(
        reg.get(&east, name).unwrap().unwrap().row_etag,
        deleting.row_etag
    );
    assert_eq!(fx.branch_router.list_branches(None).unwrap().len(), 1);
    assert_eq!(fx.stack.get(&east, name), Err(absent));
    assert!(reg.get(&east, name).unwrap().is_none());
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());
    check_cleanup(&stale.stack);
    let recreated = fx.stack.create(&west, scoped_req(name)).unwrap();
    assert_ne!(stale.stack.stack_id, recreated.stack_id);
    assert_eq!(
        fx.stack.get(&east, name),
        Err(StackBranchError::StackNotFound(name.into()))
    );
    let mut wrong_scope = reg.get(&west, name).unwrap().unwrap();
    wrong_scope.stack.region.clone_from(&east.region);
    for row in [stale, wrong_scope] {
        assert!(matches!(
            reg.cas_update(&row, row.row_etag),
            Err(StackBranchError::StackBusy { .. })
        ));
        assert!(matches!(
            reg.cas_delete(&row),
            Err(StackBranchError::StackBusy { .. })
        ));
    }
    assert_eq!(fx.stack.get(&west, name).unwrap(), recreated);
    fx.stack
        .delete(&west, DeleteStackReq::by_name(name))
        .unwrap();
    check_cleanup(&recreated);
    assert!(reg.get(&west, name).unwrap().is_none());
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());
}

// Keep input preparation, result comparisons and diagnostics outside the
// thread-local counter. Include transient allocations as well as retained ones.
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
fn dense_stack_pages_read_each_full_member_plan_once() {
    use contracts::branch_stack::MAX_STACK_MEMBERS;
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("scope-photos");
    let ctx = alice_ctx();
    let reg = &fx.stack.registry;
    fx.stack.create(&ctx, scoped_req("seed")).unwrap();
    let mut row = reg.get(&ctx, "seed").unwrap().unwrap();
    row.stack
        .members
        .resize(MAX_STACK_MEMBERS, row.stack.members[0].clone());
    use super::registry::{decode_listing, decode_row, encode_checkpoint};
    row.stack.step = MAX_STACK_MEMBERS as u32;
    let item = encode_checkpoint(&row, row.row_etag);
    let mut members = serde_json::to_string(&row.stack.members).unwrap();
    let mut cuts = serde_json::to_string(&row.shard_cuts).unwrap();
    let compare = |members: &str, cuts: &str| {
        let plans = || {
            (
                serde_json::from_str(members).unwrap(),
                serde_json::from_str(cuts).unwrap(),
            )
        };
        let (listed, listing) = measured(|| {
            let (m, c) = plans();
            decode_listing(&item, m, c).unwrap()
        });
        let (restored, recovery) = measured(|| {
            let (m, c) = plans();
            decode_row(&item, m, c).unwrap()
        });
        assert_eq!(listed, restored.stack);
        assert_eq!(restored.shard_cuts, row.shard_cuts);
        assert!(listing.count_total < recovery.count_total);
        assert!(
            listing.bytes_total + std::mem::size_of_val(row.shard_cuts.as_slice()) as u64
                <= recovery.bytes_total
        );
        [listing, recovery]
    };
    let dense = compare(&members, &cuts);
    members.push_str(&" ".repeat(65536));
    cuts.push_str(&" ".repeat(65536));
    assert_eq!(compare(&members, &cuts), dense);
    for i in 0..200 {
        row.stack.name = format!("dense-{i:03}");
        row.stack.stack_id =
            contracts::branch_stack::generate_stack_ulid(fx.clock.now_ms()).unwrap();
        reg.insert_creating(&row, None).unwrap();
    }
    let mut page = PageReq {
        limit: Some(1),
        cursor: None,
    };
    let mut row_bytes = None;
    for i in 0..200 {
        let name = format!("dense-{i:03}");
        let recovered = reg.get(&ctx, &name).unwrap().unwrap();
        assert_eq!(recovered.shard_cuts, row.shard_cuts);
        let result = reg.list_scoped(&ctx, Some("dense-"), &page).unwrap();
        assert_eq!(result.items, [recovered.stack]);
        let reads = *reg.list_reads.lock();
        assert_eq!(reads.rows, i + 1);
        assert_eq!(reads.bytes, (i + 1) * *row_bytes.get_or_insert(reads.bytes));
        assert_eq!(result.next_cursor.is_some(), i < 199);
        page.cursor = result.next_cursor;
    }
}

#[test]
fn scoped_pages_follow_interleaved_index_rows_and_reject_cursor_reuse() {
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("scope-photos");
    let east = alice_ctx();
    let west = alice_in("https://issuer.test", "root", "us-west-2");
    let other = alice_in("https://issuer.test", "other", "us-east-1");
    let foreign = alice_in("https://foreign.test", "root", "us-east-1");
    for (ctx, name) in [
        (&west, "snap-a"),
        (&east, "snap-b"),
        (&west, "snap-c"),
        (&east, "snap-d"),
        (&west, "snap-e"),
        (&other, "snap-b"),
        (&east, "test-x"),
    ] {
        fx.stack.create(ctx, scoped_req(name)).unwrap();
    }
    let list = |ctx, prefix: &str, cursor| {
        fx.stack.list(
            ctx,
            ListStackReq {
                prefix: Some(prefix.into()),
                page: PageReq {
                    limit: Some(1),
                    cursor,
                },
            },
        )
    };
    for bad in ["", "??", "00000000000000000000000000", &"x".repeat(4096)] {
        assert!(matches!(
            list(&east, "snap-", Some(bad.into())),
            Err(StackBranchError::InvalidArgument(_))
        ));
    }
    let leading = list(&east, "snap-", None).unwrap();
    assert!(leading.items.is_empty());
    assert!(leading.next_cursor.is_some());
    let first = list(&east, "snap-", leading.next_cursor).unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].name, "snap-b");
    let token = first.next_cursor.unwrap();
    for (ctx, prefix) in [
        (&west, "snap-"),
        (&other, "snap-"),
        (&foreign, "snap-"),
        (&east, "snap"),
    ] {
        assert!(matches!(
            list(ctx, prefix, Some(token.clone())),
            Err(StackBranchError::InvalidArgument(_))
        ));
    }
    let middle = list(&east, "snap-", Some(token)).unwrap();
    assert!(middle.items.is_empty());
    let last = list(&east, "snap-", middle.next_cursor).unwrap();
    assert_eq!(last.items.len(), 1);
    assert_eq!(last.items[0].name, "snap-d");
    assert!(last.next_cursor.is_some());
    let trailing = list(&east, "snap-", last.next_cursor).unwrap();
    assert!(trailing.items.is_empty());
    assert!(trailing.next_cursor.is_none());
    let own = list(&other, "snap-", None).unwrap();
    assert_eq!(own.items.len(), 1);
    assert_eq!(own.items[0].account, other.account);
    assert!(own.next_cursor.is_none());
}

#[test]
fn explicit_empty_region_never_matches_missing_or_malformed_scope() {
    use contracts::table::platform_specs::{branch_stack_attrs as attrs, branch_stack_pk};
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("scope-photos");
    let ctx = alice_in("https://issuer.test", "root", "");
    let name = "empty-region";
    let created = fx.stack.create(&ctx, scoped_req(name)).unwrap();
    assert_eq!(fx.stack.get(&ctx, name).unwrap(), created);
    assert_eq!(
        fx.stack.get(&alice_ctx(), name),
        Err(StackBranchError::StackNotFound(name.into()))
    );
    let table_id = fx.stack.registry.existing_table_id().unwrap().unwrap();
    let original = fx
        .table_router
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(branch_stack_pk(&ctx.account, name)),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .unwrap();
    use contracts::table::platform_specs::StackPlanPart;
    let put = |item| {
        fx.table_router
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap()
    };
    for (part, value) in [
        (Some(StackPlanPart::Cuts), AttributeValue::S("[{}]".into())),
        (None, AttributeValue::N("-1".into())),
        (
            Some(StackPlanPart::Members),
            AttributeValue::S("invalid".into()),
        ),
    ] {
        let (mut item, field) = match part {
            Some(part) => (
                fx.table_router
                    .get_item(&GetItemReq {
                        table_id,
                        key: TableKey {
                            pk: KeyScalar::String(part.pk(&created.stack_id)),
                            sk: None,
                        },
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                    })
                    .unwrap()
                    .item
                    .unwrap(),
                part.attribute(),
            ),
            None => (original.clone(), attrs::ROW_ETAG),
        };
        let clean = item.clone();
        item.insert(field.into(), value);
        put(item);
        assert!(matches!(
            fx.stack.list(&ctx, ListStackReq::default()),
            Err(StackBranchError::Internal(_))
        ));
        assert!(matches!(
            fx.stack.get(&ctx, name),
            Err(StackBranchError::Internal(_))
        ));
        put(clean);
    }
    for (field, value) in [
        (super::registry::QUALIFIED_OWNER, None),
        (
            super::registry::QUALIFIED_OWNER,
            Some(AttributeValue::S("alice".into())),
        ),
        (
            super::registry::QUALIFIED_OWNER,
            Some(AttributeValue::S(
                "v1 https://foreign.test root sub alice".into(),
            )),
        ),
        (attrs::REGION, None),
        (attrs::REGION, Some(AttributeValue::N("1".into()))),
        (attrs::ACCOUNT, Some(AttributeValue::S("other".into()))),
    ] {
        let mut item = original.clone();
        item.remove(field);
        // The audit label is never a fallback, even when it looks qualified.
        item.insert(
            attrs::OWNER_PRINCIPAL.into(),
            AttributeValue::S(ctx.owner.encode()),
        );
        if let Some(v) = value {
            item.insert(field.into(), v);
        }
        BEFORE_PLAN_READ.set(Some(Box::new(|| panic!("out-of-scope plan read"))));
        fx.table_router
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        let missing = StackBranchError::StackNotFound(name.into());
        assert_eq!(fx.stack.get(&ctx, name), Err(missing.clone()));
        assert_eq!(
            fx.stack.delete(&ctx, DeleteStackReq::by_name(name)),
            Err(missing)
        );
        assert!(
            fx.stack
                .list(&ctx, ListStackReq::default())
                .unwrap()
                .items
                .is_empty()
        );
    }
    assert!(BEFORE_PLAN_READ.take().is_some());
    fx.table_router
        .put_item(&PutItemReq {
            table_id,
            item: original,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name(name))
        .unwrap();
    assert!(fx.branch_router.list_branches(None).unwrap().is_empty());
}

#[test]
fn sparse_list_bounds_queries_and_resumes_across_foreign_runs() {
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("scope-photos");
    let ctx = alice_ctx();
    let reg = &fx.stack.registry;
    let expected = ["snap-b", "snap-c", "snap-e"];
    for name in expected {
        fx.stack.create(&ctx, scoped_req(name)).unwrap();
    }
    let mut foreign = reg.get(&ctx, expected[0]).unwrap().unwrap();
    foreign.stack.region = "us-west-2".into();
    for prefix in ["snap-a", "snap-f"] {
        for i in 0..105 {
            foreign.stack.name = format!("{prefix}-foreign-{i:03}");
            // Each checkpoint claims its own immutable plan keys.
            foreign.stack.stack_id =
                contracts::branch_stack::generate_stack_ulid(fx.clock.now_ms()).unwrap();
            reg.insert_creating(&foreign, None).unwrap();
        }
    }
    let mut cursor = None;
    let mut seen = Vec::new();
    let mut empty_pages = 0;
    let total_rows = 2 * 105 + expected.len();
    for _ in 0..total_rows {
        let before = *reg.list_reads.lock();
        let page = fx
            .stack
            .list(
                &ctx,
                ListStackReq {
                    prefix: Some("snap-".into()),
                    page: PageReq {
                        limit: Some(1),
                        cursor: cursor.take(),
                    },
                },
            )
            .unwrap();
        let after = *reg.list_reads.lock();
        assert_eq!(after.queries - before.queries, 1);
        assert_eq!(after.rows - before.rows, 1);
        assert!(after.bytes > before.bytes);
        assert!(page.items.len() <= 1);
        seen.extend(page.items.into_iter().map(|stack| stack.name));
        cursor = page.next_cursor;
        let Some(token) = &cursor else { break };
        assert_eq!(token.len(), 26);
        assert!(token.bytes().all(|b| b.is_ascii_alphanumeric()));
        if seen.is_empty() {
            empty_pages += 1;
        }
    }
    assert!(cursor.is_none());
    assert_eq!(empty_pages, 105);
    assert_eq!(seen, expected);
}

#[test]
fn recovery_preserves_query_failure_and_services_later_states() -> Result<()> {
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("scope-photos");
    let ctx = alice_ctx();
    fx.stack.create(&ctx, scoped_req("remove"))?;
    crash_service(&fx, |p| matches!(p, SagaFaultPoint::DeleteMember(..)))
        .delete(&ctx, DeleteStackReq::by_name("remove"))
        .unwrap_err();
    crashing_stack(&fx)
        .create(&ctx, scoped_req("resume"))
        .unwrap_err();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    let calls = Arc::new(AtomicU64::new(0));
    let count = calls.clone();
    let port = contracts::test_support::HookedTable::new(fx.tables()).on_query(move |port, req| {
        assert_eq!(req.limit, 64);
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(Error::backend_message("transport unavailable"));
        }
        port.query(req)
    });
    let svc = StackBranchService::new(StackBranchDeps {
        branch_router: fx.branch_router.clone(),
        catalog: fx.catalog.clone(),
        table_router: fx.tables(),
        table_port: Arc::new(port),
        ensure_port: fx.tables(),
    })
    .with_clock(fx.clock.clone());
    assert!(
        matches!(svc.reconcile_once(), Err(StackBranchError::Internal(msg)) if msg.contains("transport unavailable"))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    assert!(fx.stack.registry.get(&ctx, "remove")?.is_none());
    assert_eq!(svc.reconcile_once()?.resumed_creating, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 12);
    Ok(())
}

#[test]
fn reconcile_resumes_after_a_full_batch_without_regions() {
    malformed_pages(false);
}

#[test]
fn reconcile_resumes_after_invalid_and_mixed_pages() {
    malformed_pages(true);
}

fn malformed_pages(mixed: bool) {
    use contracts::table::platform_specs::{branch_stack_attrs as attrs, branch_stack_pk};
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("scope-photos");
    let ctx = alice_ctx();
    let name = "valid-crash";
    crashing_stack(&fx)
        .create(&ctx, scoped_req(name))
        .unwrap_err();
    let reg = &fx.stack.registry;
    let table_id = reg.existing_table_id().unwrap().unwrap();
    let read = |pk| {
        fx.table_router
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(pk),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .unwrap()
    };
    let mut template = read(branch_stack_pk(&ctx.account, name));

    template.insert(
        attrs::UPDATED_AT_MS.into(),
        AttributeValue::N((fx.clock.now_ms() - 1).to_string()),
    );
    let mut malformed = Vec::new();
    for i in 0..(64 + usize::from(mixed)) {
        let bad_name = format!("bad-{i:02}");
        let pk = branch_stack_pk(&ctx.account, &bad_name);
        let mut item = template.clone();
        item.insert(attrs::PK.into(), AttributeValue::S(pk.clone()));
        item.insert(attrs::STACK_NAME.into(), AttributeValue::S(bad_name));
        match if mixed { i % 4 } else { 1 } {
            0 => item.remove(attrs::ROW_ETAG),
            1 => item.remove(attrs::REGION),
            2 => item.remove(attrs::CUTS_PUBLISHED),
            _ => item.insert(
                attrs::STACK_ID.into(),
                AttributeValue::S(
                    contracts::branch_stack::generate_stack_ulid(fx.clock.now_ms()).unwrap(),
                ),
            ),
        };
        fx.table_router
            .put_item(&PutItemReq {
                table_id,
                item: item.clone(),
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        malformed.push((pk, item));
    }
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    assert_eq!(
        fx.stack.reconcile_once().unwrap(),
        ReconcileReport {
            errors: 64,
            ..Default::default()
        }
    );
    assert_eq!(
        reg.get(&ctx, name).unwrap().unwrap().stack.state,
        StackState::Creating
    );
    assert_eq!(
        fx.stack.reconcile_once().unwrap(),
        ReconcileReport {
            resumed_creating: 1,
            errors: usize::from(mixed),
            ..Default::default()
        }
    );
    assert_eq!(
        reg.get(&ctx, name).unwrap().unwrap().stack.state,
        StackState::Ready
    );
    for (pk, original) in malformed {
        assert_eq!(read(pk), original);
    }
}

#[test]
fn lease_boundary_renewal_and_restart_at_claim_release_and_delete() {
    let mut fx = K4Fixture::open_new(1_700_000_200_000);
    let ctx = alice_ctx();
    fx.create_bucket("lease-source");
    let name = "lease-boundary";
    let req = || CreateStackReq {
        name: name.into(),
        members: vec![MemberSpec::new(MemberService::S3, "lease-source")],
        as_of: AsOfPoint::Latest,
        creation_token: None,
    };
    assert!(!super::lease_expired(0, STACK_SAGA_LEASE_MS - 1));
    assert!(
        crash_service(&fx, |p| matches!(p, SagaFaultPoint::Claimed))
            .create(&ctx, req())
            .is_err()
    );
    fx.reopen_clean();
    let observed = fx.stack.registry.get(&ctx, name).unwrap().unwrap();
    assert!(!observed.cuts_published);
    fx.clock.advance(STACK_SAGA_LEASE_MS - 1);
    let reg = &fx.stack.registry;
    for (advance, expired) in [(0, false), (1, true), (1, true)] {
        fx.clock.advance(advance);
        assert_eq!(fx.stack.ensure_lease_active(&observed).is_err(), expired);
        let cutoff = super::lease_cutoff(fx.clock.now_ms()).unwrap();
        let candidates = reg
            .query_expired_in_state(
                reg.existing_table_id().unwrap().unwrap(),
                StackState::Creating,
                cutoff,
                1,
                &mut 0,
            )
            .unwrap();
        assert_eq!(candidates.len(), usize::from(expired));
        if !expired {
            assert!(matches!(
                fx.stack.recover(observed.clone()),
                Ok(super::Recovery::Observed(_))
            ));
        }
    }
    // Renewal after discovery invalidates even a still-expired snapshot.
    let mut renewed = observed.clone();
    renewed.stack.updated_at_ms = fx.clock.now_ms();
    reg.cas_update(&renewed, renewed.row_etag).unwrap();
    assert!(matches!(
        fx.stack.recover(observed),
        Err(StackBranchError::StackBusy { .. })
    ));
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_creating, 0);
    fx.clock.advance(STACK_SAGA_LEASE_MS);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_creating, 1);
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name(name))
        .unwrap();
    // The branch exists on disk while the checkpoint still says step zero.
    assert!(
        crash_service(&fx, |p| matches!(p, SagaFaultPoint::MemberCreated))
            .create(&ctx, req())
            .is_err()
    );
    fx.reopen_clean();
    let pending = fx.stack.get(&ctx, name).unwrap();
    assert_eq!(pending.step, 0);
    fx.clock.advance(STACK_SAGA_LEASE_MS);
    let replayed = fx.stack.get(&ctx, name).unwrap();
    assert_eq!(replayed.state, StackState::Ready);
    assert_eq!(replayed.members[0].branch_id, pending.members[0].branch_id);
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name(name))
        .unwrap();
    assert!(
        crash_service(&fx, |p| matches!(p, SagaFaultPoint::Released))
            .create(&ctx, req())
            .is_err()
    );
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS);
    assert_eq!(fx.stack.get(&ctx, name).unwrap().state, StackState::Ready);
    assert!(
        crash_service(&fx, |p| matches!(p, SagaFaultPoint::DeleteMember(..)))
            .delete(&ctx, DeleteStackReq::by_name(name))
            .is_err()
    );
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_deleting, 1);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_deleting, 0);
    assert!(matches!(
        fx.stack.get(&ctx, name),
        Err(StackBranchError::StackNotFound(_))
    ));
}

#[test]
fn registry_writes_guard_revision_epoch_and_reused_name() {
    let fx = K4Fixture::open_new(1_700_000_200_000);
    let ctx = alice_ctx();
    fx.create_bucket("scope-photos");
    let name = "registry-reuse";
    let old = fx.stack.create(&ctx, scoped_req(name)).unwrap();
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name(name))
        .unwrap();
    assert!(
        crash_service(&fx, |p| matches!(p, SagaFaultPoint::Claimed))
            .create(&ctx, scoped_req(name))
            .is_err()
    );
    let reg = &fx.stack.registry;
    let mut row = reg.get(&ctx, name).unwrap().unwrap();
    assert_ne!(row.stack.stack_id, old.stack_id);
    fx.stack.capture_latest_cut(&mut row).unwrap();
    row.cuts_published = true;
    let mut revision = row.clone();
    revision.row_etag += 1;
    let mut incarnation = row.clone();
    incarnation.stack.stack_id = old.stack_id;
    let mut epoch = row.clone();
    epoch.lease_epoch += 1;
    for mut rejected in [revision, incarnation, epoch] {
        assert!(matches!(
            reg.publish_cuts(&rejected),
            Err(StackBranchError::StackBusy { .. })
        ));
        assert!(matches!(
            reg.cas_update(&rejected, rejected.row_etag),
            Err(StackBranchError::StackBusy { .. })
        ));
        assert!(matches!(
            reg.cas_delete(&rejected),
            Err(StackBranchError::StackBusy { .. })
        ));
        assert!(matches!(
            reg.takeover(&mut rejected, fx.clock.now_ms()),
            Err(StackBranchError::StackBusy { .. })
        ));
        let intact = reg.get(&ctx, name).unwrap().unwrap();
        assert_eq!(intact.row_etag, row.row_etag);
        assert!(!intact.cuts_published);
    }
    row.row_etag = reg.publish_cuts(&row).unwrap();
    row.row_etag = reg.cas_update(&row, row.row_etag).unwrap();
    reg.takeover(&mut row, fx.clock.now_ms()).unwrap();
    fx.clock.advance(STACK_SAGA_LEASE_MS);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_creating, 1);
    fx.stack
        .delete(&ctx, DeleteStackReq::by_name(name))
        .unwrap();
    assert!(reg.get(&ctx, name).unwrap().is_none());
}

#[test]
fn delete_between_checkpoint_and_plan_reads_skips_only_stale_incarnations() {
    use contracts::table::{DeleteItemReq, platform_specs::StackPlanPart};
    let fx = K4Fixture::open_new(1_700_000_100_000);
    fx.create_bucket("plan-source");
    let request = |name: &str| CreateStackReq {
        name: name.into(),
        members: vec![MemberSpec::new(MemberService::S3, "plan-source")],
        as_of: AsOfPoint::Latest,
        creation_token: None,
    };
    let ctx = alice_ctx();
    let old = fx.stack.create(&ctx, request("alpha")).unwrap();
    let live = fx.stack.create(&ctx, request("beta")).unwrap();
    let svc = fx.stack.clone();
    BEFORE_PLAN_READ.set(Some(Box::new(move || {
        svc.delete(&alice_ctx(), DeleteStackReq::by_name("alpha"))
            .unwrap();
        svc.create(&alice_ctx(), request("alpha")).unwrap();
    })));
    let page = fx
        .stack
        .registry
        .list_scoped(&ctx, None, &PageReq::default())
        .unwrap();
    assert_eq!(page.items, vec![live.clone()]);
    assert_ne!(fx.stack.get(&ctx, "alpha").unwrap().stack_id, old.stack_id);

    let svc = fx.stack.clone();
    BEFORE_PLAN_READ.set(Some(Box::new(move || {
        svc.delete(&alice_ctx(), DeleteStackReq::by_name("alpha"))
            .unwrap()
    })));
    assert!(matches!(
        fx.stack.get(&ctx, "alpha"),
        Err(StackBranchError::StackNotFound(_))
    ));

    fx.table_router
        .delete_item(&DeleteItemReq {
            table_id: fx.stack.registry.existing_table_id().unwrap().unwrap(),
            key: TableKey {
                pk: KeyScalar::String(StackPlanPart::Cuts.pk(&live.stack_id)),
                sk: None,
            },
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    assert!(
        matches!(fx.stack.get(&ctx, "beta"), Err(StackBranchError::Internal(msg)) if msg.contains("missing stack plan"))
    );
}

#[test]
fn branch_slot_pool_and_sql_share_local_inventory_across_restart() -> Result<()> {
    use contracts::{
        branch::{BranchId, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq},
        table::PlatformTableClient,
    };
    use rdb::storage::branch_io::RdbBranchAdapter;
    let mut fx = K4Fixture::open_new(1_700_000_000_000);
    let engine = |fx: &K4Fixture| {
        rdb::RdbEngine::open(
            Arc::new(crate::runtime::rdb::MicroStoreRdbRouter {
                router: fx.router.clone(),
            }),
            fx.slab.clone(),
            PlatformTableClient::new(fx.tables(), fx.tables()),
            None,
            Default::default(),
        )
        .with_branch_writer(fx.tables())
    };
    let session = contracts::rdb::RdbSessionContext::default();
    let branch_id = BranchId::parse("rdb/inventory")?;
    let sql = CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Database("postgres".into()),
        as_of: None,
        owner: None,
    };
    let pool = CreateBranchReq {
        scope: BranchScope::Table("inventory".into()),
        ..sql.clone()
    };
    let delete = DeleteBranchReq {
        branch_id: branch_id.clone(),
    };
    {
        let db = engine(&fx);
        let adapter = RdbBranchAdapter::new(&db, &session);
        let start = Barrier::new(2);
        let (left, right) = thread::scope(|scope| {
            let worker = scope.spawn(|| {
                start.wait();
                adapter.create_branch(&sql)
            });
            start.wait();
            let other = fx.branch_router.create_branch(&pool);
            (worker.join().unwrap(), other)
        });
        match (left, right) {
            (Ok(created), Err(Error::Conflict(_))) => {
                assert_eq!(created.scope, sql.scope);
                assert!(created.owner.is_none());
            }
            (Err(Error::Conflict(_)), Ok(created)) => {
                assert_eq!(created.scope, pool.scope);
                fx.branch_router.delete_branch(&delete)?;
                assert!(adapter.create_branch(&sql)?.owner.is_none());
            }
            result => panic!("expected exactly one branch writer: {result:?}"),
        }
    }
    fx.reopen_clean();
    let db = engine(&fx);
    let adapter = RdbBranchAdapter::new(&db, &session);
    assert_eq!(adapter.get_branch(&branch_id)?.scope, sql.scope);
    assert!(matches!(
        fx.branch_router.create_branch(&pool),
        Err(Error::Conflict(_))
    ));
    adapter.delete_branch(&delete)?;
    assert_eq!(fx.branch_router.create_branch(&pool)?.scope, pool.scope);
    assert!(matches!(
        adapter.create_branch(&sql),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn branch_slot_does_not_infer_absence_from_healthy_shards() -> Result<()> {
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let req = CreateBranchReq {
        branch_id: BranchId::parse("inventory")?,
        parent_branch: None,
        scope: BranchScope::Table("visible".into()),
        as_of: None,
        owner: None,
    };
    let target = fx.branch_router.shard_for_scope(&req.scope)?;
    let shards = fx.router.shards();
    let hidden = shards
        .iter()
        .find(|s| s.shard_id != target.shard_id)
        .unwrap();
    hidden.branch_store().create_branch(&req)?;
    hidden.fence("inventory unavailable");
    assert!(matches!(
        fx.branch_router.create_branch(&req),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        target.branch_store().get_branch(&req.branch_id),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn branch_slot_corrupt_input_cannot_acquire_or_release_a_reservation() -> Result<()> {
    use contracts::{
        branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
        table::decision::{BranchDecision, BranchReservationPort},
    };
    let fx = K4Fixture::open_new(1_700_000_000_000);
    fx.router.mount_writer(fx.tables())?;
    let req = CreateBranchReq {
        branch_id: BranchId::parse("invalid-frame")?,
        parent_branch: None,
        scope: BranchScope::Table("inventory".into()),
        as_of: None,
        owner: Some(contracts::branch::BranchOwner::local_admin()),
    };
    let shard = fx.branch_router.shard_for_scope(&req.scope)?;
    let store = shard.branch_store();
    let key = [
        contracts::branch_cow::BRANCH_META_PREFIX,
        req.branch_id.as_bytes(),
    ]
    .concat();
    contracts::table::PlatformTableClient::new(fx.tables(), fx.tables())
        .ensure_table(&contracts::table::platform_specs::tx_decisions_spec())?;
    let lookup = BranchDecision::Read(req.branch_id.as_str().into());
    let before = fx.tables().branch_decision(lookup.clone())?;
    let inject = || {
        shard.raw_store().commit_kv_ops(
            &[volume::KvOp::Put(&key, b"GJBR01")],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
    };
    inject()?;
    assert!(matches!(
        store.create_branch(&req),
        Err(Error::Corruption(_))
    ));
    assert_eq!(fx.tables().branch_decision(lookup.clone())?, before);
    shard.raw_store().commit_kv_ops(
        &[volume::KvOp::Delete(&key)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    store.create_branch(&req)?;
    let live = fx.tables().branch_decision(lookup.clone())?.unwrap();
    inject()?;
    assert!(matches!(
        store.delete_branch(&DeleteBranchReq {
            branch_id: req.branch_id
        }),
        Err(Error::Corruption(_))
    ));
    assert_eq!(fx.tables().branch_decision(lookup)?, Some(live));
    assert_eq!(
        shard.raw_store().snapshot()?.get(&key)?.unwrap().as_slice(),
        b"GJBR01"
    );
    Ok(())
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
fn branch_slot_fork_directory_is_immutable_through_recovery() -> Result<()> {
    use contracts::{
        replication::{AuthorityTerm, ReplicaGroupId},
        table::{
            PartitionDirectorySnapshot, PartitionId, PartitionRange,
            decision::{
                BranchDecision, BranchPhase, BranchPlacement, BranchReservation,
                BranchReservationPort, DecisionAuthority, TableForkBinding,
            },
        },
    };
    let mut fx = K4Fixture::open_new(1_700_000_000_000);
    let table_id = fx.create_kv_table("inventory");
    let schema = fx.tables().get_table_schema(table_id)?;
    let local = ReplicaGroupId([1; 16]);
    let remote = ReplicaGroupId([2; 16]);
    let directory = PartitionDirectorySnapshot {
        table_id,
        epoch: 4,
        partitions: [local, remote, local]
            .into_iter()
            .enumerate()
            .map(|(i, group_id)| PartitionRange {
                id: PartitionId(i as u64 + 1),
                table_id,
                start_key: if i == 0 { vec![] } else { vec![i as u8] },
                end_key: (i < 2).then(|| vec![i as u8 + 1]),
                group_id,
                epoch: 4,
            })
            .collect(),
    };
    let binding = TableForkBinding {
        created_ms: 1_700_000_000_000,
        schema: schema.incarnation_fingerprint(),
        directory,
    };
    assert_eq!(binding.owners()?, BTreeSet::from([local, remote]));
    let hold = BranchReservation {
        branch: "inventory-fork".into(),
        revision: 1,
        incarnation: 1,
        operation: [3; 16],
        placement: BranchPlacement {
            participant: DecisionAuthority {
                group: local,
                term: AuthorityTerm(1),
            },
            shard: 2,
            epoch: 1,
            revision: 1,
        },
        fork: Some(Box::new(binding)),
        phase: BranchPhase::Inspect,
    };
    let mut invalid = hold.clone();
    invalid.placement.participant.group = ReplicaGroupId([4; 16]);
    assert!(invalid.validate().is_err());
    let acquire = BranchDecision::CompareExchange {
        expected: None,
        next: hold.clone(),
    };
    fx.tables().branch_decision(acquire)?;
    fx.reopen_clean();
    let lookup = BranchDecision::Read(hold.branch.clone());
    assert_eq!(
        fx.tables().branch_decision(lookup.clone())?,
        Some(hold.clone())
    );
    // Inspection alone cannot publish an existing frame or move its placement.
    let mut moved = hold.successor(BranchPhase::Creating)?;
    moved.placement.shard += 1;
    for next in [hold.successor(BranchPhase::Live)?, moved] {
        assert!(matches!(
            fx.tables()
                .branch_decision(BranchDecision::CompareExchange {
                    expected: Some(Box::new(hold.clone())),
                    next,
                }),
            Err(Error::Conflict(_))
        ));
    }
    let mut changed = BranchReservation {
        revision: 2,
        phase: BranchPhase::Creating,
        ..hold.clone()
    };
    let fork = changed.fork.as_mut().unwrap();
    fork.directory.epoch += 1;
    fork.directory.partitions[2].group_id = remote;
    assert!(changed.validate().is_ok());
    assert!(matches!(
        fx.tables()
            .branch_decision(BranchDecision::CompareExchange {
                expected: Some(Box::new(hold.clone())),
                next: changed,
            }),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        fx.tables().branch_decision(lookup.clone())?,
        Some(hold.clone())
    );
    // Lose a successful participant reply, then restart the coordinator.
    // The same cut must be verified before publishing to either owner.
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq};
    let req = CreateBranchReq {
        branch_id: BranchId::parse(&hold.branch)?,
        parent_branch: None,
        scope: BranchScope::Table("inventory".into()),
        as_of: None,
        owner: None,
    };
    let delete = DeleteBranchReq {
        branch_id: req.branch_id.clone(),
    };
    let installing = hold
        .successor(BranchPhase::Creating)?
        .publish(fx.tables().as_ref(), Some(&hold))?;
    let mut peer = K4Fixture::open_new(1_700_000_000_000);
    peer.create_kv_table("inventory");
    let mount = |group: &K4Fixture| group.router.shard_by_id(2).unwrap().branch_store();
    let first = mount(&fx).create_table_fork(&req, &installing, || Ok(()))?;
    fx.reopen_clean();
    assert_eq!(
        fx.tables().branch_decision(lookup)?,
        Some(installing.clone())
    );
    assert_eq!(
        mount(&fx).create_table_fork(&req, &installing, || panic!("duplicate install"))?,
        first
    );
    let mut mismatched = req.clone();
    mismatched.owner = Some(contracts::branch::BranchOwner::local_admin());
    assert!(
        mount(&fx)
            .verify_table_fork(&mismatched, &installing)
            .is_err()
    );
    assert!(mount(&peer).verify_table_fork(&req, &installing).is_err());
    mount(&peer).create_table_fork(&req, &installing, || Ok(()))?;
    peer.reopen_clean();
    for group in [&fx, &peer] {
        mount(group).verify_table_fork(&req, &installing)?;
    }
    let live = installing
        .successor(BranchPhase::Live)?
        .publish(fx.tables().as_ref(), Some(&installing))?;
    let mut removing = live.successor(BranchPhase::Deleting)?;
    removing.operation = [9; 16];
    removing
        .clone()
        .publish(fx.tables().as_ref(), Some(&live))?;
    mount(&peer).release_table_fork(&delete, "inventory", &removing)?;
    peer.reopen_clean();
    mount(&peer).release_table_fork(&delete, "inventory", &removing)?;
    assert_eq!(mount(&fx).get_branch(&req.branch_id)?, first);
    let recover = |fx: &K4Fixture| -> Result<BranchReservation> {
        let rpc = AgentBranchRpc::new(
            fx.branch_router.clone(),
            fx.slab.clone(),
            fx.tables(),
            Arc::new(crate::table_runtime::AgentAutoRagRpc::new(fx.tables())),
            None,
            fx.stack.clone(),
        );
        rpc.fork_for_release(&delete)?.ok_or(Error::NotFound)
    };
    // Interrupt the coordinator after its deletion fence, then again
    // after its last cleanup commit but before publishing Vacant.
    assert!(matches!(
        interrupt_branch_cleanup(mount(&fx)).release_table_fork(&delete, "inventory", &removing),
        Err(Error::OutcomeUnknown(_))
    ));
    let fenced = recover(&fx)?;
    assert_eq!(fenced, removing);
    mount(&fx).release_table_fork(&delete, "inventory", &fenced)?;
    fx.reopen_clean();
    assert!(fx.branch_router.get_branch(&delete.branch_id)?.is_none());
    let recovered = recover(&fx)?;
    assert_eq!(recovered, removing);
    for group in [&peer, &fx] {
        mount(group).release_table_fork(&delete, "inventory", &recovered)?;
    }
    let vacant = recovered
        .successor(BranchPhase::Vacant)?
        .publish(fx.tables().as_ref(), Some(&removing))?;
    let mut inspect = vacant.successor(BranchPhase::Inspect)?;
    inspect.incarnation = inspect.revision;
    inspect.operation = [10; 16];
    inspect
        .clone()
        .publish(fx.tables().as_ref(), Some(&vacant))?;
    let replacement = inspect
        .successor(BranchPhase::Creating)?
        .publish(fx.tables().as_ref(), Some(&inspect))?;
    for group in [&fx, &peer] {
        let store = mount(group);
        store.create_table_fork(&req, &replacement, || Ok(()))?;
        assert!(
            store
                .release_table_fork(&delete, "inventory", &removing)
                .is_err()
        );
        store.verify_table_fork(&req, &replacement)?;
    }
    Ok(())
}

#[test]
fn branch_slot_recreation_rejects_delayed_install_and_release() -> Result<()> {
    use contracts::{
        branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
        table::decision::{BranchDecision, BranchPhase, BranchReservation, BranchReservationPort},
    };
    let mut fx = K4Fixture::open_new(1_700_000_000_000);
    let req = CreateBranchReq {
        branch_id: BranchId::parse("same-slot")?,
        parent_branch: None,
        scope: BranchScope::Table("inventory".into()),
        as_of: None,
        owner: None,
    };
    let delete = DeleteBranchReq {
        branch_id: req.branch_id.clone(),
    };
    let lookup = BranchDecision::Read(req.branch_id.as_str().into());
    let key = BranchReservation::stamp_key(&req.branch_id);
    let physical = |fx: &K4Fixture| -> Result<BranchReservation> {
        fx.branch_router
            .shard_for_scope(&req.scope)?
            .branch_store()
            .store()
            .snapshot()?
            .get_with(&key, BranchReservation::decode)?
            .ok_or(Error::NotFound)
    };
    fx.branch_router.create_branch(&req)?;
    let first = physical(&fx)?;
    assert_eq!(first.phase, BranchPhase::Creating);
    assert_eq!(
        fx.tables().branch_decision(lookup.clone())?,
        Some(first.successor(BranchPhase::Live)?)
    );
    fx.reopen_clean();
    fx.branch_router.delete_branch(&delete)?;
    let release = physical(&fx)?;
    assert_eq!(release.phase, BranchPhase::Deleting);
    assert_eq!(
        fx.tables().branch_decision(lookup.clone())?,
        Some(release.successor(BranchPhase::Vacant)?)
    );
    fx.reopen_clean();
    let store = fx.branch_router.shard_for_scope(&req.scope)?.branch_store();
    assert!(matches!(
        store.create_routed_branch(&req, None, Some(&first), || Ok(())),
        Err(Error::Conflict(_))
    ));
    let next = fx.branch_router.create_branch(&req)?;
    let second = physical(&fx)?;
    assert!(second.incarnation > release.revision);
    assert_ne!(second.operation, first.operation);
    assert!(matches!(
        store.delete_routed_branch(&delete, Some(&release)),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.delete_branch(&delete),
        Err(Error::Conflict(_))
    ));
    assert_eq!(store.get_branch(&req.branch_id)?, next);
    assert_eq!(
        fx.tables().branch_decision(lookup)?,
        Some(second.successor(BranchPhase::Live)?)
    );
    Ok(())
}

#[test]
fn branch_slot_recovery_requires_physical_release_before_reuse() -> Result<()> {
    use contracts::{
        branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
        table::decision::{BranchDecision, BranchPhase, BranchReservationPort, BranchWriterPort},
    };
    let mut fx = K4Fixture::open_new(1_700_000_000_000);
    let req = CreateBranchReq {
        branch_id: BranchId::parse("lost-release")?,
        parent_branch: None,
        scope: BranchScope::Table("inventory".into()),
        as_of: None,
        owner: None,
    };
    let lookup = BranchDecision::Read(req.branch_id.as_str().into());
    let store_id = fx.branch_router.shard_for_scope(&req.scope)?.store_id();
    let first = fx.tables().reserve_install(&req, store_id, &[])?;
    fx.reopen_clean();
    // Restart before installation must resume the exact request.
    let mut changed = req.clone();
    changed.scope = BranchScope::Table("different".into());
    assert!(matches!(
        fx.branch_router.create_branch(&changed),
        Err(Error::Conflict(_))
    ));
    fx.branch_router.create_branch(&req)?;
    let deleting = fx.tables().reserve_release(&first, store_id)?;
    fx.reopen_clean();
    assert!(matches!(
        fx.branch_router.create_branch(&req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        fx.tables().branch_decision(lookup.clone())?,
        Some(deleting.clone())
    );
    fx.branch_router
        .shard_for_scope(&req.scope)?
        .branch_store()
        .delete_routed_branch(
            &DeleteBranchReq {
                branch_id: req.branch_id.clone(),
            },
            Some(&deleting),
        )?;
    fx.reopen_clean();
    assert_eq!(
        fx.tables().branch_decision(lookup.clone())?,
        Some(deleting.clone())
    );
    fx.branch_router.create_branch(&req)?;
    let next = fx.tables().branch_decision(lookup)?.unwrap();
    assert_eq!(next.phase, BranchPhase::Live);
    assert!(next.incarnation > deleting.revision);
    assert!(matches!(
        fx.tables().reserve_release(&first, store_id),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn branch_slot_projection_requires_the_same_origin_across_restart_and_reuse() -> Result<()> {
    use crate::runtime::AgentProjectionRpc;
    use contracts::{
        branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
        projection_rpc::{ProjectionRpcReq as Req, ProjectionRpcResp as Resp},
        unified_view::{
            CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
            ProjectionMode, ProjectionPort, ProjectionRbacScope, ProjectionSource,
        },
    };
    use transport::ProjectionRpcHandler;
    let mut fx = K4Fixture::open_new(1_700_000_000_000);
    let rpc = |fx: &K4Fixture| {
        AgentProjectionRpc::routed(fx.router.clone(), fx.catalog.clone(), fx.tables())
    };
    let branch_id = BranchId::parse("origin")?;
    let mut create = CreateBranchReq {
        branch_id: branch_id.clone(),
        scope: BranchScope::Table("inventory".into()),
        owner: None,
        parent_branch: None,
        as_of: None,
    };
    let origin = fx.branch_router.create_branch(&create)?;
    let shard = fx.branch_router.shard_for_branch(&branch_id)?.shard_id;
    let id = (0..256)
        .map(|n| ProjectionId::parse(format!("view-{n}")).unwrap())
        .find(|id| rpc(&fx).shard_for_projection(id).unwrap().shard_id != shard)
        .unwrap();
    let req = Box::new(CreateProjectionReq::new(MountProjectionSpec {
        projection_id: id.clone(),
        export_path: "/views/app".into(),
        source: ProjectionSource::OciRepositoryTag {
            repository: "repo/app".into(),
            reference: "v1".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: branch_id.clone(),
        },
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: vec![],
            allow_read_roles: vec![],
            allow_write_roles: vec![],
            read_only_for_non_owners: true,
        },
        entries: vec![],
    }));
    let Resp::Origin(Some(proof)) = rpc(&fx).handle(Req::Origin(branch_id.clone()))? else {
        panic!("missing origin")
    };
    assert_eq!(proof.branch, origin);
    assert!(rpc(&fx).handle(Req::Create(req.clone())).is_err());
    let mount = Req::CreateOverlay(req.clone(), proof);
    rpc(&fx).handle(mount.clone())?;
    let mut read_only = req.clone();
    read_only.spec.mode = ProjectionMode::ReadOnly;
    assert!(rpc(&fx).handle(Req::Create(read_only)).is_err());
    fx.reopen_clean();
    let Resp::Inspect(Some(first)) = rpc(&fx).handle(Req::Inspect(id.clone()))? else {
        panic!("missing mount")
    };
    let delete = DeleteProjectionReq {
        projection_id: id.clone(),
    };
    assert!(rpc(&fx).handle(Req::Delete(delete.clone())).is_err());
    {
        let owner = rpc(&fx).shard_for_projection(&id)?;
        assert_eq!(owner.shard_id, shard);
        owner
            .projection_store()
            .create_overlay_file(&id, 1, "test", 0o644, "alice", &[])?;
        assert_eq!(
            fx.branch_router
                .list_branches(None)?
                .iter()
                .filter(|b| b.branch_id == branch_id)
                .count(),
            1
        );
    }
    let unmount = Req::DeleteBound(delete.clone(), first.incarnation);
    // Simulate loss of the delete decision reply before any local effects.
    // A fresh Inspect must finish the exact deletion after restart.
    use contracts::table::decision::{BranchPhase, ProjectionClaim};
    let live = ProjectionClaim::lookup(fx.tables().as_ref(), &id)?.ok_or(Error::NotFound)?;
    let mut deleting = live.clone();
    deleting.phase = BranchPhase::Deleting;
    deleting.revision += 1;
    deleting.operation[0] ^= 1;
    deleting.publish(fx.tables().as_ref(), Some(&live))?;
    fx.reopen_clean();
    assert!(matches!(
        rpc(&fx).handle(Req::Inspect(id.clone()))?,
        Resp::Inspect(None)
    ));
    assert_eq!(
        ProjectionClaim::lookup(fx.tables().as_ref(), &id)?
            .ok_or(Error::NotFound)?
            .phase,
        BranchPhase::Vacant
    );
    // The overlay write changed the frame. Reauthorize that exact frame.
    assert!(rpc(&fx).handle(mount).is_err());
    let Resp::Origin(Some(refreshed)) = rpc(&fx).handle(Req::Origin(branch_id.clone()))? else {
        panic!("lost origin during recovery")
    };
    let mount = Req::CreateOverlay(req.clone(), refreshed);
    rpc(&fx).handle(mount.clone())?;
    let Resp::Inspect(Some(second)) = rpc(&fx).handle(Req::Inspect(id.clone()))? else {
        panic!("missing remount")
    };
    assert!(second.incarnation > first.incarnation);
    assert!(rpc(&fx).handle(unmount.clone()).is_err());
    rpc(&fx).handle(Req::DeleteBound(delete.clone(), second.incarnation))?;
    assert!(fx.branch_router.get_branch(&branch_id)?.is_some());
    fx.branch_router.delete_branch(&DeleteBranchReq {
        branch_id: branch_id.clone(),
    })?;
    assert!(rpc(&fx).handle(mount.clone()).is_err());
    create.owner = Some(contracts::branch::BranchOwner::parse(
        "v1 https://issuer.test root sub alice",
    )?);
    fx.branch_router.create_branch(&create)?;
    assert!(rpc(&fx).handle(mount).is_err());
    let Resp::Origin(Some(proof)) = rpc(&fx).handle(Req::Origin(branch_id.clone()))? else {
        panic!("missing replacement")
    };
    assert_eq!(proof.branch.owner, create.owner);
    let mut wrong_owner = proof.clone();
    wrong_owner.branch.owner = Some(contracts::branch::BranchOwner::parse(
        "v1 https://issuer.test other sub alice",
    )?);
    let mut stale = proof.clone();
    stale.placement.revision -= 1;
    for invalid in [wrong_owner, stale] {
        assert!(matches!(
            rpc(&fx).handle(Req::CreateOverlay(req.clone(), invalid)),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            rpc(&fx).handle(Req::Inspect(id.clone()))?,
            Resp::Inspect(None)
        );
    }
    rpc(&fx).handle(Req::CreateOverlay(req, proof))?;
    assert!(rpc(&fx).handle(unmount).is_err());
    fx.branch_router.delete_branch(&DeleteBranchReq {
        branch_id: branch_id.clone(),
    })?;
    fx.branch_router.create_branch(&create)?;
    let store = rpc(&fx).shard_for_projection(&id)?.projection_store();
    assert!(store.get_projection(&id).is_err());
    assert!(
        store
            .create_overlay_file(&id, 1, "stale", 0o644, "alice", &[])
            .is_err()
    );
    Ok(())
}

fn interrupt_branch_cleanup(store: pool::branch::BranchStore) -> pool::branch::BranchStore {
    let bridge = Arc::new(contracts::test_support::LocalDurability::default());
    bridge.before.arm_at(|n| {
        if n == 2 {
            return Err(Error::OutcomeUnknown("crash after deletion fence".into()));
        }
        Ok(())
    });
    store.with_durability(bridge)
}

#[test]
fn branch_slot_embedded_delete_resumes_from_fence_and_removed_frame() -> Result<()> {
    use contracts::{
        branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
        table::decision::{BranchDecision, BranchPhase, BranchReservationPort},
    };
    for removed in [false, true] {
        let mut fx = K4Fixture::open_new(1_700_000_000_000);
        let id = BranchId::parse("interrupted-delete")?;
        let req = CreateBranchReq {
            branch_id: id.clone(),
            scope: BranchScope::Table("inventory".into()),
            parent_branch: None,
            as_of: None,
            owner: None,
        };
        fx.branch_router.create_branch(&req)?;
        let delete = DeleteBranchReq {
            branch_id: id.clone(),
        };
        let store = |fx: &K4Fixture| {
            fx.branch_router
                .shard_for_scope(&req.scope)
                .unwrap()
                .branch_store()
        };
        fx.router.mount_writer(fx.tables())?;
        let err = interrupt_branch_cleanup(store(&fx))
            .delete_branch(&delete)
            .unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown(_)), "{err:?}");
        let lookup = BranchDecision::Read(id.as_str().into());
        let deleting = fx.tables().branch_decision(lookup.clone())?.unwrap();
        assert_eq!(deleting.phase, BranchPhase::Deleting);
        if removed {
            store(&fx).delete_routed_branch(&delete, Some(&deleting))?;
            fx.reopen_clean();
            fx.router.mount_writer(fx.tables())?;
        }
        store(&fx).delete_branch(&delete)?;
        assert_eq!(
            fx.tables().branch_decision(lookup)?,
            Some(deleting.successor(BranchPhase::Vacant)?)
        );
        assert!(matches!(store(&fx).get_branch(&id), Err(Error::NotFound)));
    }
    Ok(())
}

#[test]
fn creation_token_replays_exact_request_and_rejects_mismatches() {
    let mut fx = K4Fixture::open_new(1_700_000_200_000);
    let ds_a = fx.create_bucket("tok-a");
    fx.create_bucket("tok-b");
    let ctx = alice_ctx();
    let west = StackAuthContext::new("alice", ctx.owner.clone(), "us-west-2");
    let other_owner = StackAuthContext::new(
        "bob",
        contracts::branch::BranchOwner::parse("v1 https://issuer.test root sub bob").unwrap(),
        "us-east-1",
    );

    // 1. Latest create with token persists token atomically and replays on exact match.
    let members = vec![
        MemberSpec::new(MemberService::S3, "tok-a"),
        MemberSpec::new(MemberService::S3, "tok-b"),
    ];
    let created = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "tok-latest".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-1".into()),
            },
        )
        .unwrap();
    assert_eq!(created.state, StackState::Ready);
    fx.reopen_clean();
    let persisted = fx.stack.registry.get(&ctx, "tok-latest").unwrap().unwrap();
    assert_eq!(persisted.creation_token.as_deref(), Some("tok-1"));

    // Same scope, token, and immutable request (even with unsorted members) returns original stack_id.
    let replayed = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "tok-latest".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "tok-b"),
                    MemberSpec::new(MemberService::S3, "tok-a"),
                ],
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-1".into()),
            },
        )
        .unwrap();
    assert_eq!(replayed.stack_id, created.stack_id);

    // Any difference in token, members, as_of, or authorized scope is a conflict.
    for (caller, bad_req) in [
        (
            &ctx,
            CreateStackReq {
                name: "tok-latest".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-other".into()),
            },
        ),
        (
            &ctx,
            CreateStackReq {
                name: "tok-latest".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        ),
        (
            &ctx,
            CreateStackReq {
                name: "tok-latest".into(),
                members: vec![MemberSpec::new(MemberService::S3, "tok-a")],
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-1".into()),
            },
        ),
        (
            &ctx,
            CreateStackReq {
                name: "tok-latest".into(),
                members: members.clone(),
                as_of: AsOfPoint::TimestampMs(created.as_of_ms),
                creation_token: Some("tok-1".into()),
            },
        ),
        (
            &west,
            CreateStackReq {
                name: "tok-latest".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-1".into()),
            },
        ),
        (
            &other_owner,
            CreateStackReq {
                name: "tok-latest".into(),
                members: members.clone(),
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-1".into()),
            },
        ),
    ] {
        assert_eq!(
            fx.stack.create(caller, bad_req),
            Err(StackBranchError::StackExists("tok-latest".into()))
        );
    }

    // 2. TimestampMs create replays only for the exact same TimestampMs.
    let shard_a = fx.router.shard_for_dataset_healthy(ds_a).unwrap();
    shard_a
        .user_objects()
        .put_object_bytes(ds_a, "k", b"v1", ObjectCondition::Any, &[])
        .unwrap();
    let ts1 = fx.clock.now_ms();
    shard_a.branch_store().record_timestamp(ts1).unwrap();
    fx.clock.advance(1_000);
    let ts2 = fx.clock.now_ms();
    shard_a.branch_store().record_timestamp(ts2).unwrap();

    let hist = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "tok-ts".into(),
                members: vec![MemberSpec::new(MemberService::S3, "tok-a")],
                as_of: AsOfPoint::TimestampMs(ts1),
                creation_token: Some("tok-ts-1".into()),
            },
        )
        .unwrap();
    let hist_replay = fx
        .stack
        .create(
            &ctx,
            CreateStackReq {
                name: "tok-ts".into(),
                members: vec![MemberSpec::new(MemberService::S3, "tok-a")],
                as_of: AsOfPoint::TimestampMs(ts1),
                creation_token: Some("tok-ts-1".into()),
            },
        )
        .unwrap();
    assert_eq!(hist_replay.stack_id, hist.stack_id);
    for wrong_as_of in [AsOfPoint::TimestampMs(ts2), AsOfPoint::Latest] {
        assert_eq!(
            fx.stack.create(
                &ctx,
                CreateStackReq {
                    name: "tok-ts".into(),
                    members: vec![MemberSpec::new(MemberService::S3, "tok-a")],
                    as_of: wrong_as_of,
                    creation_token: Some("tok-ts-1".into()),
                },
            ),
            Err(StackBranchError::StackExists("tok-ts".into()))
        );
    }

    // 3. A live row created with no token never replays for any token.
    fx.stack
        .create(
            &ctx,
            CreateStackReq {
                name: "tok-none".into(),
                members: vec![MemberSpec::new(MemberService::S3, "tok-a")],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap();
    assert_eq!(
        fx.stack.create(
            &ctx,
            CreateStackReq {
                name: "tok-none".into(),
                members: vec![MemberSpec::new(MemberService::S3, "tok-a")],
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-1".into()),
            },
        ),
        Err(StackBranchError::StackExists("tok-none".into()))
    );

    // 4. Interrupted Creating row resumes to Ready with the original stack_id on token replay.
    let resume_req = CreateStackReq {
        name: "tok-resume".into(),
        members: vec![MemberSpec::new(MemberService::S3, "tok-a")],
        as_of: AsOfPoint::Latest,
        creation_token: Some("tok-resume-1".into()),
    };
    assert!(
        crash_service(&fx, |p| matches!(p, SagaFaultPoint::CreateMember(0, _)))
            .create(&ctx, resume_req.clone())
            .is_err()
    );
    let pending = fx.stack.registry.get(&ctx, "tok-resume").unwrap().unwrap();
    assert_eq!(pending.stack.state, StackState::Creating);
    assert_eq!(pending.creation_token.as_deref(), Some("tok-resume-1"));
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    let recovered = fx.stack.create(&ctx, resume_req).unwrap();
    assert_eq!(recovered.state, StackState::Ready);
    assert_eq!(recovered.stack_id, pending.stack.stack_id);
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
