use super::*;
use contracts::{branch::MergeStrategy, branch_stack::*, table::TableId};

struct Access {
    deny_table: bool,
}
const ALLOW: Access = Access { deny_table: false };
impl StackBranchAuthorizer for Access {
    type Error = ();
    async fn authorize(&self, permissions: &[RequiredPermission]) -> std::result::Result<(), ()> {
        if self.deny_table
            && permissions
                .iter()
                .any(|p| p.action == contracts::iam_actions::dynamodb::PUT_ITEM)
        {
            return Err(());
        }
        Ok(())
    }
}

fn scope() -> StackScope {
    StackScope {
        name: "test".into(),
        members: vec![
            MemberSpec::new(MemberService::S3, "photos"),
            MemberSpec::new(MemberService::Table, "orders"),
        ],
    }
}

fn setup() -> (K4Fixture, DatasetId, TableId) {
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let ds = fx.create_bucket("photos");
    let tid = fx.create_kv_table("orders");
    write(&fx, ds, tid, "before");
    (fx, ds, tid)
}
fn write(fx: &K4Fixture, ds: DatasetId, tid: TableId, value: &str) {
    fx.objects
        .put_object_bytes(ds, "photo", value.as_bytes(), ObjectCondition::Any, &[])
        .unwrap();
    fx.put_table_str(tid, "order", value);
}
fn verify(fx: &K4Fixture, ds: DatasetId, tid: TableId, value: &str) {
    assert_eq!(fx.read_object_bytes(ds, "photo").unwrap(), value.as_bytes());
    assert_eq!(
        fx.table_router
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("order".into()),
                    sk: None
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new()
            })
            .unwrap()
            .item
            .unwrap()["val"],
        AttributeValue::S(value.into())
    );
}

fn stage(fx: &K4Fixture, ds: DatasetId, tid: TableId, stack: &StackRef) {
    let id = |service| {
        Some(
            stack
                .members
                .iter()
                .find(|m| m.service == service)
                .unwrap()
                .branch_id
                .to_string(),
        )
    };
    let key = filesystem::objects::encode_branch_object_key(
        &BranchSelector {
            branch_name: id(MemberService::S3),
            as_of_ms: None,
        },
        "photo",
    )
    .unwrap();
    fx.objects
        .put_object_bytes(ds, &key, b"after", ObjectCondition::Any, &[])
        .unwrap();
    fx.table_router
        .engine_for_table(tid)
        .unwrap()
        .engine()
        .put_item_branch(
            &PutItemReq {
                table_id: tid,
                item: Item::from([
                    ("pk".into(), AttributeValue::S("order".into())),
                    ("val".into(), AttributeValue::S("after".into())),
                    ("emb".into(), AttributeValue::V(vec![0., 1., 0., 0.])),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&TableBranchContext {
                branch_name: id(MemberService::Table),
                as_of_ms: None,
            }),
        )
        .unwrap();
}

fn fork(stack: &StackBranchService, scope: StackScope) -> StackRef {
    stack
        .create(
            &alice_ctx(),
            CreateStackReq {
                name: scope.name,
                members: scope.members,
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .unwrap()
}

#[test]
fn one_table_conflict_prevents_all_promote_writes() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (fx, ds, tid) = setup();
    let stack = fork(&fx.stack, scope());

    stage(&fx, ds, tid, &stack);
    let preview = |operation: PreviewReq| {
        use contracts::branch_rpc::*;
        let before = fx.kv_key_set_across_all_shards();
        let versions = || {
            fx.router
                .shards()
                .iter()
                .map(|s| s.raw_store().snapshot().unwrap().generation())
                .collect::<Vec<_>>()
        };
        let cut = versions();
        assert_eq!(cut.len(), 4);
        let request = StackBranchRpcReq::Preview(
            rt.block_on(operation.authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap(),
        );
        let StackBranchRpcReq::Preview(req) =
            decode_stack_branch_rpc_req(&encode_stack_branch_rpc_req(&request).unwrap()).unwrap()
        else {
            panic!()
        };
        let outcome = fx.stack.preview(req).unwrap();
        let response = StackBranchRpcResp::Preview(Ok(outcome.clone()));
        assert_eq!(
            decode_stack_branch_rpc_resp(&encode_stack_branch_rpc_resp(&response).unwrap())
                .unwrap(),
            response
        );
        assert_eq!(fx.kv_key_set_across_all_shards(), before);
        assert_eq!(versions(), cut);
        assert_eq!(fx.stack.get(&alice_ctx(), "test").unwrap(), stack);
        assert_eq!(
            fx.stack
                .list(
                    &alice_ctx(),
                    ListStackReq {
                        prefix: None,
                        page: PageReq::default()
                    }
                )
                .unwrap()
                .items,
            vec![stack.clone()]
        );
        outcome
    };
    let other = alice_in("https://issuer.test", "other", "us-east-1");
    let denied = fx.stack.preview(
        rt.block_on(PreviewReq::Promote.authorize(other.clone(), scope(), &ALLOW))
            .unwrap(),
    );
    assert!(matches!(denied, Err(StackBranchError::StackNotFound(_))));
    let images = StackDiffReq {
        member: 1,
        detail: true,
        cursor: None,
        limit: None,
    };
    assert!(matches!(
        fx.stack.diff(
            rt.block_on(images.authorize(other, scope(), &ALLOW))
                .unwrap()
        ),
        Err(StackBranchError::StackNotFound(_))
    ));
    let clean = preview(PreviewReq::Promote);
    assert!(clean.eligible);
    assert_eq!(clean.conflict_count, 0);
    assert_eq!(clean.strategy, MergeStrategy::FailOnConflict);
    assert_eq!(preview(PreviewReq::Promote), clean);
    fx.put_table_str(tid, "order", "concurrent");
    let before = fx.kv_key_set_across_all_shards();
    let err = fx
        .stack
        .promote(
            rt.block_on(Promote.authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap(),
        )
        .unwrap_err();
    assert!(err.to_string().contains("merge conflict on table"), "{err}");
    use contracts::branch_rpc::{
        StackBranchRpcResp, decode_stack_branch_rpc_resp, encode_stack_branch_rpc_resp,
    };
    assert!(
        matches!(&err, contracts::branch_stack::StackBranchError::MergeConflict{keys,..} if keys.len()==1 && serde_json::to_string(&keys[0]).unwrap().contains("order"))
    );
    let resp = StackBranchRpcResp::Unit(Err(err));
    assert_eq!(
        decode_stack_branch_rpc_resp(&encode_stack_branch_rpc_resp(&resp).unwrap()).unwrap(),
        resp
    );
    assert_eq!(before, fx.kv_key_set_across_all_shards());
    assert_eq!(fx.stack.get(&alice_ctx(), "test").unwrap(), stack);
    assert_eq!(fx.read_object_bytes(ds, "photo").unwrap(), b"before");
    let blocked = preview(PreviewReq::Promote);
    assert!(!blocked.eligible);
    assert_eq!(blocked.conflict_count, 1);
    assert_eq!(blocked.conflicts[0].service, MemberService::Table);
    assert_eq!(preview(PreviewReq::Promote), blocked);
    fx.objects
        .put_object_bytes(ds, "photo", b"racing", ObjectCondition::Any, &[])
        .unwrap();
    for strategy in [
        MergeStrategy::PreferMain,
        MergeStrategy::PreferBranch,
        MergeStrategy::FailOnConflict,
    ] {
        let result = preview(PreviewReq::Merge(MergeReq {
            strategy,
            merge_id: "probe".into(),
        }));
        assert_eq!(result.eligible, strategy != MergeStrategy::FailOnConflict);
        assert_eq!(result.conflict_count, 2);
        assert_eq!(result.conflicts.len(), 2);
        assert!(
            result
                .conflicts
                .iter()
                .all(|m| m.keys.len() == 1 && !m.truncated)
        );
    }
}

#[test]
fn rollback_round_trip_recovers_after_committed_member() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut fx, ds, tid) = setup();
    let point = fx
        .stack
        .create_restore_point(
            rt.block_on(
                CreateRestorePoint {
                    name: "stable".into(),
                    ttl_secs: None,
                }
                .authorize(alice_ctx(), scope(), &ALLOW),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        point.expires_at,
        fx.clock.now_secs() + DEFAULT_RESTORE_TTL_SECS
    );
    write(&fx, ds, tid, "after");
    let safety = format!("pre-rollback-{}", fx.clock.now_ms());
    let err = crash_service(&fx, |p| matches!(p, SagaFaultPoint::MemberApplied))
        .rollback(
            rt.block_on(RollbackReq::RestorePoint(point.name).authorize(
                alice_ctx(),
                scope(),
                &ALLOW,
            ))
            .unwrap(),
        )
        .unwrap_err();
    assert!(err.to_string().contains("simulated"), "{err}");
    let version = fx.objects.head_object(ds, "photo").unwrap().version;
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    assert_eq!(
        fx.stack.get(&alice_ctx(), &point.stack).unwrap().state,
        StackState::Ready
    );
    assert_eq!(
        version,
        fx.objects.head_object(ds, "photo").unwrap().version
    );
    verify(&fx, ds, tid, "before");
    let report = fx
        .stack
        .rollback(
            rt.block_on(RollbackReq::SafetyStack(safety).authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        report.safety_stack,
        format!("pre-rollback-{}", fx.clock.now_ms())
    );
    verify(&fx, ds, tid, "after");
}

use crate::runtime::{
    rdb::{RdbExtensionDeps, build_rdb_extension},
    sqs::MicroStoreSqsRouter,
};
use contracts::rdb::{RdbPort, RdbSessionContext};
pub(super) fn sql_stack(
    router: Arc<MicroStoreRouter>,
    slab: Arc<dyn SlabPort>,
    tables: Arc<MicroStoreTableRouter>,
    catalog: Arc<Catalog>,
    clock: &Arc<FakeClock>,
) -> (StackBranchService, Arc<rdb::RdbEngine>) {
    let sqs = sqs::SqsEngine::open_with_router(
        Arc::new(MicroStoreSqsRouter::new(router.clone())),
        slab.clone(),
        tables.clone(),
        tables.clone(),
        sqs::SqsConfig::default(),
    );

    let (_ext, db) = build_rdb_extension(RdbExtensionDeps {
        branch_writer: tables.clone(),
        microstore_router: router.clone(),
        slab: slab.clone(),
        table: tables.clone(),
        ensure: tables.clone(),
        sqs,
    });
    let stack = StackBranchService::new(StackBranchDeps {
        branch_router: Arc::new(
            MicroStoreBranchRouter::new(router.clone(), catalog.clone(), tables.clone())
                .with_rdb(db.clone()),
        ),
        catalog: catalog.clone(),
        table_router: tables.clone(),
        table_port: tables.clone(),
        ensure_port: tables.clone(),
    })
    .with_clock(clock.clone());

    (stack, db)
}

#[test]
fn promote_and_restore_across_object_table_and_sql() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    use contracts::table::{
        GlobalSecondaryIndex, KeyCondition, PartitionId, PollCdcReq, Projection, QueryReq,
        StreamConsumerPort, StreamSpecification, StreamViewType, VectorSearchPort,
    };
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let ds = fx.create_bucket("photos");
    let mut spec = K4Fixture::vector_spec("orders");
    spec.gsis.push(GlobalSecondaryIndex {
        name: "by_value".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "val".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::All,
    });
    spec.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    let tid = fx.table_router.create_table(&spec).unwrap().id;
    fx.objects
        .put_object_bytes(ds, "photo", b"before", ObjectCondition::Any, &[])
        .unwrap();
    let before = vec![1., 0., 0., 0.];
    fx.table_router
        .put_item(&PutItemReq {
            table_id: tid,
            item: Item::from([
                ("pk".into(), AttributeValue::S("order".into())),
                ("val".into(), AttributeValue::S("before".into())),
                ("emb".into(), AttributeValue::V(before.clone())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    let table = fx.table_router.engine_for_table(tid).unwrap();
    let check = |value: &str, vector: Vec<f32>, count: usize| {
        verify(&fx, ds, tid, value);
        let page = table
            .engine()
            .poll_cdc(&PollCdcReq {
                table_id: tid,
                partition_id: PartitionId(1),
                after_sequence: 0,
                limit: 10,
            })
            .unwrap();
        assert_eq!(page.records.len(), count);
        assert_eq!(
            page.records.last().unwrap().new_image.as_ref().unwrap()["val"],
            AttributeValue::S(value.into())
        );
        while table.gsi_apply_step().unwrap() != 0 {}
        for candidate in ["before", "after"] {
            let items = table
                .query(&QueryReq {
                    table_id: tid,
                    index_name: Some("by_value".into()),
                    key_condition: KeyCondition {
                        expression: "val = :v".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":v".into(),
                            AttributeValue::S(candidate.into()),
                        )]),
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: false,
                    scan_index_forward: true,
                    limit: 10,
                    exclusive_start_key: None,
                })
                .unwrap()
                .items;
            assert_eq!(items.len(), usize::from(candidate == value));
        }
        let hits = table
            .vector_query(&VectorQueryReq {
                table_id: tid,
                index_name: "emb_idx".into(),
                partition_key: None,
                vector,
                top_k: 2,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: false,
                include_vector: true,
                include_item: true,
            })
            .unwrap()
            .hits;
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].item.as_ref().unwrap()["val"],
            AttributeValue::S(value.into())
        );
        assert_eq!(hits[0].score, 0.0, "cosine distance to the live embedding");
    };
    check("before", before.clone(), 1);
    let (stack, db) = sql_stack(
        fx.router.clone(),
        fx.slab.clone(),
        fx.tables(),
        fx.catalog.clone(),
        &fx.clock,
    );
    let main = RdbSessionContext::default();

    rt.block_on(db.execute_statement(
        &main,
        "CREATE TABLE items (id INT PRIMARY KEY, v TEXT)",
        &[],
    ))
    .unwrap();

    rt.block_on(db.execute_statement(&main, "INSERT INTO items VALUES (1, 'before')", &[]))
        .unwrap();
    let mut scope = scope();
    scope
        .members
        .push(MemberSpec::new(MemberService::Rdb, &main.database));

    // Commit a SQL write after the A1 cut but before cloning any member.
    let delayed_writer = |sql: &'static str| {
        let db = db.clone();
        let once = std::sync::Once::new();
        StackBranchService::new(StackBranchDeps {
            branch_router: stack.branch_router.clone(),
            catalog: fx.catalog.clone(),
            table_router: fx.tables(),
            table_port: fx.tables(),
            ensure_port: fx.tables(),
        })
        .with_clock(fx.clock.clone())
        .with_fault_hook(Arc::new(move |fault| {
            if matches!(fault, SagaFaultPoint::CreateMember(0, _)) {
                once.call_once(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(db.execute_statement(&RdbSessionContext::default(), sql, &[]))
                        .unwrap();
                });
            }
            SagaFaultAction::Continue
        }))
    };
    // Pin the SQL sequence independently so it remains available across a
    // concurrent commit even when the shard's volume generation is higher.
    let capture = |svc: &StackBranchService, name: &str| {
        svc.create_restore_point(
            rt.block_on(
                CreateRestorePoint {
                    name: name.into(),
                    ttl_secs: Some(60),
                }
                .authorize(alice_ctx(), scope.clone(), &ALLOW),
            )
            .unwrap(),
        )
    };
    let gap = delayed_writer("UPDATE items SET v='gap' WHERE id=1");
    assert!(
        matches!(capture(&gap,"unavailable"), Err(StackBranchError::MemberCreateFailed{member,..}) if member=="rdb:postgres")
    );
    assert!(matches!(
        stack.rollback(
            rt.block_on(RollbackReq::RestorePoint("unavailable".into()).authorize(
                alice_ctx(),
                scope.clone(),
                &ALLOW
            ))
            .unwrap()
        ),
        Err(StackBranchError::StackNotFound(_))
    ));
    rt.block_on(db.execute_statement(&main, "UPDATE items SET v='before' WHERE id=1", &[]))
        .unwrap();
    let pinned = capture(&stack, "seed").unwrap();
    let delayed = delayed_writer("UPDATE items SET v='intermediate' WHERE id=1");
    let point = capture(&delayed, "first").unwrap();
    assert_ne!(point.stack_id, pinned.stack_id);
    assert_eq!(
        rt.block_on(db.execute_statement(
            &main,
            "SELECT id FROM items WHERE v='intermediate'",
            &[]
        ))
        .unwrap()
        .rows
        .len(),
        1
    );
    let source = fork(&stack, scope.clone());

    stage(&fx, ds, tid, &source);
    let child = RdbSessionContext {
        database: source
            .members
            .iter()
            .find(|m| m.service == MemberService::Rdb)
            .unwrap()
            .branch_id
            .to_string(),
        ..main.clone()
    };

    rt.block_on(db.execute_statement(&child, "UPDATE items SET v='after' WHERE id=1", &[]))
        .unwrap();

    let mut next = Some(StackDiffReq {
        detail: false,
        member: 0,
        cursor: None,
        limit: Some(1),
    });
    let mut count = 0;
    while let Some(req) = next {
        let page = stack
            .diff(
                rt.block_on(req.authorize(alice_ctx(), scope.clone(), &ALLOW))
                    .unwrap(),
            )
            .unwrap();
        count += page.page.entries.len();
        next = page.next;
    }

    assert_eq!(count, 3);

    stack
        .promote(
            rt.block_on(Promote.authorize(alice_ctx(), scope.clone(), &ALLOW))
                .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        stack.get(&alice_ctx(), &scope.name),
        Err(StackBranchError::StackNotFound(_))
    ));
    check("after", vec![0., 1., 0., 0.], 2);
    assert_eq!(
        rt.block_on(db.execute_statement(&main, "SELECT id FROM items WHERE v='after'", &[]))
            .unwrap()
            .rows
            .len(),
        1
    );

    let report = stack
        .rollback(
            rt.block_on(RollbackReq::RestorePoint(point.name).authorize(
                alice_ctx(),
                scope.clone(),
                &ALLOW,
            ))
            .unwrap(),
        )
        .unwrap();
    check("before", before, 3);
    assert_eq!(
        rt.block_on(db.execute_statement(&main, "SELECT id FROM items WHERE v='before'", &[]))
            .unwrap()
            .rows
            .len(),
        1
    );
    fx.clock.advance(1);
    stack
        .rollback(
            rt.block_on(RollbackReq::SafetyStack(report.safety_stack).authorize(
                alice_ctx(),
                scope,
                &ALLOW,
            ))
            .unwrap(),
        )
        .unwrap();
    check("after", vec![0., 1., 0., 0.], 4);
    assert_eq!(
        rt.block_on(db.execute_statement(&main, "SELECT id FROM items WHERE v='after'", &[]))
            .unwrap()
            .rows
            .len(),
        1
    );
}

mod kv {
    use super::*;
    use contracts::table::{
        PlatformTableClient, kv_branch::*, platform_specs::kvstore_platform_table_specs,
    };
    use kvstore::{KvEngine, RespValue, SessionState};

    fn cmd(engine: &KvEngine, session: &mut SessionState, command: &str) -> RespValue {
        engine.execute(
            session,
            &command
                .split(' ')
                .map(|s| bytes::Bytes::copy_from_slice(s.as_bytes()))
                .collect::<Vec<_>>(),
        )
    }

    fn cache(fx: &K4Fixture) -> Result<TableId> {
        let tables = fx.tables();
        let ids = PlatformTableClient::from_unified(tables.clone())
            .ensure_tables(&kvstore_platform_table_specs())?;
        let id = ids[0];
        kvstore::KvstoreControlStore::new(
            ids[2],
            tables.clone(),
            fx.clock.clone(),
            kvstore::ClusterEndpoint::new("localhost", 6379)?,
        )
        .create_cluster(kvstore::CreateClusterInput {
            namespace: "root".into(),
            cluster_id: "cache".into(),
            engine: None,
            tls_enabled: true,
            tags: Default::default(),
        })?;

        Ok(id)
    }

    #[test]
    fn kv_stack_restart_and_cleanup() -> Result<()> {
        let mut fx = K4Fixture::open_new(model::time::now_ms());
        let id = cache(&fx)?;
        let stack = fork(
            &fx.stack,
            StackScope {
                name: "test".into(),
                members: vec![MemberSpec::new(MemberService::Kv, "cache")],
            },
        );
        let selector = Selector {
            owner: alice_ctx().owner.encode(),
            namespace: "root".into(),
            region: alice_ctx().region,
            stack: stack.name.clone(),
            cluster: "cache".into(),
        };
        let binding = Binding {
            incarnation: fx.stack.bind(&selector)?,
            selector,
        };
        let mut session = SessionState::new(1, "root", "cache", false);
        session.branch = Some(binding.clone());
        let engine = |fx: &K4Fixture| {
            KvEngine::new(id, fx.tables(), fx.clock.clone(), None)
                .for_branch(fx.stack.clone(), binding.clone())
        };
        assert_eq!(
            cmd(&engine(&fx), &mut session, "HSET h field value"),
            RespValue::integer(1)
        );
        fx.reopen_clean();
        assert_eq!(
            cmd(&engine(&fx), &mut session, "HGET h field"),
            RespValue::bulk("value")
        );
        fx.stack
            .delete(&alice_ctx(), DeleteStackReq::by_name(&stack.name))?;
        fx.reopen_clean();
        assert!(fx.stack.read(&binding, Read::Check).is_err());
        assert!(fx.branch_router.list_branches(None)?.is_empty());
        for shard in fx.router.shards().iter() {
            assert!(
                shard
                    .branch_store()
                    .get_snapshot_anchor(&stack.stack_id)?
                    .is_none()
            );
            let snap = shard.raw_store().snapshot()?;
            for prefix in [
                BRANCH_OVERLAY_PREFIX,
                BRANCH_META_PREFIX,
                contracts::branch_cow::pins::PREFIX,
            ] {
                assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
            }
        }
        Ok(())
    }
}
