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

#[test]
fn merge_replays_committed_member_without_republishing() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut fx, ds, tid) = setup();
    let stack = fork(&fx.stack, scope());

    stage(&fx, ds, tid, &stack);
    let req = rt
        .block_on(
            MergeReq {
                strategy: MergeStrategy::FailOnConflict,
                merge_id: "retry".into(),
            }
            .authorize(alice_ctx(), scope(), &ALLOW),
        )
        .unwrap();
    let err = crash_service(&fx, |p| matches!(p, SagaFaultPoint::MemberApplied))
        .merge(req.clone())
        .unwrap_err();
    assert!(err.to_string().contains("simulated"), "{err}");
    let version = fx.objects.head_object(ds, "photo").unwrap().version;
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_merging, 1);
    assert_eq!(fx.stack.merge(req).unwrap().state, StackState::Ready);
    assert_eq!(
        version,
        fx.objects.head_object(ds, "photo").unwrap().version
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

#[test]
fn expired_restore_pin_is_reclaimed_after_restart() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut fx, ds, tid) = setup();
    let stable = fork(&fx.stack, scope());
    let point = fx
        .stack
        .create_restore_point(
            rt.block_on(
                CreateRestorePoint {
                    name: "short".into(),
                    ttl_secs: Some(2),
                }
                .authorize(alice_ctx(), scope(), &ALLOW),
            )
            .unwrap(),
        )
        .unwrap();
    let pin = fx.stack.get(&alice_ctx(), &point.stack).unwrap();
    fx.clock.advance(1999);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_deleting, 0);
    assert_eq!(fx.stack.get(&alice_ctx(), &point.stack).unwrap(), pin);
    fx.reopen_clean();
    fx.clock.advance(1);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_deleting, 1);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_deleting, 0);
    assert!(matches!(
        fx.stack.get(&alice_ctx(), &point.stack),
        Err(StackBranchError::StackNotFound(_))
    ));
    for m in pin.members {
        assert!(fx.branch_router.get_branch(&m.branch_id).unwrap().is_none());
    }
    assert_eq!(fx.stack.get(&alice_ctx(), &stable.name).unwrap(), stable);
    verify(&fx, ds, tid, "before");
}

#[test]
fn resumed_rollback_preserves_a_write_after_the_safety_cut() {
    failed_rollback(false);
}

#[test]
fn expired_failed_rollback_reclaims_all_pins() {
    failed_rollback(true);
}

fn failed_rollback(expire: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (fx, ds, tid) = setup();
    let point = fx
        .stack
        .create_restore_point(
            rt.block_on(
                CreateRestorePoint {
                    name: "stable".into(),
                    ttl_secs: expire.then_some(60),
                }
                .authorize(alice_ctx(), scope(), &ALLOW),
            )
            .unwrap(),
        )
        .unwrap();
    write(&fx, ds, tid, "after");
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
    assert!(err.to_string().contains("simulated"));
    fx.put_table_str(tid, "order", "concurrent");
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    let err = fx.stack.get(&alice_ctx(), &point.stack).unwrap_err();
    assert!(err.to_string().contains("safety cut"), "{err}");
    let failed = fx.stack.get(&alice_ctx(), &point.stack).unwrap();
    assert_eq!(failed.state, StackState::Failed);
    assert_eq!(failed.step, 1);
    assert_eq!(fx.read_object_bytes(ds, "photo").unwrap(), b"before");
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
        AttributeValue::S("concurrent".into())
    );

    let safety = fx
        .stack
        .list(
            &alice_ctx(),
            ListStackReq {
                prefix: Some("pre-rollback-".into()),
                page: PageReq::default(),
            },
        )
        .unwrap()
        .items
        .remove(0);
    let pins: Vec<_> = (0..2)
        .map(|i| {
            contracts::branch::BranchId::parse(format!("rollback/{}/{i}", safety.stack_id)).unwrap()
        })
        .collect();
    for pin in &pins {
        assert!(fx.branch_router.get_branch(pin).unwrap().is_some());
    }
    if expire {
        fx.clock.advance(60_000);
        assert_eq!(fx.stack.reconcile_once().unwrap().resumed_deleting, 1);
        assert_eq!(fx.stack.reconcile_once().unwrap().resumed_deleting, 0);
    } else {
        fx.stack
            .delete(&alice_ctx(), DeleteStackReq::by_name(&point.stack))
            .unwrap();
    }
    assert!(matches!(
        fx.stack.get(&alice_ctx(), &point.stack),
        Err(StackBranchError::StackNotFound(_))
    ));
    for member in failed.members {
        assert!(
            fx.branch_router
                .get_branch(&member.branch_id)
                .unwrap()
                .is_none()
        );
    }
    for pin in &pins {
        assert!(fx.branch_router.get_branch(pin).unwrap().is_none());
    }
    assert_eq!(fx.stack.get(&alice_ctx(), &safety.name).unwrap(), safety);
}

#[test]
fn promote_rejects_concurrent_writer_before_claim() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (fx, ds, tid) = setup();
    let original = fork(&fx.stack, scope());
    stage(&fx, ds, tid, &original);
    let table = fx.tables();
    let svc = StackBranchService::new(StackBranchDeps {
        branch_router: fx.branch_router.clone(),
        catalog: fx.catalog.clone(),
        table_router: fx.tables(),
        table_port: fx.tables(),
        ensure_port: fx.tables(),
    })
    .with_clock(fx.clock.clone())
    .with_fault_hook(Arc::new(move |phase| {
        if matches!(phase, SagaFaultPoint::Checked) {
            table
                .put_item(&PutItemReq {
                    table_id: tid,
                    item: Item::from([
                        ("pk".into(), AttributeValue::S("order".into())),
                        ("val".into(), AttributeValue::S("concurrent".into())),
                    ]),
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .unwrap();
        }
        SagaFaultAction::Continue
    }));
    let before = fx.objects.head_object(ds, "photo").unwrap().version;
    let err = svc
        .promote(
            rt.block_on(Promote.authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap(),
        )
        .unwrap_err();
    assert_eq!(err, StackBranchError::StaleCut);
    // The next check already sees a conflict. Change another revision during
    // that check to prove a conflict cannot skip the final stability sample.
    assert_eq!(
        svc.preview(
            rt.block_on(PreviewReq::Promote.authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap()
        ),
        Err(StackBranchError::StaleCut)
    );
    assert_eq!(fx.objects.head_object(ds, "photo").unwrap().version, before);
    assert_eq!(svc.get(&alice_ctx(), "test").unwrap(), original);
    assert_eq!(
        svc.list(
            &alice_ctx(),
            ListStackReq {
                prefix: None,
                page: PageReq::default()
            }
        )
        .unwrap()
        .items,
        vec![original]
    );
}

#[test]
fn checkpoint_of_pending_tkv1_approval_keeps_preflight_and_diff_stable() {
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
    use replication::{
        ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
        ReplState, ReplicatedLog,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (fx, ds, tid) = setup();
    let original = fork(&fx.stack, scope());

    let table_member = original
        .members
        .iter()
        .find(|m| m.service == MemberService::Table)
        .unwrap();
    let shard = fx.router.shard_by_id(table_member.shard_id).unwrap();
    let shard_rt = shard.runtime().clone();
    let group = ReplicaGroupId([1; 16]);
    let replica = ReplicaId([1; 16]);
    let log = ReplicatedLog::new(
        group,
        replica,
        &(shard_rt.clone() as Arc<dyn ApprovalApplyPort>),
        Arc::new(
            CatchupLog::open(
                fx.root.join("repro-catchup"),
                shard.raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )
            .unwrap(),
        ),
    )
    .unwrap();
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, replica, AuthorityTerm(1)),
        Vec::new(),
        Arc::new(ReplState::new(shard.raw_store())),
        log,
    )
    .unwrap();
    shard_rt.attach_quorum(coord.clone()).unwrap();

    let branch_ctx = TableBranchContext {
        branch_name: Some(table_member.branch_id.to_string()),
        as_of_ms: None,
    };
    let stage_table_key = |pk: &str, val: &str| {
        fx.table_router
            .engine_for_table(tid)
            .unwrap()
            .engine()
            .put_item_branch(
                &PutItemReq {
                    table_id: tid,
                    item: Item::from([
                        ("pk".into(), AttributeValue::S(pk.into())),
                        ("val".into(), AttributeValue::S(val.into())),
                    ]),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&branch_ctx),
            )
            .unwrap();
    };

    // Stage the branch write with quorum attached so it leaves a pending,
    // already-visible TKV1 approval on the table member shard.
    stage(&fx, ds, tid, &original);
    assert!(shard_rt.pending_status().unwrap().total >= 1);

    let checkpointed = Arc::new(AtomicUsize::new(0));
    let ck_count = Arc::clone(&checkpointed);
    let ck_rt = Arc::clone(&shard_rt);
    let svc = StackBranchService::new(StackBranchDeps {
        branch_router: fx.branch_router.clone(),
        catalog: fx.catalog.clone(),
        table_router: fx.tables(),
        table_port: fx.tables(),
        ensure_port: fx.tables(),
    })
    .with_clock(fx.clock.clone())
    .with_fault_hook(Arc::new(move |phase| {
        if matches!(phase, SagaFaultPoint::Checked) {
            let n = ck_rt.checkpoint(64).unwrap();
            ck_count.fetch_add(n, Ordering::SeqCst);
        }
        SagaFaultAction::Continue
    }));

    // 1. Preflight settles before its first observation, so checkpointing at
    //    SagaFaultPoint::Checked makes no extra progress and keeps the cut stable.
    let preview = svc
        .preview(
            rt.block_on(PreviewReq::Promote.authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap(),
        )
        .unwrap();
    assert!(preview.eligible);
    assert_eq!(checkpointed.load(Ordering::SeqCst), 0);
    assert!(shard_rt.pending_status().unwrap().is_empty());

    // 2. Diff settles at start of collection so continuation cursors stay valid
    //    across checkpoint ticks when no new logical write occurs.
    stage_table_key("order-2", "after-2");
    assert!(shard_rt.pending_status().unwrap().total >= 1);
    let page1 = svc
        .diff(
            rt.block_on(
                StackDiffReq {
                    member: 1,
                    cursor: None,
                    limit: Some(1),
                    detail: false,
                }
                .authorize(alice_ctx(), scope(), &ALLOW),
            )
            .unwrap(),
        )
        .unwrap();
    let next_req = page1.next.expect("second diff page cursor");
    assert_eq!(shard_rt.checkpoint(64).unwrap(), 0);
    let page2 = svc
        .diff(
            rt.block_on(next_req.clone().authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap(),
        )
        .unwrap();
    assert_eq!(page2.page.entries.len(), 1);

    // 3. A real logical write on main still invalidates the previous diff cursor.
    fx.put_table_str(tid, "unrelated-main", "mutated");
    assert_eq!(
        svc.diff(
            rt.block_on(next_req.authorize(alice_ctx(), scope(), &ALLOW))
                .unwrap(),
        ),
        Err(StackBranchError::StaleCut)
    );

    // 4. Promote also remains stable with a fresh pending TKV1 approval and
    //    checkpointing at SagaFaultPoint::Checked.
    stage_table_key("order-3", "after-3");
    assert!(shard_rt.pending_status().unwrap().total >= 1);
    svc.promote(
        rt.block_on(Promote.authorize(alice_ctx(), scope(), &ALLOW))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(checkpointed.load(Ordering::SeqCst), 0);
    verify(&fx, ds, tid, "after");
    coord.shutdown();
}

#[test]
fn sql_commit_before_stack_checkpoint_survives_promotion() -> Result<()> {
    use crate::replicated_pair::K4ReplicatedAgentPair;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut pair = K4ReplicatedAgentPair::start("stack-sql", 93)?;
    // The live pair also runs a wall-clock reconciler. Give the test its own
    // epoch (2100-01-01) so only explicit clock advances expire saga leases.
    let clock = FakeClock::new(4_102_444_800_000);
    let open = |node: &crate::AgentNode| {
        sql_stack(
            node.microstore_router(),
            node.slab_fabric().clone(),
            node.table_router().unwrap(),
            node.test_catalog(),
            &clock,
        )
    };
    let main = RdbSessionContext::default();
    let scope = StackScope {
        name: "sql".into(),
        members: vec![MemberSpec::new(MemberService::Rdb, &main.database)],
    };
    let sequence = |svc: &StackBranchService| {
        let port = svc.branch_router.database_port(&main).unwrap();
        let (_, id) = port.stack_identity(&main.database).unwrap();
        port.stack_sequence(&main.database, id).unwrap()
    };
    let rows = rdb::storage::branch_io::RdbBranchAdapter::MERGE_PAGE_ROWS + 1;
    let first_page = {
        let (stack, db) = open(pair.primary());
        rt.block_on(db.execute_statement(
            &main,
            "CREATE TABLE items (id INT PRIMARY KEY, v TEXT)",
            &[],
        ))
        .unwrap();
        let child = fork(&stack, scope.clone());
        let session = RdbSessionContext {
            database: child.members[0].branch_id.to_string(),
            ..main.clone()
        };
        let values = (1..=rows)
            .map(|i| format!("({i},'row')"))
            .collect::<Vec<_>>()
            .join(",");
        rt.block_on(db.execute_statement(
            &session,
            &format!("INSERT INTO items VALUES {values}"),
            &[],
        ))
        .unwrap();
        let lease = clock.clone();
        let pages = AtomicU64::new(0);
        let svc = stack.with_fault_hook(Arc::new(move |phase| {
            if matches!(phase, SagaFaultPoint::SqlPage) && pages.fetch_add(1, Ordering::SeqCst) == 1
            {
                lease.advance(STACK_SAGA_LEASE_MS + 1);
            }
            SagaFaultAction::Continue
        }));
        let err = svc
            .promote(
                rt.block_on(Promote.authorize(alice_ctx(), scope.clone(), &ALLOW))
                    .unwrap(),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                StackBranchError::StackBusy {
                    state: StackState::Merging
                }
            ),
            "{err}"
        );
        assert_eq!(
            svc.registry
                .get(&alice_ctx(), "sql")
                .unwrap()
                .unwrap()
                .stack
                .step,
            0
        );
        assert_eq!(
            rt.block_on(db.execute_statement(&main, "SELECT id FROM items", &[]))
                .unwrap()
                .rows
                .len(),
            rows - 1
        );
        sequence(&svc)
    };
    pair.restart(true)?;
    let committed = {
        let (svc, db) = open(pair.primary());
        assert_eq!(sequence(&svc), first_page);
        let svc = svc.with_fault_hook(Arc::new(|phase| match phase {
            SagaFaultPoint::MemberApplied => SagaFaultAction::SimulateCrash,
            _ => SagaFaultAction::Continue,
        }));
        let err = svc.get(&alice_ctx(), "sql").unwrap_err();
        assert!(err.to_string().contains("simulated"), "{err}");
        assert_eq!(
            rt.block_on(db.execute_statement(&main, "SELECT id FROM items", &[]))
                .unwrap()
                .rows
                .len(),
            rows
        );
        assert_eq!(svc.get(&alice_ctx(), "sql").unwrap().step, 0);
        sequence(&svc)
    };
    pair.restart(true)?;
    clock.advance(STACK_SAGA_LEASE_MS + 1);
    {
        let (svc, db) = open(pair.primary());
        assert_eq!(sequence(&svc), committed);
        assert_eq!(svc.reconcile_once().unwrap().resumed_merging, 1);
        assert_eq!(sequence(&svc), committed);
        assert!(matches!(
            svc.get(&alice_ctx(), "sql"),
            Err(StackBranchError::StackNotFound(_))
        ));
        assert_eq!(
            rt.block_on(db.execute_statement(&main, "SELECT id FROM items", &[]))
                .unwrap()
                .rows
                .len(),
            rows
        );
    }
    pair.shutdown()
}

#[test]
fn sql_cross_page_unique_swap_and_transfer() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let fx = K4Fixture::open_new(1_700_000_000_000);
    let (stack, db) = sql_stack(
        fx.router.clone(),
        fx.slab.clone(),
        fx.tables(),
        fx.catalog.clone(),
        &fx.clock,
    );
    let main = RdbSessionContext::default();
    let sql = |session: &RdbSessionContext, statement: &str| {
        rt.block_on(db.execute_statement(session, statement, &[]))
            .unwrap()
            .rows
    };
    sql(&main, "CREATE TABLE items (id INT PRIMARY KEY, v INT)");
    sql(&main, "CREATE UNIQUE INDEX uq_items ON items (v)");
    let end = rdb::storage::branch_io::RdbBranchAdapter::MERGE_PAGE_ROWS + 2;
    let values = (1..=end)
        .map(|i| format!("({i},{i})"))
        .collect::<Vec<_>>()
        .join(",");
    sql(&main, &format!("INSERT INTO items VALUES {values}"));
    let scope = StackScope {
        name: "sql".into(),
        members: vec![MemberSpec::new(MemberService::Rdb, &main.database)],
    };
    let point = stack
        .create_restore_point(
            rt.block_on(
                CreateRestorePoint {
                    name: "initial".into(),
                    ttl_secs: None,
                }
                .authorize(alice_ctx(), scope.clone(), &ALLOW),
            )
            .unwrap(),
        )
        .unwrap();
    let child = fork(&stack, scope.clone());
    let session = RdbSessionContext {
        database: child.members[0].branch_id.to_string(),
        ..main.clone()
    };
    sql(&session, "UPDATE items SET v=v+100");
    sql(&session, &format!("UPDATE items SET v={end} WHERE id=1"));
    sql(&session, &format!("UPDATE items SET v=1 WHERE id={end}"));
    sql(
        &session,
        &format!("UPDATE items SET v={} WHERE id=2", end - 1),
    );
    // Stop at the first claim, after both release checkpoints are durable.
    let clock = fx.clock.clone();
    let pages = AtomicU64::new(0);
    let stack = stack.with_fault_hook(Arc::new(move |phase| {
        if matches!(phase, SagaFaultPoint::SqlPage) && pages.fetch_add(1, Ordering::SeqCst) == 2 {
            clock.advance(STACK_SAGA_LEASE_MS + 1);
        }
        SagaFaultAction::Continue
    }));
    let err = stack
        .promote(
            rt.block_on(Promote.authorize(alice_ctx(), scope.clone(), &ALLOW))
                .unwrap(),
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            StackBranchError::StackBusy {
                state: StackState::Merging
            }
        ),
        "{err}"
    );
    assert_eq!(sql(&main, "SELECT id FROM items").len(), end - 3);
    assert_eq!(stack.reconcile_once().unwrap().resumed_merging, 1);
    assert_eq!(stack.reconcile_once().unwrap().resumed_merging, 0);
    assert_eq!(sql(&main, "SELECT id FROM items").len(), end);
    for (i, v) in [(1, end), (end, 1), (2, end - 1), (end - 1, end + 99)] {
        assert_eq!(
            sql(
                &main,
                &format!("SELECT id FROM items WHERE v={v} AND id={i}")
            )
            .len(),
            1
        );
    }
    assert!(sql(&main, "SELECT id FROM items WHERE v=2").is_empty());

    stack
        .rollback(
            rt.block_on(RollbackReq::RestorePoint(point.name).authorize(
                alice_ctx(),
                scope,
                &ALLOW,
            ))
            .unwrap(),
        )
        .unwrap();
    assert_eq!(sql(&main, "SELECT id FROM items WHERE id=v").len(), end);
    assert!(sql(&main, "SELECT id FROM items WHERE v>100").is_empty());
}

#[test]
fn main_restore_points_page_and_retire_only_the_admitted_incarnation() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (fx, _, _) = setup();
    let main = || MainScope::new(scope().members).unwrap();
    assert!(validate_stack_name("main").is_err());
    let mut duplicate = scope().members;
    duplicate.push(duplicate[0].clone());
    assert!(MainScope::new(duplicate).is_err());
    let create = |name: &str| {
        fx.stack
            .create_restore_point(
                rt.block_on(
                    CreateRestorePoint {
                        name: name.into(),
                        ttl_secs: Some(60),
                    }
                    .authorize_main(alice_ctx(), main(), &ALLOW),
                )
                .unwrap(),
            )
            .unwrap()
    };
    let list = |ctx, cursor| {
        fx.stack.list_restore_points(
            rt.block_on(
                ListRestorePoints {
                    page: PageReq {
                        cursor,
                        limit: Some(1),
                    },
                }
                .authorize_main(ctx, main(), &ALLOW),
            )
            .unwrap(),
        )
    };
    let delete = |p: &RestorePoint| {
        fx.stack.delete_restore_point(
            rt.block_on(
                DeleteRestorePoint {
                    name: p.name.clone(),
                    stack_id: p.stack_id.clone(),
                }
                .authorize_main(alice_ctx(), main(), &ALLOW),
            )
            .unwrap(),
        )
    };
    let first = create("a");
    let second = create("b");
    let page = list(alice_ctx(), None).unwrap();
    assert_eq!(page.items, std::slice::from_ref(&first));
    assert!(page.next_cursor.is_some());
    for foreign in [
        alice_in("https://other.test", "root", "us-east-1"),
        alice_in("https://issuer.test", "other", "us-east-1"),
        alice_in("https://issuer.test", "root", "eu-west-1"),
    ] {
        assert!(list(foreign.clone(), None).unwrap().items.is_empty());
        assert!(list(foreign, page.next_cursor.clone()).is_err());
    }
    assert_eq!(list(alice_ctx(), page.next_cursor).unwrap().items, [second]);
    let stale = fx
        .stack
        .registry
        .get(&alice_ctx(), &first.stack)
        .unwrap()
        .unwrap();
    delete(&first).unwrap();
    assert!(
        fx.stack
            .registry
            .get(&alice_ctx(), &first.stack)
            .unwrap()
            .is_none()
    );
    let successor = create("a");
    assert_ne!(successor.stack_id, first.stack_id);
    assert!(delete(&first).is_err());
    assert!(
        fx.stack
            .registry
            .retire_point(&alice_ctx(), "main", &first, stale, fx.clock.now_ms())
            .is_err()
    );
    assert_eq!(
        list(alice_ctx(), None).unwrap().items,
        std::slice::from_ref(&successor)
    );
    fx.clock.advance(60_000);
    assert!(list(alice_ctx(), None).unwrap().items.is_empty());
    assert!(delete(&successor).is_err());
}

#[test]
fn restore_point_fork_holds_original_cut_across_restart_and_lost_reply() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut fx, ds, tid) = setup();
    let main = || MainScope::new(scope().members).unwrap();
    let point = fx
        .stack
        .create_restore_point(
            rt.block_on(
                CreateRestorePoint {
                    name: "seed".into(),
                    ttl_secs: None,
                }
                .authorize_main(alice_ctx(), main(), &ALLOW),
            )
            .unwrap(),
        )
        .unwrap();
    let request = |scope| {
        rt.block_on(
            ForkRestorePoint {
                point: point.name.clone(),
                stack_id: point.stack_id.clone(),
                destination: "fork".into(),
            }
            .authorize_main(alice_ctx(), scope, &ALLOW),
        )
        .unwrap()
    };
    let delete = || {
        rt.block_on(
            DeleteRestorePoint {
                name: point.name.clone(),
                stack_id: point.stack_id.clone(),
            }
            .authorize_main(alice_ctx(), main(), &ALLOW),
        )
        .unwrap()
    };
    let original = fx
        .stack
        .registry
        .get(&alice_ctx(), &point.stack)
        .unwrap()
        .unwrap()
        .stack;
    write(&fx, ds, tid, "after");
    assert!(matches!(
        fx.stack.fork_restore_point(request(
            MainScope::new(vec![scope().members[0].clone()]).unwrap()
        )),
        Err(StackBranchError::Unauthorized(_))
    ));
    let err = crash_service(&fx, |p| matches!(p, SagaFaultPoint::Claimed))
        .fork_restore_point(request(main()))
        .unwrap_err();
    assert!(err.to_string().contains("simulated"), "{err}");
    assert!(matches!(
        fx.stack.delete_restore_point(delete()),
        Err(StackBranchError::StackBusy { .. })
    ));
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    let fork = fx.stack.fork_restore_point(request(main())).unwrap();
    assert_eq!(fork.state, StackState::Ready);
    assert_eq!(fx.stack.fork_restore_point(request(main())).unwrap(), fork);
    let mut same_owner = alice_ctx();
    same_owner.principal = "alice-renewed-session".into();
    let replay = rt
        .block_on(
            ForkRestorePoint {
                point: point.name.clone(),
                stack_id: point.stack_id.clone(),
                destination: "fork".into(),
            }
            .authorize_main(same_owner, main(), &ALLOW),
        )
        .unwrap();
    assert_eq!(fx.stack.fork_restore_point(replay).unwrap(), fork);
    assert_eq!(fork.as_of_ms, point.as_of_ms);
    for (m, source) in fork.members.iter().zip(&original.members) {
        assert_ne!(m.branch_id, source.branch_id);
        assert_eq!(m.base_generation, source.base_generation);
    }
    fx.stack.delete_restore_point(delete()).unwrap();
    let m = fork
        .members
        .iter()
        .find(|m| m.service == MemberService::S3)
        .unwrap();
    let key = filesystem::objects::encode_branch_object_key(
        &BranchSelector {
            branch_name: Some(m.branch_id.to_string()),
            as_of_ms: None,
        },
        "photo",
    )
    .unwrap();
    assert_eq!(fx.read_object_bytes(ds, &key).unwrap(), b"before");
    verify(&fx, ds, tid, "after");
}

#[test]
fn detailed_diff_uses_pinned_images_and_rejects_stale_or_substituted_pages() {
    use contracts::{
        branch::{BranchDiffKind::*, DiffImage::*, MAX_STACK_DIFF_BYTES, SqlValue},
        branch_rpc::*,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (fx, ds, tid) = setup();
    fx.put_table_str(tid, "gone", "before");
    let (stack, db) = sql_stack(
        fx.router.clone(),
        fx.slab.clone(),
        fx.tables(),
        fx.catalog.clone(),
        &fx.clock,
    );
    let main = RdbSessionContext::default();
    let sql = |session: &RdbSessionContext, statement: &str| {
        rt.block_on(db.execute_statement(session, statement, &[]))
            .unwrap();
    };
    sql(&main, "CREATE TABLE items (id INT PRIMARY KEY, body BYTEA)");
    sql(&main, "INSERT INTO items VALUES (1,NULL),(2,NULL)");
    let mut scope = scope();
    scope
        .members
        .push(MemberSpec::new(MemberService::Rdb, &main.database));
    let source = fork(&stack, scope.clone());
    let child = RdbSessionContext {
        database: source.members[2].branch_id.to_string(),
        ..main.clone()
    };
    sql(&child, "DELETE FROM items WHERE id=2");
    sql(&child, "INSERT INTO items VALUES (3,NULL)");
    rt.block_on(db.execute_statement(
        &child,
        "UPDATE items SET body=$1 WHERE id=1",
        &[SqlValue::Bytea(vec![0, 255])],
    ))
    .unwrap();
    stage(&fx, ds, tid, &source);
    fx.put_table_str(tid, "order", "main-now");
    let key = filesystem::objects::encode_branch_object_key(
        &BranchSelector {
            branch_name: Some(source.members[0].branch_id.to_string()),
            as_of_ms: None,
        },
        "empty",
    )
    .unwrap();
    fx.objects
        .put_object_bytes(ds, &key, b"", ObjectCondition::Any, &[])
        .unwrap();
    let table = fx.table_router.engine_for_table(tid).unwrap();
    let ctx = TableBranchContext {
        branch_name: Some(source.members[1].branch_id.to_string()),
        as_of_ms: None,
    };
    table
        .engine()
        .delete_item_branch(
            &contracts::table::DeleteItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("gone".into()),
                    sk: None,
                },
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&ctx),
        )
        .unwrap();
    for (id, n) in [("new", 2), ("large", 40000)] {
        table
            .engine()
            .put_item_branch(
                &PutItemReq {
                    table_id: tid,
                    item: Item::from([
                        ("pk".into(), AttributeValue::S(id.into())),
                        ("bin".into(), AttributeValue::B(vec![255; n])),
                        ("null".into(), AttributeValue::Null),
                        (
                            "number".into(),
                            AttributeValue::N("9007199254740993".into()),
                        ),
                    ]),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&ctx),
            )
            .unwrap();
    }
    let read = |req: StackDiffReq| {
        let req = rt
            .block_on(req.authorize(alice_ctx(), scope.clone(), &ALLOW))
            .unwrap();
        let req = StackBranchRpcReq::Diff(req);
        let StackBranchRpcReq::Diff(req) =
            decode_stack_branch_rpc_req(&encode_stack_branch_rpc_req(&req).unwrap()).unwrap()
        else {
            panic!()
        };
        let resp = StackBranchRpcResp::Diff(stack.diff(req));
        let decoded =
            decode_stack_branch_rpc_resp(&encode_stack_branch_rpc_resp(&resp).unwrap()).unwrap();
        assert_eq!(decoded, resp);
        let StackBranchRpcResp::Diff(result) = decoded else {
            panic!()
        };
        result
    };
    let first = StackDiffReq {
        member: 0,
        cursor: None,
        limit: Some(1),
        detail: true,
    };
    assert!(
        read(StackDiffReq {
            detail: false,
            ..first.clone()
        })
        .unwrap()
        .details
        .is_none()
    );
    let mut next = Some(first);
    let mut requests = Vec::new();
    while let Some(req) = next {
        requests.push(req.clone());
        let result = read(req).unwrap();
        assert!(serde_json::to_vec(&result).unwrap().len() <= MAX_STACK_DIFF_BYTES);
        let [entry] = result.page.entries.as_slice() else {
            panic!()
        };
        let [images] = result.details.as_deref().unwrap() else {
            panic!()
        };
        for (image, tag) in [
            (&images.base, &entry.base_etag),
            (&images.main, &entry.main_etag),
            (&images.branch, &entry.branch_etag),
        ] {
            assert_eq!(matches!(image, Absent), tag.is_none());
        }
        match (
            entry.service,
            entry.change,
            &images.base,
            &images.main,
            &images.branch,
        ) {
            (MemberService::S3, Added, Absent, Absent, S3Bytes(0))
            | (MemberService::S3, Modified, S3Bytes(6), S3Bytes(6), S3Bytes(5))
            | (MemberService::Table, Added, Absent, Absent, Oversized)
            | (MemberService::Table, Deleted, Table(_), Table(_), Absent)
            | (MemberService::Rdb, Deleted, Rdb(_), Rdb(_), Absent) => {}
            (MemberService::Rdb, Added, Absent, Absent, Rdb(row)) => {
                assert_eq!(row[1], ("body".into(), SqlValue::Null))
            }
            (MemberService::Rdb, Modified, Rdb(base), Rdb(main), Rdb(row)) => {
                assert_eq!(base, main);
                assert_eq!(base[1].1, SqlValue::Null);
                assert_eq!(row[1].1, SqlValue::Bytea(vec![0, 255]));
            }
            (MemberService::Table, Added, Absent, Absent, Table(item)) => {
                assert_eq!(item["null"], AttributeValue::Null);
                assert_eq!(item["bin"], AttributeValue::B(vec![255; 2]));
                assert_eq!(item["number"], AttributeValue::N("9007199254740993".into()));
            }
            (MemberService::Table, Modified, Table(base), Table(main), Table(branch)) => {
                assert_eq!(base["val"], AttributeValue::S("before".into()));
                assert_eq!(main["val"], AttributeValue::S("main-now".into()));
                assert_eq!(branch["val"], AttributeValue::S("after".into()));
            }
            _ => panic!(
                "unexpected image for {:?} {:?}",
                entry.service, entry.change
            ),
        }
        next = result.next;
    }
    assert_eq!(requests.len(), 9);
    assert_eq!(
        read(StackDiffReq {
            detail: false,
            ..requests[1].clone()
        }),
        Err(StackBranchError::StaleCut)
    );
    assert_eq!(
        read(StackDiffReq {
            member: 1,
            ..requests[1].clone()
        }),
        Err(StackBranchError::StaleCut)
    );
    sql(&main, "INSERT INTO items VALUES (4,NULL)");
    for req in requests.into_iter().skip(1) {
        assert_eq!(read(req), Err(StackBranchError::StaleCut));
    }
    sql(&main, "CREATE TABLE new_schema (id INT PRIMARY KEY)");
    let drift = read(StackDiffReq {
        member: 2,
        cursor: None,
        detail: true,
        limit: None,
    })
    .unwrap();
    assert!(!drift.page.entries.is_empty());
    assert!(
        drift
            .details
            .unwrap()
            .iter()
            .all(|v| v.base == Unavailable && v.main == Unavailable && v.branch == Unavailable)
    );
    let check = rt
        .block_on(PreviewReq::Promote.authorize(alice_ctx(), scope.clone(), &ALLOW))
        .unwrap();
    assert_eq!(
        stack.preview(check),
        Err(StackBranchError::UnsupportedService(MemberService::Rdb))
    );
}

mod kv {
    use super::*;
    use contracts::{
        branch::{DiffImage, DiffKey},
        table::{
            AttributeValue, ConditionExpr, PlatformTableClient, TransactWriteAction,
            TransactWriteReq, kv_branch::*, platform_specs::kvstore_platform_table_specs,
        },
    };
    use kvstore::{KvEngine, RespValue, SessionState, engine::schema::*};
    use pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use transport::{
        AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex_tls,
    };

    fn cmd(engine: &KvEngine, session: &mut SessionState, command: &str) -> RespValue {
        engine.execute(
            session,
            &command
                .split(' ')
                .map(|s| bytes::Bytes::copy_from_slice(s.as_bytes()))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn kv_stack_conditional_resp_transaction() -> Result<()> {
        let fx = K4Fixture::open_new(model::time::now_ms());
        let id = cache(&fx)?;
        let tables = fx.tables();
        let main = KvEngine::new(id, tables.clone(), fx.clock.clone(), None);
        let mut trunk = SessionState::new(1, "root", "cache", false);
        assert_eq!(cmd(&main, &mut trunk, "SET snap before"), RespValue::ok());
        let scope = StackScope {
            name: "trial".into(),
            members: vec![MemberSpec::new(MemberService::Kv, "cache")],
        };
        let cut = fx.clock.now_ms();
        tables
            .engine_for_table(id)?
            .engine()
            .record_branch_timestamp(cut)?;
        fork(&fx.stack, scope.clone());
        assert_eq!(cmd(&main, &mut trunk, "SET snap after"), RespValue::ok());
        let historical = fx.stack.create(
            &alice_ctx(),
            CreateStackReq {
                name: "other".into(),
                members: scope.members.clone(),
                as_of: AsOfPoint::TimestampMs(cut),
                creation_token: None,
            },
        )?;
        assert_eq!(historical.as_of_ms, cut);
        let race = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let triggered = race.clone();
        let stacks = fx.stack.clone();
        let recreate = scope.clone();
        let service = Arc::new(crash_service(&fx, |_| false).with_fault_hook(Arc::new(
            move |point| {
                if matches!(point, SagaFaultPoint::KvWriteResolved)
                    && triggered.swap(false, Ordering::SeqCst)
                {
                    stacks
                        .delete(&alice_ctx(), DeleteStackReq::by_name(&recreate.name))
                        .unwrap();
                    fork(&stacks, recreate.clone());
                }
                SagaFaultAction::Continue
            },
        )));
        tables.kv_branches.set(Arc::downgrade(&service)).unwrap();
        let now = now_secs();
        let (_, ca) = CaAuthority::generate("platform-routing", now)?;
        let leaf = |serial, role, node_id| -> Result<_> {
            let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
            let cert = ca.sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &["localhost".into()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })?;
            Ok((cert.cert_pem, kp.key_pem))
        };

        let (cert, secret) = leaf(1, PeerRole::Agent, "platform-agent")?;
        let srv = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            MultiplexServices::default()
                .with_table(TableServices::new(tables.clone()).with_directory(tables.clone())),
            cert.as_bytes(),
            secret.as_bytes(),
            ca.cert_pem().as_bytes(),
        )?;
        let connect = |serial, role| -> Result<_> {
            let (client, key) = leaf(serial, role, "client")?;
            let pool = AgentPool::direct(
                AgentEndpoint::direct(srv.address()),
                AgentPoolConfig::mtls(ca.cert_pem().as_bytes(), client.as_bytes(), key.as_bytes())?,
            )?;
            Ok(Arc::new(pool.platform_table_client()?))
        };
        let port = connect(2, PeerRole::GatewayKvstore)?;
        let wrong = connect(3, PeerRole::GatewayTable)?;
        let selector = Selector {
            owner: alice_ctx().owner.encode(),
            namespace: "root".into(),
            region: alice_ctx().region,
            stack: "trial".into(),
            cluster: "cache".into(),
        };
        assert!(wrong.bind(&selector).is_err());
        assert!(
            port.bind(&Selector {
                namespace: "foreign".into(),
                ..selector.clone()
            })
            .is_err()
        );
        assert!(
            port.bind(&Selector {
                cluster: "foreign".into(),
                ..selector.clone()
            })
            .is_err()
        );
        let bind = |selector: Selector| -> Result<_> {
            let b = Binding {
                incarnation: port.bind(&selector)?,
                selector,
            };
            let mut session = SessionState::new(2, "root", "cache", false);
            session.branch = Some(b.clone());
            Ok((main.for_branch(port.clone(), b.clone()), session, b))
        };
        let (child, mut session, b) = bind(selector.clone())?;
        let (other, mut sibling, _) = bind(Selector {
            stack: "other".into(),
            ..selector.clone()
        })?;
        assert_eq!(
            cmd(&other, &mut sibling, "GET snap"),
            RespValue::bulk("before")
        );
        assert_eq!(
            cmd(&child, &mut session, "GET snap"),
            RespValue::bulk("before")
        );
        assert_eq!(
            cmd(&child, &mut session, "MSET a one b two"),
            RespValue::ok()
        );
        assert_eq!(cmd(&child, &mut session, "GET b"), RespValue::bulk("two"));
        assert_eq!(cmd(&other, &mut sibling, "GET b"), RespValue::Null);
        assert_eq!(cmd(&main, &mut trunk, "GET a"), RespValue::Null);
        assert_eq!(
            cmd(&child, &mut session, "DEL missing"),
            RespValue::integer(0)
        );
        let foreign = GetItemReq {
            table_id: id,
            key: table_key("d:other:cache:0:61", META_SK),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        };
        assert!(port.read(&b, Read::Get(foreign)).is_err());
        let guard = |pk: &str, sk: &str| TransactWriteAction::Delete {
            table_id: id,
            key: table_key(pk, sk),
            condition: Some(ConditionExpr {
                expression: "attribute_exists(pk)".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: Default::default(),
            }),
        };
        let pk = data_pk(&session.keyspace(), b"a").unwrap();
        let index = key_index_key(&session.keyspace(), b"a").unwrap();
        let tx = |last| {
            TransactWriteReq::untokenized(vec![
                guard(&pk, META_SK),
                TransactWriteAction::Delete {
                    table_id: id,
                    key: index.clone(),
                    condition: None,
                },
                last,
            ])
        };
        let failed = tx(TransactWriteAction::ConditionCheck {
            table_id: id,
            key: table_key(data_pk(&session.keyspace(), b"b").unwrap(), META_SK),
            condition: ConditionExpr {
                expression: "attribute_not_exists(pk)".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: Default::default(),
            },
        });
        let rows = |binding: &Binding| -> Result<Vec<_>> {
            let mut result = Vec::new();
            for raw in [b"a", b"b"] {
                let partition = data_pk(&session.keyspace(), raw).unwrap();
                for key in [
                    table_key(&partition, META_SK),
                    table_key(&partition, WATERMARK_SK),
                    key_index_key(&session.keyspace(), raw).unwrap(),
                ] {
                    let req = GetItemReq {
                        table_id: id,
                        key,
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: Default::default(),
                    };
                    let contracts::table::TableRpcResponse::GetItem(row) =
                        port.read(binding, Read::Get(req.clone()))?
                    else {
                        panic!("expected KV row");
                    };
                    result.push((row.item.unwrap(), tables.get_item(&req)?.item));
                }
            }
            Ok(result)
        };
        let original = rows(&b)?;
        assert!(original.iter().all(|(_, main)| main.is_none()));
        assert!(port.transact(&b, &failed).is_err());
        assert!(
            port.transact(&b, &tx(guard("d:root:other:0:62", META_SK)))
                .is_err()
        );
        assert!(
            wrong
                .transact(&b, &tx(guard("d:root:cache:0:62", META_SK)))
                .is_err()
        );
        assert_eq!(rows(&b)?, original);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for detail in [false, true] {
            let diff = fx.stack.diff(
                rt.block_on(
                    StackDiffReq {
                        detail,
                        member: 0,
                        cursor: None,
                        limit: None,
                    }
                    .authorize(alice_ctx(), scope.clone(), &ALLOW),
                )?,
            )?;
            let entries = &diff.page.entries;
            assert_eq!(entries.len(), 2);
            assert_eq!(
                diff.details.as_ref().map(Vec::len),
                detail.then_some(entries.len())
            );
            for raw in [b"a", b"b"] {
                let index = entries
                    .iter()
                    .position(|e| {
                        e.key
                            == DiffKey::Kv {
                                cluster: "cache".into(),
                                db: 0,
                                key: raw.to_vec(),
                                r#type: "string".into(),
                            }
                    })
                    .expect("missing KV root");
                assert_eq!(entries[index].service, MemberService::Kv);
                if let Some(images) = &diff.details {
                    let DiffImage::Table(root) = &images[index].branch else {
                        panic!("expected KV root image");
                    };
                    let pk = data_pk(&session.keyspace(), raw).unwrap();
                    assert_eq!(root[ATTR_PK], AttributeValue::S(pk));
                    assert_eq!(root[ATTR_SK], AttributeValue::S(META_SK.into()));
                }
            }
        }
        fx.stack.merge(
            rt.block_on(
                MergeReq {
                    strategy: MergeStrategy::FailOnConflict,
                    merge_id: "kv-test".into(),
                }
                .authorize(alice_ctx(), scope.clone(), &ALLOW),
            )?,
        )?;
        assert_eq!(cmd(&main, &mut trunk, "GET a"), RespValue::bulk("one"));
        assert_eq!(cmd(&main, &mut trunk, "GET snap"), RespValue::bulk("after"));
        fx.stack
            .delete(&alice_ctx(), DeleteStackReq::by_name("trial"))?;
        fork(&fx.stack, scope);
        let (racing, mut writer, previous) = bind(selector.clone())?;
        let before_race = rows(&previous)?;
        race.store(true, Ordering::SeqCst);
        assert!(matches!(
            cmd(&racing, &mut writer, "MSET a stale b stale"),
            RespValue::SimpleError(_)
        ));
        assert!(!race.load(Ordering::SeqCst));
        let (replacement, mut current, next) = bind(selector.clone())?;
        assert_eq!(rows(&next)?, before_race);
        assert_ne!(previous.incarnation, next.incarnation);
        assert_eq!(
            cmd(&replacement, &mut current, "GET a"),
            RespValue::bulk("one")
        );
        assert_eq!(
            cmd(&replacement, &mut current, "GET b"),
            RespValue::bulk("two")
        );
        assert_ne!(port.bind(&selector)?, b.incarnation);
        assert!(port.read(&b, Read::Check).is_err());
        assert!(
            port.transact(&b, &tx(guard("d:root:cache:0:62", META_SK)))
                .is_err()
        );
        assert_eq!(cmd(&main, &mut trunk, "GET a"), RespValue::bulk("one"));
        Ok(())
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
