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
    let key = objects::encode_branch_object_key(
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
}

#[test]
fn missing_table_write_denies_before_safety_or_member_access() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (fx, ds, tid) = setup();
    let before = fx.kv_key_set_across_all_shards();
    let deny = Access { deny_table: true };
    assert!(matches!(
        rt.block_on(
            MergeReq {
                merge_id: "denied".into(),
                strategy: MergeStrategy::PreferBranch
            }
            .authorize(alice_ctx(), scope(), &deny)
        ),
        Err(StackBranchError::Unauthorized(_))
    ));
    assert!(matches!(
        rt.block_on(Promote.authorize(alice_ctx(), scope(), &deny)),
        Err(StackBranchError::Unauthorized(_))
    ));
    assert!(matches!(
        rt.block_on(RollbackReq::AsOfMs(1).authorize(alice_ctx(), scope(), &deny)),
        Err(StackBranchError::Unauthorized(_))
    ));
    assert_eq!(before, fx.kv_key_set_across_all_shards());
    verify(&fx, ds, tid, "before");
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
        fx.stack.delete(&alice_ctx(), &point.stack).unwrap();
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
    assert!(err.to_string().contains("preflight"), "{err}");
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
fn restart_drains_remaining_temporary_pins_without_reapplying() {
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
    write(&fx, ds, tid, "after");
    let safety_name = format!("pre-rollback-{}", fx.clock.now_ms());
    let err = crash_service(&fx, |p| matches!(p, SagaFaultPoint::RestoreCleanup))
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
    let safety = fx.stack.get(&alice_ctx(), &safety_name).unwrap();
    let pin = |idx| {
        contracts::branch::BranchId::parse(format!("rollback/{}/{idx}", safety.stack_id)).unwrap()
    };
    assert!(fx.branch_router.get_branch(&pin(0)).unwrap().is_none());
    assert!(fx.branch_router.get_branch(&pin(1)).unwrap().is_some());
    let version = fx.objects.head_object(ds, "photo").unwrap().version;
    fx.reopen_clean();
    fx.clock.advance(STACK_SAGA_LEASE_MS + 1);
    assert_eq!(fx.stack.reconcile_once().unwrap().resumed_rollback, 1);
    for i in 0..2 {
        assert!(fx.branch_router.get_branch(&pin(i)).unwrap().is_none());
    }
    assert_eq!(
        fx.objects.head_object(ds, "photo").unwrap().version,
        version
    );
    verify(&fx, ds, tid, "before");
}

#[test]
fn sql_commit_before_stack_checkpoint_survives_promotion() -> Result<()> {
    use crate::replicated_pair::K4ReplicatedAgentPair;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut pair = K4ReplicatedAgentPair::start("stack-sql", 93)?;
    let clock = FakeClock::new(model::time::now_ms());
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
    let key = objects::encode_branch_object_key(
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
