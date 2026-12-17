use super::*;
use crate::catalog::{BranchObjectRouter, stack_branch::tests::K4Fixture};
use crate::runtime::microstore_routing::MicroStoreObjectRouter;
use contracts::{
    branch_merge::{MergeCtx, ObjectMerge},
    puts::VerifiedBufferedPut,
};
use model::{ObjectCondition, PutOutcome};
use std::cell::Cell;

fn create(shard: &MicroStoreShard, name: &str, parent: Option<BranchId>) -> Result<BranchId> {
    let branch_id = BranchId::parse(name)?;
    shard.branch_store().create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: parent,
        scope: BranchScope::Bucket("bucket".into()),
        as_of: None,
        owner: None,
    })?;
    Ok(branch_id)
}

thread_local! {
    pub(in crate::catalog) static DECODE: Cell<usize> = const { Cell::new(0) };
    pub(in crate::catalog) static BACKEND: Cell<usize> = const { Cell::new(0) };
    static READS: Cell<usize> = const { Cell::new(0) };
    static FAIL: Cell<bool> = const { Cell::new(false) };
    static DATABASE: Cell<bool> = const { Cell::new(false) };
}

#[must_use]
struct LookupGuard;

impl LookupGuard {
    fn database(enabled: bool) -> Self {
        DATABASE.set(enabled);
        Self
    }

    fn failing() -> Self {
        FAIL.set(true);
        Self
    }
}

impl Drop for LookupGuard {
    fn drop(&mut self) {
        FAIL.set(false);
        DATABASE.set(false);
    }
}

// Pool creation rejects database scopes. Inject the owner response at the
// metadata boundary without manufacturing a persistent database catalog.
pub(super) fn observe_lookup(result: Result<BranchRef>) -> Result<BranchRef> {
    READS.set(READS.get() + 1);
    if FAIL.get() {
        return Err(Error::Unauthorized);
    }
    let mut branch = result?;
    if DATABASE.get() {
        branch.scope = BranchScope::Database("db".into());
    }
    Ok(branch)
}

fn diff(source: &str, target: &str) -> Result<DiffBranchReq> {
    Ok(DiffBranchReq {
        source_branch: BranchId::parse(source)?,
        target_branch: BranchId::parse(target)?,
        cursor: None,
        limit: None,
    })
}

fn merge(source: &str, target: &str) -> Result<MergeBranchReq> {
    Ok(MergeBranchReq {
        source_branch: BranchId::parse(source)?,
        target_branch: BranchId::parse(target)?,
        merge_id: Some("cross-shard".into()),
        strategy: Default::default(),
    })
}

#[test]
fn destination_matrix() -> Result<()> {
    let fx = K4Fixture::open_new(1000);
    let r = &fx.branch_router;
    let shards = r.router.shards();
    create(&shards[1], "a", None)?;
    create(&shards[3], "b", None)?;
    for (source, target, db, expected, cold, warm) in [
        (
            "main",
            "main",
            false,
            Some(r.router.primary_shard().shard_id),
            0,
            0,
        ),
        ("main", "a", false, Some(shards[1].shard_id), 2, 1),
        ("a", "main", false, Some(shards[1].shard_id), 2, 1),
        ("a", "a", false, Some(shards[1].shard_id), 2, 1),
        ("b", "a", false, Some(shards[3].shard_id), 4, 1),
        ("a", "missing", false, Some(shards[1].shard_id), 2, 1),
        ("main", "b", true, Some(shards[3].shard_id), 4, 1),
        ("b", "a", true, None, 4, 1),
    ] {
        let _lookup = LookupGuard::database(db);
        r.branch_shards.remove("a");
        r.branch_shards.remove("b");
        for count in [cold, warm] {
            READS.set(0);
            let actual = match r.destination(Operation::Diff(&diff(source, target)?))? {
                Destination::Database => None,
                Destination::Shard(shard) => Some(shard.shard_id),
            };
            assert_eq!(
                (actual, READS.get()),
                (expected, count),
                "{source}->{target}"
            );
        }
    }
    let del = DeleteBranchReq {
        branch_id: BranchId::parse("b")?,
    };
    let database = LookupGuard::database(true);
    for result in [
        r.diff_branches(&diff("b", "main")?).map(drop),
        r.merge_branch(&merge("b", "main")?).map(drop),
        r.delete_branch(&del),
    ] {
        assert!(matches!(result, Err(Error::Conflict(msg)) if &*msg == "RDB engine unavailable"));
    }
    drop(database);
    for (source, target) in [("missing", "a"), ("main", "missing")] {
        READS.set(0);
        assert!(matches!(
            r.diff_branches(&diff(source, target)?),
            Err(Error::NotFound)
        ));
        assert_eq!(READS.get(), 4);
    }
    let absent = BranchId::parse("missing")?;
    assert!(r.get_branch(&absent)?.is_none());
    READS.set(0);
    assert!(matches!(
        r.merge_branch(&merge("missing", "main")?),
        Err(Error::NotFound)
    ));
    assert_eq!(READS.replace(0), 4);
    assert!(matches!(
        r.delete_branch(&DeleteBranchReq { branch_id: absent }),
        Err(Error::NotFound)
    ));
    assert_eq!(READS.get(), 4);
    r.branch_shards.insert("b".into(), shards[0].shard_id);
    READS.set(0);
    assert_eq!(
        r.shard_for_branch(&del.branch_id)?.shard_id,
        shards[3].shard_id
    );
    assert_eq!(READS.get(), 4);
    Ok(())
}

#[test]
fn validation_precedes_lookup_and_errors_stop_search() -> Result<()> {
    let fx = K4Fixture::open_new(1000);
    let r = &fx.branch_router;
    let id = create(&r.router.shards()[2], "source", None)?;
    READS.set(0);
    let failure = LookupGuard::failing();
    for (source, target, reason) in [
        ("main", "main", "source_branch"),
        ("main", "other", "source_branch"),
        ("source", "other", "typed branch merge"),
        ("source", "main", "merge_id"),
    ] {
        let mut req = merge(source, target)?;
        req.merge_id = Some("!".into());
        assert!(
            matches!(r.merge_branch(&req), Err(Error::InvalidArgument(msg)) if msg.starts_with(reason))
        );
    }
    assert!(matches!(
        r.delete_branch(&DeleteBranchReq {
            branch_id: BranchId::main()
        }),
        Err(Error::InvalidArgument(_))
    ));
    for limit in [0, contracts::branch::MAX_BRANCH_DIFF_LIMIT + 1] {
        let mut req = diff("source", "main")?;
        req.limit = Some(limit);
        assert!(
            matches!(r.diff_branches(&req), Err(Error::InvalidArgument(msg)) if msg.starts_with("diff limit"))
        );
        req.cursor = Some(String::new());
        assert!(
            matches!(r.diff_branches(&req), Err(Error::InvalidArgument(msg)) if msg.starts_with("diff cursor"))
        );
    }
    assert_eq!(READS.get(), 0);
    drop(failure);
    for warm in [false, true] {
        if warm {
            r.shard_for_branch(&id)?;
        }
        let _failure = LookupGuard::failing();
        READS.set(0);
        assert!(matches!(
            r.diff_branches(&diff("source", "main")?),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            r.diff_branches(&diff("main", "source")?),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            r.merge_branch(&merge("source", "main")?),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            r.delete_branch(&DeleteBranchReq {
                branch_id: id.clone()
            }),
            Err(Error::Unauthorized)
        ));
        assert_eq!(READS.get(), 4);
        assert_eq!(r.branch_shards.get("source").is_some(), warm);
    }
    // The same thread must see the real branch after fault injection.
    let (_, branch) = r.locate(&id)?.ok_or(Error::NotFound)?;
    assert_eq!(branch.scope, BranchScope::Bucket("bucket".into()));
    Ok(())
}

#[test]
fn merge_identity_and_delete_cache() -> Result<()> {
    let fx = K4Fixture::open_new(1000);
    let r = &fx.branch_router;
    let shards = r.router.shards();
    create(&shards[1], "first", None)?;
    create(&shards[2], "second", None)?;
    READS.set(0);
    r.merge_branch(&merge("first", "main")?)?;
    assert_eq!(READS.replace(0), 2);
    assert!(
        matches!(r.merge_branch(&merge("second", "main")?), Err(Error::Conflict(msg)) if &*msg == "merge_id is already bound on another shard")
    );
    assert_eq!(READS.get(), 3);
    assert!(!shards[2].branch_store().has_merge_id("cross-shard")?);
    let parent = create(&shards[3], "parent", None)?;
    let child = create(&shards[3], "child", Some(parent.clone()))?;
    let req = DeleteBranchReq { branch_id: parent };
    assert!(matches!(r.delete_branch(&req), Err(Error::Conflict(_))));
    assert_eq!(r.branch_shards.get("parent"), Some(shards[3].shard_id));
    r.delete_branch(&DeleteBranchReq { branch_id: child })?;
    READS.set(0);
    r.delete_branch(&req)?;
    assert_eq!(READS.get(), 1);
    for name in ["parent", "child"] {
        assert_eq!(r.branch_shards.get(name), None);
        assert!(r.get_branch(&BranchId::parse(name)?)?.is_none());
    }
    Ok(())
}

struct Counted(MicroStoreObjectRouter);

thread_local! {
    static CALLS: Cell<Vec<&'static str>> = const { Cell::new(Vec::new()) };
}

fn count(method: &'static str) -> Result<()> {
    let mut calls = CALLS.take();
    calls.push(method);
    CALLS.set(calls);
    Ok(())
}

impl ObjectService for Counted {
    contracts::delegate_object_service!(self => guard count("stream") => self.0; put_object);
    contracts::delegate_object_service!(self => guard count("bytes") => self.0; put_object_bytes);
    contracts::delegate_object_service!(self => guard count("verified") => self.0; put_verified_buffered);
    contracts::delegate_object_service!(self => guard count("head") => self.0; head_object);
    contracts::delegate_object_service!(self => guard count("range") => self.0; get_range);
    contracts::delegate_object_service!(self => guard count("delete") => self.0; delete_object);
    contracts::delegate_object_service!(self => self.0; list_objects, rename_object);

    fn open_read(&self, _: DatasetId, _: &str) -> Option<Result<contracts::shard::ReadReply>> {
        count("read").unwrap();
        None
    }

    fn merge_object(&self, req: ObjectMerge<'_>) -> Result<()> {
        assert_eq!(req.key, "plain");
        assert_eq!(req.metadata, b"meta");
        assert_eq!(req.condition, ObjectCondition::Missing);
        count("merge")
    }
}

fn check_calls(branch: usize, inner: &[&str]) {
    assert_eq!(DECODE.replace(0), 1);
    assert_eq!(BACKEND.replace(0), branch);
    assert_eq!(CALLS.take(), inner);
}

fn write(
    objects: &dyn ObjectService,
    ds: DatasetId,
    key: &str,
    method: &str,
    condition: ObjectCondition,
) -> Result<PutOutcome> {
    let body = b"data";
    match method {
        "stream" => objects.put_object(ds, key, &mut &body[..], condition, b"meta"),
        "bytes" => objects.put_object_bytes(ds, key, body, condition, b"meta"),
        "verified" => objects.put_verified_buffered(
            ds,
            key,
            VerifiedBufferedPut::new(body.to_vec(), body.len(), Box::new(()))?,
            condition,
            b"meta",
        ),
        _ => unreachable!(),
    }
}

const QUALIFIED: &str = "\x1ebr\x1efeature\x1e\x1ekey";
const MALFORMED: &str = "\x1ebr\x1efeature\x1e!\x1ekey";

fn feature_objects(r: &MicroStoreBranchRouter) -> Result<(BranchObjectRouter, DatasetId)> {
    let objects = BranchObjectRouter::with_microstore(
        Arc::new(Counted(MicroStoreObjectRouter::new(r.router.clone()))),
        r.router.clone(),
    );
    let ds = DatasetId(124);
    objects.put_object_bytes(ds, "seed", b"data", ObjectCondition::Any, b"")?;
    check_calls(0, &["bytes"]);
    create(
        r.router.shard_for_dataset_healthy(ds)?.as_ref(),
        "feature",
        None,
    )?;
    Ok((objects, ds))
}

#[test]
fn object_dispatch_preserves_conditions_metadata_and_keys() -> Result<()> {
    let fx = K4Fixture::open_new(1000);
    let r = &fx.branch_router;
    let (objects, ds) = feature_objects(r)?;
    let selector = BranchSelector {
        branch_name: Some("feature".into()),
        as_of_ms: None,
    };
    assert_eq!(
        selector.encode_envelope("key")?.as_bytes(),
        QUALIFIED.as_bytes()
    );
    assert_eq!(
        BranchSelector::decode_envelope(QUALIFIED)?,
        Some((selector, "key"))
    );
    for (key, branch) in [("plain", 0), (QUALIFIED, 1)] {
        for (i, method) in ["stream", "bytes", "verified"].into_iter().enumerate() {
            let outcome = write(&objects, ds, key, method, ObjectCondition::Any)?;
            assert_eq!(outcome.info().key, key);
            assert_eq!(outcome.info().application_metadata, b"meta");
            if branch == 0 {
                check_calls(0, &[method]);
            } else if i == 0 {
                check_calls(1, &["head"]);
            } else {
                check_calls(1, &[]);
            }
            assert!(write(&objects, ds, key, method, ObjectCondition::Missing).is_err());
            if branch == 0 {
                check_calls(0, &[method]);
            } else {
                check_calls(1, &[]);
            }
        }
        let info = objects.head_object(ds, key)?;
        assert_eq!(info.key, key);
        assert_eq!(info.application_metadata, b"meta");
        check_calls(branch, if branch == 0 { &["head"] } else { &[] });
        let reply = objects.open_read(ds, key).transpose()?;
        if branch == 0 {
            assert!(reply.is_none());
            check_calls(0, &["read"]);
        } else {
            assert_eq!(reply.unwrap().object.key, key);
            check_calls(1, &[]);
        }
        let mut out = Vec::new();
        objects.get_range(&info, 1, 2, &mut out)?;
        assert_eq!(out, b"at");
        check_calls(branch, &["range"]);
        assert!(
            objects
                .delete_object(ds, key, ObjectCondition::Missing)
                .is_err()
        );
        check_calls(branch, if branch == 0 { &["delete"] } else { &[] });
        objects.delete_object(ds, key, ObjectCondition::Any)?;
        check_calls(branch, if branch == 0 { &["delete"] } else { &[] });
        assert!(matches!(objects.head_object(ds, key), Err(Error::NotFound)));
        check_calls(branch, if branch == 0 { &["head"] } else { &[] });
    }
    Ok(())
}

#[test]
fn diff_page_limits_reach_the_shard() -> Result<()> {
    let fx = K4Fixture::open_new(1000);
    let r = &fx.branch_router;
    let (objects, ds) = feature_objects(r)?;
    let selector = BranchSelector {
        branch_name: Some("feature".into()),
        as_of_ms: None,
    };
    for key in ["a", "b"] {
        write(
            &objects,
            ds,
            &selector.encode_envelope(key)?,
            "bytes",
            ObjectCondition::Any,
        )?;
    }
    let mut req = diff("feature", "main")?;
    req.limit = Some(1);
    let page = r.diff_branches(&req)?;
    assert_eq!(page.entries.len(), 1);
    assert!(page.next_cursor.is_some());
    req.cursor = page.next_cursor;
    req.limit = Some(contracts::branch::MAX_BRANCH_DIFF_LIMIT);
    READS.set(0);
    let last = r.diff_branches(&req)?;
    assert_eq!(READS.get(), 1);
    assert_eq!(last.entries.len(), 1);
    assert_ne!(page.entries, last.entries);
    assert!(last.next_cursor.is_none());
    Ok(())
}

#[test]
fn malformed_keys_never_reach_a_backend_and_merge_requires_main() -> Result<()> {
    let fx = K4Fixture::open_new(1000);
    let router = &fx.branch_router.router;
    let objects = BranchObjectRouter::with_microstore(
        Arc::new(Counted(MicroStoreObjectRouter::new(router.clone()))),
        router.clone(),
    );
    let ds = DatasetId(124);
    let mut info = write(&objects, ds, "plain", "bytes", ObjectCondition::Any)?.into_info();
    check_calls(0, &["bytes"]);
    let ctx = MergeCtx {
        merge_id: "m".into(),
        source_branch: BranchId::parse("feature")?,
        target_branch: BranchId::main(),
        strategy: Default::default(),
        now_ms: 1,
        cursor: Vec::new(),
    };
    let merge = |key| {
        objects.merge_object(ObjectMerge {
            dataset: ds,
            key,
            condition: ObjectCondition::Missing,
            receipt: None,
            metadata: b"meta",
            ctx: &ctx,
        })
    };
    merge("plain")?;
    check_calls(0, &["merge"]);
    assert!(
        matches!(merge(QUALIFIED), Err(Error::InvalidArgument(msg)) if &*msg == "merge target must be main")
    );
    check_calls(0, &[]);
    for key in [MALFORMED, "\x1ebr\x1ebroken"] {
        info.key = key.into();
        assert!(matches!(
            objects.open_read(ds, key),
            Some(Err(Error::InvalidArgument(_)))
        ));
        check_calls(0, &[]);
        assert!(matches!(
            objects.head_object(ds, key),
            Err(Error::InvalidArgument(_))
        ));
        check_calls(0, &[]);
        assert!(matches!(
            objects.get_range(&info, 0, 1, &mut Vec::new()),
            Err(Error::InvalidArgument(_))
        ));
        check_calls(0, &[]);
        for method in ["stream", "bytes", "verified"] {
            assert!(matches!(
                write(&objects, ds, key, method, ObjectCondition::Any),
                Err(Error::InvalidArgument(_))
            ));
            check_calls(0, &[]);
        }
        assert!(matches!(merge(key), Err(Error::InvalidArgument(_))));
        check_calls(0, &[]);
        assert!(matches!(
            objects.delete_object(ds, key, ObjectCondition::Any),
            Err(Error::InvalidArgument(_))
        ));
        check_calls(0, &[]);
    }
    Ok(())
}

#[test]
fn non_branchable_table_rejects_fork_creation_and_preserves_kv_branching() -> Result<()> {
    use contracts::table::{
        AttributeValue, EnsurePlatformTablesRequest, GetItemReq, Item, KeyScalar,
        PlatformTableEnsurePort, PutItemReq, ReturnValues, TableBranchContext, TableKey, TablePort,
        platform_specs::{
            KVSTORE_DATA_TABLE, STACK_REGISTRY_TABLE, autopilot_leases_spec, branch_stacks_spec,
            kvstore_data_spec, stack_registry_spec, tx_decisions_spec,
        },
    };
    use std::collections::BTreeMap;

    let fx = K4Fixture::open_new(1_000);
    let tables = fx.tables();

    // Even before `ensure_platform_tables` runs, pre-creating a fork on a non-branchable
    // platform table target must be rejected before publication.
    let pre_req = CreateBranchReq {
        branch_id: BranchId::parse("pre-stack-fork")?,
        parent_branch: None,
        scope: BranchScope::Table(STACK_REGISTRY_TABLE.into()),
        as_of: None,
        owner: None,
    };
    assert!(matches!(
        fx.branch_router.create_branch(&pre_req),
        Err(Error::InvalidArgument(_))
    ));
    assert!(fx.branch_router.get_branch(&pre_req.branch_id)?.is_none());

    let ensured = tables.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![
            stack_registry_spec(),
            tx_decisions_spec(),
            autopilot_leases_spec(),
            branch_stacks_spec(),
            kvstore_data_spec(),
        ],
    })?;

    for (idx, entry) in ensured.tables[..4].iter().enumerate() {
        let by_name = CreateBranchReq {
            branch_id: BranchId::parse(format!("deny-name-{idx}"))?,
            parent_branch: None,
            scope: BranchScope::Table(entry.name.clone()),
            as_of: None,
            owner: None,
        };
        assert!(
            matches!(
                fx.branch_router.create_branch(&by_name),
                Err(Error::InvalidArgument(_))
            ),
            "branch_router must reject fork for non-branchable table {}",
            entry.name
        );
        assert!(
            matches!(
                fx.branch_router
                    .create_generation_branch(&by_name, entry.table_id),
                Err(Error::InvalidArgument(_))
            ),
            "create_generation_branch must reject non-branchable table {}",
            entry.name
        );

        let by_id = CreateBranchReq {
            branch_id: BranchId::parse(format!("deny-id-{idx}"))?,
            parent_branch: None,
            scope: BranchScope::Table(entry.table_id.get().to_string()),
            as_of: None,
            owner: None,
        };
        assert!(
            matches!(
                fx.branch_router.create_branch(&by_id),
                Err(Error::InvalidArgument(_))
            ),
            "branch_router must reject numeric-id fork for non-branchable table {}",
            entry.name
        );

        let shard = fx
            .branch_router
            .router
            .shard_for_key_healthy(&entry.table_id.0.to_be_bytes())?;
        assert!(
            matches!(
                shard.branch_store().create_branch(&by_name),
                Err(Error::InvalidArgument(_))
            ),
            "BranchStore must reject direct fork for non-branchable table {}",
            entry.name
        );
        assert!(
            matches!(
                shard.branch_store().create_branch(&by_id),
                Err(Error::InvalidArgument(_))
            ),
            "BranchStore must reject direct numeric-id fork for non-branchable table {}",
            entry.name
        );

        let stack_id = format!("stk-deny-{idx}");
        shard.branch_store().anchor_snapshot_cut(
            &stack_id,
            contracts::branch::AsOfPoint::Latest,
            Some(1_000),
            1,
        )?;
        let member_req = CreateBranchReq {
            branch_id: BranchId::parse(format!("stk/{stack_id}/t/0"))?,
            parent_branch: None,
            scope: BranchScope::Table(entry.name.clone()),
            as_of: None,
            owner: None,
        };
        assert!(
            matches!(
                shard
                    .branch_store()
                    .fenced_create_branch(&member_req, &stack_id, 1),
                Err(Error::InvalidArgument(_))
            ),
            "fenced_create_branch must reject non-branchable table {}",
            entry.name
        );
        shard.branch_store().release_snapshot_anchor(&stack_id, 1)?;
        assert!(fx.branch_router.get_branch(&by_name.branch_id)?.is_none());
        assert!(fx.branch_router.get_branch(&by_id.branch_id)?.is_none());
    }

    // KVSTORE_DATA_TABLE stays branchable and preserves historical reads after main writes.
    let kv_tid = ensured.tables[4].table_id;
    let mut kv_v1 = Item::new();
    kv_v1.insert("pk".into(), AttributeValue::S("d:acct:c1:0:6b31".into()));
    kv_v1.insert("sk".into(), AttributeValue::S("R".into()));
    kv_v1.insert("t".into(), AttributeValue::S("S".into()));
    kv_v1.insert("v".into(), AttributeValue::N("1".into()));
    kv_v1.insert(
        "inc".into(),
        AttributeValue::S("00000000000000000000000000000001".into()),
    );
    kv_v1.insert("val".into(), AttributeValue::S("kv-orig".into()));
    tables.put_item(&PutItemReq {
        table_id: kv_tid,
        item: kv_v1,
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let kv_branch_id = BranchId::parse("kv-fork-1")?;
    let kv_branch = fx.branch_router.create_branch(&CreateBranchReq {
        branch_id: kv_branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Table(KVSTORE_DATA_TABLE.into()),
        as_of: None,
        owner: None,
    })?;
    assert_eq!(
        kv_branch.scope,
        BranchScope::Table(KVSTORE_DATA_TABLE.into())
    );

    let mut kv_v2 = Item::new();
    kv_v2.insert("pk".into(), AttributeValue::S("d:acct:c1:0:6b31".into()));
    kv_v2.insert("sk".into(), AttributeValue::S("R".into()));
    kv_v2.insert("t".into(), AttributeValue::S("S".into()));
    kv_v2.insert("v".into(), AttributeValue::N("2".into()));
    kv_v2.insert(
        "inc".into(),
        AttributeValue::S("00000000000000000000000000000001".into()),
    );
    kv_v2.insert("val".into(), AttributeValue::S("kv-updated".into()));
    tables.put_item(&PutItemReq {
        table_id: kv_tid,
        item: kv_v2,
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let kv_rt = tables.engine_for_table(kv_tid)?;
    let branch_item = kv_rt
        .get_item_branch(
            &GetItemReq {
                table_id: kv_tid,
                key: TableKey {
                    pk: KeyScalar::String("d:acct:c1:0:6b31".into()),
                    sk: Some(KeyScalar::String("R".into())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&TableBranchContext {
                branch_name: Some(kv_branch_id.as_str().to_owned()),
                as_of_ms: None,
            }),
        )?
        .item
        .expect("KV branch row must exist");
    assert_eq!(
        branch_item.get("val"),
        Some(&AttributeValue::S("kv-orig".into()))
    );
    Ok(())
}

#[test]
fn concurrent_fork_and_main_writes_preserve_immutable_fork_history() -> Result<()> {
    use contracts::table::{
        AttributeType, AttributeValue, GetItemReq, Item, KeyAttribute, KeyScalar, KeySchema,
        ProvisionedThroughput, TableBranchContext, TableKey, TableOwnership, TablePort, TableSpec,
        TransactWriteAction, TransactWriteReq,
    };
    use std::collections::BTreeMap;
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, Ordering},
    };

    let fx = K4Fixture::open_new(1_000);
    let tables = fx.tables();
    let tid = tables
        .create_table(&TableSpec {
            name: "orders".into(),
            ownership: TableOwnership::User,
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
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_000,
            incarnation: 1,
            stream_specification: None,
        })?
        .id;
    let rt = tables.engine_for_table(tid)?;

    let make_tx = |val: &str| {
        let mut a = Item::new();
        a.insert("pk".into(), AttributeValue::S("k1".into()));
        a.insert("v".into(), AttributeValue::S(val.into()));
        let mut b = Item::new();
        b.insert("pk".into(), AttributeValue::S("k2".into()));
        b.insert("v".into(), AttributeValue::S(val.into()));
        TransactWriteReq::untokenized(vec![
            TransactWriteAction::Put {
                table_id: tid,
                item: a,
                condition: None,
            },
            TransactWriteAction::Put {
                table_id: tid,
                item: b,
                condition: None,
            },
        ])
    };
    let read_pair = |branch: Option<&str>| -> Result<(String, String)> {
        let ctx = branch.map(|name| TableBranchContext {
            branch_name: Some(name.to_owned()),
            as_of_ms: None,
        });
        let read_one = |pk: &str| -> Result<String> {
            let item = rt
                .get_item_branch(
                    &GetItemReq {
                        table_id: tid,
                        key: TableKey {
                            pk: KeyScalar::String(pk.into()),
                            sk: None,
                        },
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                    },
                    ctx.as_ref(),
                )?
                .item
                .expect("row must exist");
            match item.get("v") {
                Some(AttributeValue::S(s)) => Ok(s.clone()),
                other => panic!("unexpected value {other:?}"),
            }
        };
        Ok((read_one("k1")?, read_one("k2")?))
    };

    tables.transact_write(&make_tx("v0"))?;

    let start = Barrier::new(2);
    let done = AtomicBool::new(false);
    let forks = std::thread::scope(|scope| -> Result<Vec<(String, (String, String))>> {
        let writer = scope.spawn(|| -> Result<()> {
            start.wait();
            for step in 1..=64u32 {
                tables.transact_write(&make_tx(&format!("v{step}")))?;
                if done.load(Ordering::Acquire) && step >= 16 {
                    break;
                }
            }
            Ok(())
        });

        let mut observed = Vec::new();
        start.wait();
        for idx in 0..16u32 {
            let bid = format!("race-fork-{idx}");
            fx.branch_router.create_branch(&CreateBranchReq {
                branch_id: BranchId::parse(&bid)?,
                parent_branch: None,
                scope: BranchScope::Table("orders".into()),
                as_of: None,
                owner: None,
            })?;
            let pair = read_pair(Some(&bid))?;
            assert_eq!(pair.0, pair.1, "fork {bid} must observe atomic pair at cut");
            observed.push((bid, pair));
        }
        done.store(true, Ordering::Release);
        writer.join().expect("writer panicked")?;
        Ok(observed)
    })?;

    // Write one final value after all forks are created; every fork must remain immutable.
    tables.transact_write(&make_tx("final"))?;
    assert_eq!(read_pair(None)?, ("final".into(), "final".into()));
    for (bid, expected) in forks {
        assert_ne!(expected.0, "final");
        let after = read_pair(Some(&bid))?;
        assert_eq!(
            after, expected,
            "fork {bid} changed after subsequent main writes (missing history entry)"
        );
    }
    Ok(())
}
