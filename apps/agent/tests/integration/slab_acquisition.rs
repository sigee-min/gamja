use super::replicated_pair::K4ReplicatedAgentPair;
use contracts::{
    replication::AuthorityTerm,
    slab::{
        ContentId, SlabPort,
        acquisition::{Acquisition, AcquisitionState as State},
    },
    storage::{KvBatchOp as Op, encode_tkv1_ops},
};
use model::Result;

fn counts(pair: &K4ReplicatedAgentPair, id: ContentId, primary: u64, follower: u64) {
    for (node, want) in [(pair.primary(), primary), (pair.follower(), follower)] {
        assert_eq!(
            node.slab_fabric().cas_index().refcount_of(id).unwrap_or(0),
            want,
            "{}",
            node.node_id()
        );
    }
}

#[test]
fn replicated_slab_acquisition_crash_boundaries() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("slab-receipt", 83)?;
    let key = b"\x82rdb/slab-test";
    let raw = b"identical content before any KV publication";
    let cid = ContentId::from_bytes(raw);
    let operation = Acquisition::operation_id(2, [7; 28]);
    let pending = Acquisition::new(operation, 0, key, raw);
    let prepared = Acquisition {
        ordinal: 1,
        ..pending
    };
    let committed = Acquisition {
        ordinal: 2,
        ..pending
    };
    let first = pair.primary().slab_acquisition_runtime(pending)?;
    let old = first.quorum().unwrap().term();
    assert!(
        pair.follower()
            .slab_acquisition_runtime(pending)?
            .prepare_acquisition(old, pending)
            .is_err()
    );
    assert!(
        first
            .prepare_acquisition(AuthorityTerm(old.0 + 1), pending)
            .is_err()
    );
    let before = first.last_order();
    let seed = pair.primary().slab_fabric().put(raw)?;
    assert_eq!(first.last_order(), before);
    assert_eq!(first.prepare_acquisition(old, prepared)?, State::Prepared);
    let reject_other_lane = |pair: &K4ReplicatedAgentPair| -> Result<()> {
        let other = pair.primary().slab_acquisition_runtime(Acquisition {
            operation: Acquisition::operation_id(3, [7; 28]),
            ..prepared
        })?;
        let term = other.quorum().unwrap().term();
        let before = other.last_order();
        for id in [
            pending,
            prepared,
            Acquisition::new(prepared.operation, 1, b"different", b"different"),
        ] {
            assert!(matches!(
                other.prepare_acquisition(term, id),
                Err(model::Error::Conflict(_))
            ));
        }
        assert_eq!(other.last_order(), before);
        Ok(())
    };
    reject_other_lane(&pair)?;
    // Drop the acquisition replies before publishing anything. Two
    // concurrent deliveries must have the same one durable effect.
    std::thread::scope(|scope| {
        let a = scope.spawn(|| first.acquire_slab(old, pending, raw));
        let b = scope.spawn(|| first.acquire_slab(old, pending, raw));
        assert_eq!(a.join().unwrap().unwrap(), seed);
        assert_eq!(b.join().unwrap().unwrap(), seed);
    });
    assert!(
        first
            .acquire_slab(
                old,
                Acquisition::new(operation, 0, key, b"conflict"),
                b"conflict"
            )
            .is_err()
    );
    assert!(
        first
            .prepare_acquisition(old, Acquisition::new(operation, 0, b"wrong", raw))
            .is_err()
    );
    assert_eq!(first.acquire_slab(old, committed, raw)?, seed);
    let encoded = seed.encode()?;
    let publication = [Op::AssertAbsent(key), Op::Put(key, &encoded)];
    first.publish_acquisition(old, committed, &publication)?;
    assert!(
        first
            .publish_acquisition(old, pending, &publication)
            .is_err()
    );
    assert_eq!(
        first.acquisition_state(old, pending)?,
        Some(State::Acquired(seed))
    );
    drop(first);
    counts(&pair, cid, 3, 2);

    pair.restart(true)?;
    reject_other_lane(&pair)?;
    let promoted = pair.primary().slab_acquisition_runtime(pending)?;
    let term = promoted.quorum().unwrap().term();
    assert!(promoted.abandon_acquisition(old, pending).is_err());
    assert_eq!(
        promoted.acquisition_state(term, prepared)?,
        Some(State::Prepared)
    );
    assert_eq!(
        promoted.acquisition_state(term, pending)?,
        Some(State::Acquired(seed))
    );
    assert_eq!(promoted.acquire_slab(term, pending, raw)?, seed);
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&seed)?
            .as_ref(),
        raw
    );
    promoted.publish_acquisition(term, committed, &publication)?;
    assert!(promoted.abandon_acquisition(term, committed).is_err());
    counts(&pair, cid, 2, 3);
    promoted.abandon_acquisition(term, prepared)?;
    promoted.abandon_acquisition(term, pending)?;
    assert!(
        promoted
            .publish_acquisition(term, pending, &[Op::Put(key, &encoded)])
            .is_err()
    );
    assert!(promoted.acquire_slab(term, prepared, raw).is_err());
    drop(promoted);
    pair.restart(true)?;
    let runtime = pair.primary().slab_acquisition_runtime(pending)?;
    let term = runtime.quorum().unwrap().term();
    runtime.abandon_acquisition(term, pending)?;
    counts(&pair, cid, 2, 1);
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&seed)?
            .as_ref(),
        raw
    );
    let delete = encode_tkv1_ops([Op::AssertEq(key, &encoded), Op::Delete(key)], 128)?;
    assert!(runtime.commit_table_kv_batch_conditional(0, delete.into())?);
    runtime.read_fence()?;
    drop(runtime);
    for node in [pair.primary(), pair.follower()] {
        node.slab_fabric().release(&seed)?;
    }
    pair.primary().slab_fabric().release(&seed)?;
    counts(&pair, cid, 0, 0);
    pair.shutdown()
}

#[test]
fn fresh_data_is_durable_before_acquisition_and_lost_abort_reply() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("slab-new", 84)?;
    let raw = b"first physical stripe";
    let id = Acquisition::new(Acquisition::operation_id(0, [2; 28]), 0, b"owner", raw);
    let primary = pair.primary().slab_acquisition_runtime(id)?;
    let term = primary.quorum().unwrap().term();
    assert!(primary.abandon_acquisition(term, id).is_err());
    let ptr = primary.acquire_slab(term, id, raw)?;
    drop(primary);
    pair.restart(true)?;
    let promoted = pair.primary().slab_acquisition_runtime(id)?;
    let term = promoted.quorum().unwrap().term();
    assert_eq!(promoted.acquire_slab(term, id, raw)?, ptr);
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&ptr)?
            .as_ref(),
        raw
    );
    counts(&pair, id.content, 1, 1);
    promoted.abandon_acquisition(term, id)?;
    drop(promoted);
    pair.restart(true)?;
    let primary = pair.primary().slab_acquisition_runtime(id)?;
    primary.abandon_acquisition(primary.quorum().unwrap().term(), id)?;
    drop(primary);
    counts(&pair, id.content, 0, 0);
    pair.shutdown()
}

#[test]
fn process_loss_before_owner_receives_replies() -> Result<()> {
    const CHILD: &str = "SLAB_CRASH_TEST_ROOT";
    const LOST_REPLY: i32 = 73;
    let raw = b"one stripe, four independent references";
    let key = b"\x82rdb/crash";
    let id = |ordinal| Acquisition::new(Acquisition::operation_id(1, [9; 28]), ordinal, key, raw);
    if let Some(root) = std::env::var_os(CHILD) {
        let pair = K4ReplicatedAgentPair::start_in(root.as_ref(), "crash", 85, 1, false)?;
        let lane = pair.primary().slab_acquisition_runtime(id(0))?;
        let term = lane.quorum().unwrap().term();
        let ptr = lane.acquire_slab(term, id(0), raw)?;
        lane.publish_acquisition(term, id(0), &[Op::Put(key, &ptr.encode()?)])?;
        lane.acquire_slab(term, id(1), raw)?;
        lane.abandon_acquisition(term, id(1))?;
        lane.prepare_acquisition(term, id(2))?;
        lane.acquire_slab(term, id(3), raw)?;
        // No shutdown, destructors, or result handoff to the owner.
        std::process::exit(LOST_REPLY);
    }
    let root = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "slab_acquisition::process_loss_before_owner_receives_replies",
        ])
        .env(CHILD, root.path())
        .env("TMPDIR", root.path())
        .env("TMP", root.path())
        .env("TEMP", root.path())
        .status()?;
    assert_eq!(status.code(), Some(LOST_REPLY));
    let pair = K4ReplicatedAgentPair::start_in(root.path(), "crash", 85, 2, true)?;
    let lane = pair.primary().slab_acquisition_runtime(id(0))?;
    let term = lane.quorum().unwrap().term();
    let Some(State::Committed(ptr, _)) = lane.acquisition_state(term, id(0))? else {
        panic!("lost owner commit");
    };
    let bytes = ptr.encode()?;
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&ptr)?
            .as_ref(),
        raw
    );
    assert_eq!(
        lane.acquisition_state(term, id(1))?,
        Some(State::Abandoned(Some(ptr)))
    );
    assert_eq!(lane.acquisition_state(term, id(2))?, Some(State::Prepared));
    assert_eq!(
        lane.acquisition_state(term, id(3))?,
        Some(State::Acquired(ptr))
    );
    counts(&pair, ptr.content_id, 2, 2);
    lane.publish_acquisition(term, id(0), &[Op::Put(key, &bytes)])?;
    lane.abandon_acquisition(term, id(1))?;
    assert_eq!(lane.acquire_slab(term, id(2), raw)?, ptr);
    assert_eq!(lane.acquire_slab(term, id(3), raw)?, ptr);
    counts(&pair, ptr.content_id, 3, 3);
    for i in [2, 3] {
        lane.abandon_acquisition(term, id(i))?;
    }
    assert!(lane.commit_table_kv_batch_conditional(
        0,
        encode_tkv1_ops([Op::AssertEq(key, &bytes), Op::Delete(key)], 128)?.into()
    )?);
    lane.read_fence()?;
    drop(lane);
    for node in [pair.primary(), pair.follower()] {
        node.slab_fabric().release(&ptr)?;
    }
    counts(&pair, ptr.content_id, 0, 0);
    pair.shutdown()
}

use contracts::{
    slab::{ExtentPtr, acquisition::TableAcquisitions},
    storage::KvDurabilityPort,
    table::{
        AttributeValue, GetItemReq, Item, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort,
        platform_specs::function_aliases_spec,
    },
};
use std::sync::Arc;

struct LostReply {
    runtime: Arc<pool::approval::Runtime>,
    applied: bool,
}

impl KvDurabilityPort for LostReply {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.runtime.before_write(scope)
    }
    fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
        self.runtime.commit_kv_ops(scope, encoded)
    }
    fn table_acquisitions(self: Arc<Self>) -> Result<Option<Box<dyn TableAcquisitions>>> {
        let inner = self.runtime.clone().table_acquisitions()?.unwrap();
        Ok(Some(Box::new(LostPublication(inner, self.applied))))
    }
}

struct LostPublication(Box<dyn TableAcquisitions>, bool);
impl TableAcquisitions for LostPublication {
    fn put(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        self.0.put(raw)
    }
    fn pin(&mut self, ptr: ExtentPtr) -> Result<()> {
        self.0.pin(ptr)
    }
    fn references(&self) -> &[(Acquisition, ExtentPtr)] {
        self.0.references()
    }
    fn retire(&mut self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        self.0.retire(items)
    }
    fn retire_intent(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.0.retire_intent(key, value)
    }
    fn truncate(&mut self, n: usize) {
        self.0.truncate(n)
    }
    fn term(&self) -> AuthorityTerm {
        self.0.term()
    }
    fn mark_published(&mut self) {
        self.0.mark_published()
    }
    fn publish(
        &mut self,
        scope: u64,
        encoded: &[u8],
        deadline: Option<model::KvCommitDeadline>,
        releases: &[ExtentPtr],
        imports: &mut [Box<dyn TableAcquisitions>],
    ) -> Result<Option<u64>> {
        if self.1 {
            assert!(
                self.0
                    .publish(scope, encoded, deadline, releases, imports)?
                    .is_some()
            );
        }
        Err(model::Error::outcome_unknown(
            "lost table publication reply",
        ))
    }
}

#[test]
fn spilled_migration_lost_reply_across_promotion() -> Result<()> {
    for applied in [false, true] {
        let mut pair = K4ReplicatedAgentPair::start("lost-migration", 86)?;
        let router = pair.primary().table_router().unwrap();
        let mut spec = super::replicated_pair::k4_table_spec("migration_fixture".into());
        spec.lsis.clear();
        let id = router.create_table(&spec)?.id;
        router.delete_table(id)?;
        let target = function_aliases_spec();
        let mut source = target.clone();
        source.lsis.clear();
        let schema = source.to_table_schema(id, 1_700_000_000_002)?;
        let rt = router.engine_for_table(id)?;
        rt.engine().create_table(&schema)?;
        let schema = rt.engine().get_table_schema(id)?;
        let payload = serde_json::json!({
            "namespace": "acme",
            "function_name": "orders",
            "name": "live",
            "target": "3",
            "description": "d".repeat(6144),
            "revision_id": "rev",
        })
        .to_string();
        let item = Item::from([
            (
                "function_key".into(),
                AttributeValue::S("acme/orders".into()),
            ),
            ("alias_name".into(), AttributeValue::S("live".into())),
            ("record".into(), AttributeValue::S(payload.clone())),
            ("revision_id".into(), AttributeValue::S("rev".into())),
            ("row_etag".into(), AttributeValue::S("0".repeat(32))),
        ]);
        let cid = ContentId::from_bytes(&table::engine::codec::encode_item_bytes(&item)?);
        rt.engine().put_item(&PutItemReq {
            table_id: id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        rt.pool_runtime().read_fence()?;
        counts(&pair, cid, 1, 1);
        let engine = table::engine::TableEngine::with_bridge(
            rt.engine().store().clone(),
            Arc::new(LostReply {
                runtime: rt.pool_runtime().clone(),
                applied,
            }),
            rt.engine().slab_port().clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let before = rt.pool_runtime().last_order();
        let error = engine
            .ensure_platform_table_migrated(&schema, &target)
            .unwrap_err();
        assert!(
            matches!(error, model::Error::OutcomeUnknown(_)),
            "{error:?}"
        );
        rt.pool_runtime().read_fence()?;
        assert!(rt.pool_runtime().last_order() >= before + 2 + u64::from(applied));
        let prefix = table::keys::mig_prefix(id)?;
        assert_eq!(
            engine.store().scan_prefix(&prefix, None, 2)?.entries.len(),
            usize::from(applied)
        );
        drop((rt, engine, router));
        pair.restart(true)?;
        let rt = pair
            .primary()
            .table_router()
            .unwrap()
            .engine_for_table(id)?;
        rt.engine()
            .ensure_platform_table_migrated(&schema, &target)?;
        rt.pool_runtime().read_fence()?;
        counts(&pair, cid, 0, 0);
        let req = GetItemReq {
            table_id: id,
            key: TableKey {
                pk: KeyScalar::String("acme/orders".into()),
                sk: Some(KeyScalar::String("live".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        };
        let row = rt.engine().get_item(&req)?.item.unwrap();
        assert_eq!(row["record"], AttributeValue::S(payload));
        let migrated = ContentId::from_bytes(&table::engine::codec::encode_item_bytes(&row)?);
        counts(&pair, migrated, 1, 1);
        drop(rt);
        pair.restart(false)?;
        let rt = pair
            .primary()
            .table_router()
            .unwrap()
            .engine_for_table(id)?;
        assert_eq!(rt.engine().get_item(&req)?.item, Some(row));
        rt.engine().delete_table(id)?;
        rt.pool_runtime().read_fence()?;
        drop(rt);
        counts(&pair, migrated, 0, 0);
        for node in [pair.primary(), pair.follower()] {
            super::replicated_pair::assert_zero_residual_storage(
                node,
                &[&table::keys::table_prefix(id)?],
            )?;
        }
        pair.shutdown()?;
    }
    Ok(())
}

#[test]
fn imported_and_new_duplicate_pins_survive_lost_replies() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("lost-import", 87)?;
    let raw = b"one slab, independent imported and newly staged owners";
    let source = pair.primary().slab_fabric().put(raw)?;
    let mut pending = Vec::new();
    let mut committed = Vec::new();
    let mut keys = Vec::new();
    for shard in 0..4 {
        let route = Acquisition::new(
            Acquisition::operation_id(shard, [1; 28]),
            0,
            b"routing",
            raw,
        );
        let lane = pair.primary().slab_acquisition_runtime(route)?;
        let before = lane.last_order();
        let bridge = Arc::new(LostReply {
            runtime: lane.clone(),
            applied: shard % 2 == 0,
        });
        let mut tx = bridge.table_acquisitions()?.unwrap();
        tx.pin(source)?;
        assert_eq!(tx.put(raw)?, source);
        let ids = tx.references().to_vec();
        assert_ne!(ids[0].0.token(), ids[1].0.token());
        for &(id, ptr) in &ids {
            assert_eq!(
                lane.acquisition_state(tx.term(), id)?,
                Some(State::Acquired(ptr))
            );
        }
        assert!(lane.last_order() >= before + 4);
        let key = [
            b"\x82tbl/".as_slice(),
            &u64::from(shard + 1).to_be_bytes(),
            b"/mig/test",
        ]
        .concat();
        let second = [key.as_slice(), b"2"].concat();
        let encoded = source.encode()?;
        let batch = encode_tkv1_ops(
            [
                Op::AssertAbsent(&key),
                Op::Put(&key, &encoded),
                Op::Put(&second, &encoded),
            ],
            256,
        )?;
        assert!(matches!(
            tx.publish(1, &batch, None, &[], &mut []),
            Err(model::Error::OutcomeUnknown(_))
        ));
        lane.read_fence()?;
        if shard % 2 == 0 {
            committed.extend(ids);
        } else {
            pending.extend(ids);
        }
        keys.push((route, key, second));
    }
    pair.primary().slab_fabric().release(&source)?;
    counts(&pair, source.content_id, 8, 8);
    pair.restart(true)?;
    for (route, _, _) in &keys {
        let lane = pair.primary().slab_acquisition_runtime(*route)?;
        lane.before_write(1)?;
        lane.read_fence()?;
    }
    counts(&pair, source.content_id, 4, 4);
    for (id, ptr) in pending.into_iter().chain(committed) {
        let lane = pair.primary().slab_acquisition_runtime(id)?;
        let term = lane.quorum().unwrap().term();
        let state = lane.acquisition_state(term, id)?;
        if id.owner_shard() % 2 == 0 {
            assert!(matches!(state, Some(State::Committed(p, _)) if p == ptr));
        } else {
            assert_eq!(state, Some(State::Abandoned(Some(ptr))));
            lane.abandon_acquisition(term, id)?;
        }
    }
    for node in [pair.primary(), pair.follower()] {
        assert_eq!(
            node.slab_fabric()
                .get_extent_bypass_cache(&source)?
                .as_ref(),
            raw
        );
    }
    for (route, key, second) in &keys {
        let lane = pair.primary().slab_acquisition_runtime(*route)?;
        let encoded = source.encode()?;
        let batch = encode_tkv1_ops(
            [
                Op::AssertEq(key, &encoded),
                Op::Delete(key),
                Op::Delete(second),
            ],
            256,
        )?;
        let mut cleanup = lane.clone().table_acquisitions()?.unwrap();
        assert_eq!(
            cleanup
                .publish(1, &batch, None, &[source, source], &mut [])?
                .is_some(),
            route.owner_shard() % 2 == 0
        );
        lane.read_fence()?;
    }
    pair.restart(false)?;
    for node in [pair.primary(), pair.follower()] {
        let prefixes: Vec<_> = keys.iter().map(|(_, k, _)| k.as_slice()).collect();
        super::replicated_pair::assert_zero_residual_storage(node, &prefixes)?;
    }
    pair.shutdown()
}

#[test]
fn full_drop_intent_resumes_after_promotion_at_store_limit() -> Result<()> {
    use super::replicated_pair::{assert_zero_residual_storage, k4_table_spec};
    use contracts::slab::release_intent::{
        build_release_intent_entry, decode_release_intent_items,
    };

    let mut pair = K4ReplicatedAgentPair::start("full-drop", 88)?;
    for cfg in [&mut pair.primary_cfg, &mut pair.follower_cfg] {
        cfg.limits.max_write_operations = Some(128);
    }
    pair.restart(false)?;
    let router = pair.primary().table_router().unwrap();
    let schema = router.create_table(&k4_table_spec("full_drop".into()))?;
    let id = schema.id;
    let rt = router.engine_for_table(id)?;
    let ptr = pair
        .primary()
        .slab_fabric()
        .put(b"full manifest repeated extent")?;
    let pointers = [ptr; 128];
    // Keep one independent reference on each replica to detect a double release.
    pair.primary().slab_fabric().pin_batch(&pointers)?;
    pair.follower().slab_fabric().pin_batch(&[ptr; 129])?;
    counts(&pair, ptr.content_id, 129, 129);

    // Persist the armed checkpoint left after the last manifest page was removed.
    let marker =
        table::keys::global_meta_key(&[b"dropping/".as_slice(), &id.get().to_be_bytes()].concat())?;
    let (suffix, value) =
        build_release_intent_entry(b"table-drop", b"manifest", &pointers)?.unwrap();
    let mut key = table::keys::meta_key(id, b"drop_release/")?;
    key.extend_from_slice(&suffix);
    let batch = encode_tkv1_ops(
        [
            Op::Put(&marker, &schema.incarnation.to_be_bytes()),
            Op::Put(&key, &value),
        ],
        value.len(),
    )?;
    assert!(rt.pool_runtime().commit_kv_ops(id.get(), &batch)?);
    rt.pool_runtime().read_fence()?;
    // An interrupted release already consumed the first token on the old primary.
    let items = decode_release_intent_items(&suffix, &value)?;
    pair.primary()
        .slab_fabric()
        .release_idempotent_batch(&items[..1])?;
    drop((rt, router));
    pair.restart(true)?;
    counts(&pair, ptr.content_id, 129, 128);
    for node in [pair.primary(), pair.follower()] {
        let rt = node.table_router().unwrap().engine_for_table(id)?;
        let store = rt.engine().store();
        assert_eq!(store.limits().max_write_operations, 128);
        assert_eq!(
            store.snapshot()?.get(&key)?.as_deref(),
            Some(value.as_slice())
        );
    }
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?;
    rt.engine().delete_table(id)?;
    rt.pool_runtime().read_fence()?;
    drop(rt);
    counts(&pair, ptr.content_id, 1, 1);
    for node in [pair.primary(), pair.follower()] {
        node.slab_fabric().release(&ptr)?;
        assert_zero_residual_storage(
            node,
            &[
                &table::keys::table_prefix(id)?,
                &marker,
                b"\x80repl/slab/table-release/v1/",
            ],
        )?;
    }
    counts(&pair, ptr.content_id, 0, 0);
    pair.shutdown()
}
