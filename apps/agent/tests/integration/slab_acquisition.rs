use super::replicated_pair::K4ReplicatedAgentPair;
use contracts::{
    replication::AuthorityTerm,
    slab::{
        ContentId, SlabPort,
        acquisition::{
            AcquiredExtent, Acquisition, AcquisitionPort, AcquisitionRelease,
            AcquisitionState as State, PinSettlement,
        },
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
    assert_eq!(
        runtime.acquisition_state(term, prepared)?,
        Some(State::Abandoned(None))
    );
    for node in [pair.primary(), pair.follower()] {
        assert_eq!(
            node.slab_fabric().release_acquisition(AcquisitionRelease {
                extent: AcquiredExtent {
                    id: prepared,
                    ptr: seed
                },
                item: [16; 32]
            })?,
            PinSettlement::ProvenAbsent
        );
        assert!(
            node.slab_fabric()
                .apply_acquisition(prepared.token(), seed)
                .is_err()
        );
    }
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
fn toast_occurrences_move_to_history_and_retire_after_promotion() -> Result<()> {
    use contracts::rdb::{RdbColumnType, RdbValue};
    use rdb::{
        mvcc::{BeginTxParams, TxManager},
        storage::{
            branch_io,
            keys::{encode_order_key, table_row_key},
            tuple,
        },
        vector_idx::VectorIndexRegistry,
    };
    let mut pair = K4ReplicatedAgentPair::start("toast-history", 90)?;
    let key = table_row_key(9, 5, &encode_order_key(&[RdbValue::Text("k".into())]));
    let raw = vec![23; 8192];
    let cid = ContentId::from_bytes(&raw);
    let route = Acquisition::new(Acquisition::operation_id(2, [3; 28]), 0, &key, &raw);
    let types = [RdbColumnType::Bytea, RdbColumnType::Bytea];
    let values = [RdbValue::Bytea(raw.clone()), RdbValue::Bytea(raw.clone())];
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let store = lane.pool().raw_store();
    let slab = pair.primary().slab_fabric();
    let tx = TxManager::new();
    let begin = || {
        tx.begin(BeginTxParams {
            database: "db".into(),
            branch: None,
            isolation: Default::default(),
            read_only: false,
            store: store.clone(),
            slab: slab.clone(),
            durability: lane.clone(),
        })
        .unwrap()
    };
    // Without an outbox this is a synchronous storage commit. Drive it on
    // the blocking worker, outside the Tokio reactor used by the agents.
    let commit = |id| {
        let registry = VectorIndexRegistry::new();
        let mut fut = std::pin::pin!(tx.commit(id, slab.as_ref(), None, &registry));
        let std::task::Poll::Ready(result) = fut
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        else {
            panic!("unexpected outbox work")
        };
        result.unwrap()
    };
    // A pre-ledger tuple stays readable but cannot authorize deletion.
    let legacy_key = table_row_key(9, 5, &encode_order_key(&[RdbValue::Text("legacy".into())]));
    let legacy = tuple::encode_tuple(1, &types, &values, slab.as_ref())?;
    assert!(tuple::collect_toast_acquisitions(&legacy.bytes).is_err());
    lane.commit_table_kv_batch(
        0,
        encode_tkv1_ops([Op::Put(&legacy_key, &legacy.bytes)], 256)?.into(),
    )?;
    let err = tx
        .commit_ddl_mutations(
            &store,
            lane.as_ref(),
            None,
            None,
            &[branch_io::LogicalMutation::Delete(legacy_key.clone())],
        )
        .unwrap_err();
    assert!(format!("{err:?}").contains("legacy TOAST"), "{err:?}");
    assert_eq!(
        store.snapshot()?.get(&legacy_key)?.unwrap().as_ref(),
        legacy.bytes.as_slice()
    );
    counts(&pair, cid, 2, 0);
    // The fixture still owns the allocation evidence.
    lane.commit_table_kv_batch(0, encode_tkv1_ops([Op::Delete(&legacy_key)], 256)?.into())?;
    slab.release_batch(&legacy.allocated_toast_ptrs)?;
    let id = begin();
    tx.stage_row(id, key.clone(), None, 1, &types, &values)
        .unwrap();
    tx.with_tx_mut(id, |tx| {
        tx.create_savepoint("first");
        Ok(())
    })
    .unwrap();
    tx.stage_row(id, key.clone(), None, 1, &types, &values)
        .unwrap();
    tx.rollback_to_savepoint(id, "first").unwrap();
    let seq = commit(id);
    lane.read_fence()?;
    counts(&pair, cid, 2, 2);
    let row = store.snapshot()?.get(&key)?.unwrap();
    let refs = tuple::collect_toast_acquisitions(&row)?;
    assert_eq!(refs.len(), 2);
    assert_ne!(refs[0].id.token(), refs[1].id.token());
    assert_eq!(refs[0].ptr, refs[1].ptr);
    let copy_key = table_row_key(9, 5, &encode_order_key(&[RdbValue::Text("copy".into())]));
    let id = begin();
    tx.stage_row_copy(id, copy_key.clone(), &row).unwrap();
    commit(id);
    lane.read_fence()?;
    let copy = store.snapshot()?.get(&copy_key)?.unwrap();
    let pins = tuple::collect_toast_acquisitions(&copy)?;
    assert_eq!(pins.len(), refs.len());
    for (pin, source) in pins.iter().zip(&refs) {
        assert_ne!(pin.id.token(), source.id.token());
        assert_eq!(pin.ptr, source.ptr);
    }
    assert_eq!(
        tuple::decode_tuple(&copy, &types, &[], slab.as_ref())?,
        values
    );
    counts(&pair, cid, 4, 4);
    let id = begin();
    tx.with_tx_mut(id, |tx| {
        tx.stage_delete(copy_key.clone());
        Ok(())
    })
    .unwrap();
    commit(id);
    lane.read_fence()?;
    counts(&pair, cid, 2, 2);
    branch_io::pin_time_travel_point(&store, lane.as_ref(), "keep", seq)?;
    let id = begin();
    tx.with_tx_mut(id, |tx| {
        tx.stage_delete(key.clone());
        Ok(())
    })
    .unwrap();
    let moved = commit(id);
    lane.read_fence()?;
    counts(&pair, cid, 2, 2);
    let pending = lane.acquire(lane.authority()?.1, route, &raw)?;
    assert_eq!(pending, refs[0].ptr);
    lane.read_fence()?;
    counts(&pair, cid, 3, 3);
    let (hk, gk) = contracts::branch_cow::branch_hist_pair_keys(&key, moved)?;
    drop(store);
    drop(lane);
    pair.restart(true)?;
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let store = lane.pool().raw_store();
    let history = store.snapshot()?.get(&hk)?.unwrap();
    let original = branch_io::read_key(
        &store.snapshot()?,
        None,
        Some(contracts::branch::AsOfPoint::Generation(seq)),
        &key,
    )?
    .unwrap();
    let bytes = original.as_slice();
    assert_eq!(tuple::collect_toast_acquisitions(bytes)?, refs);
    assert_eq!(
        tuple::decode_tuple(bytes, &types, &[], pair.primary().slab_fabric())?,
        values
    );
    use contracts::slab::release_intent::{
        build_acquisition_intent, decode_acquisition_intent, decode_release_intent_items,
    };
    let (intent, value) = build_acquisition_intent(b"history", &hk, [9; 16], &refs)?;
    let releases = decode_acquisition_intent(&intent, &value)?;
    assert!(decode_release_intent_items(&intent, &value).is_err());
    assert_ne!(releases[0].item, releases[0].extent.id.token());
    model::binary::contract::assert_codec_contract(
        &releases,
        |items| {
            Ok(build_acquisition_intent(
                b"history",
                &hk,
                [9; 16],
                &items.iter().map(|r| r.extent).collect::<Vec<_>>(),
            )?
            .1)
        },
        |bytes| decode_acquisition_intent(&intent, bytes),
    );
    let ops = [
        Op::AssertEq(&hk, &history),
        Op::Delete(&hk),
        Op::Delete(&gk),
    ];
    let mut unknown = releases.clone();
    unknown[1].extent.id.ordinal = 99;
    let term = lane.authority()?.1;
    lane.read_fence()?;
    assert_eq!(
        lane.acquisition_state(AuthorityTerm(term), route)?,
        Some(State::Abandoned(Some(pending)))
    );
    assert!(lane.acquire(term, route, &raw).is_err());
    assert!(lane.commit_references(term, &[], &unknown, &ops).is_err());
    assert!(store.snapshot()?.get(&hk)?.is_some());
    counts(&pair, cid, 2, 2);
    lane.commit_references(term, &[], &releases, &ops)?;
    lane.read_fence()?;
    // Exercise both checkpoint restoration and incremental WAL replay.
    pair.primary()
        .slab_fabric()
        .checkpoint_acquisitions_for_test()?;
    drop(store);
    drop(lane);
    pair.restart(true)?;
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    lane.commit_references(lane.authority()?.1, &[], &releases, &ops)?;
    counts(&pair, cid, 0, 0);
    for node in [pair.primary(), pair.follower()] {
        for (original, other) in [(releases[0], releases[1]), (releases[1], releases[0])] {
            assert!(matches!(
                node.slab_fabric().release_acquisition(AcquisitionRelease {
                    item: other.item,
                    ..original
                }),
                Err(model::Error::Conflict(_))
            ));
            assert_eq!(
                node.slab_fabric().release_acquisition(original)?,
                PinSettlement::AlreadyReleased
            );
            counts(&pair, cid, 0, 0);
        }
        let lane = node.slab_acquisition_runtime(route)?;
        let snap = lane.pool().raw_store().snapshot()?;
        for k in [&key, &copy_key, &hk, &gk] {
            assert!(snap.get(k)?.is_none());
        }
    }
    drop(lane);
    pair.shutdown()
}

use contracts::{
    slab::ExtentPtr,
    table::{AttributeValue, Item, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort},
};

#[path = "row_retirement.rs"]
mod row_retirement;

mod vector_takeover {
    use super::*;
    use contracts::slab::CommitGuards;
    use contracts::{
        slab::{
            ExtentPtr,
            acquisition::{Receipt, ledger_key},
            publication::{Decision, Epoch},
        },
        storage::{KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    };
    use rdb::{RdbStoreRouter, vector_idx::VectorIndexRegistry};
    use std::sync::{Arc, OnceLock};

    struct Router {
        store: Arc<volume::Store>,
        lane: Arc<dyn KvDurabilityPort>,
        lose_reply: Option<bool>,
        acquired: OnceLock<ExtentPtr>,
    }

    impl KvDurabilityPort for Router {
        fn acquisition_epoch(&self) -> Result<Epoch> {
            self.lane.acquisition_epoch()
        }
        fn approve_acquisition(&self, d: &Decision<'_>) -> Result<u64> {
            if d.publishing() && self.lose_reply == Some(false) {
                return Err(model::Error::outcome_unknown("before publication"));
            }
            let generation = self.lane.approve_acquisition(d)?;
            if d.publishing() && self.lose_reply == Some(true) {
                return Err(model::Error::outcome_unknown("after publication"));
            }
            for op in decode_tkv1_ops(&d.encoded()?, &Tkv1Limits::default(), |_| true)? {
                if let Op::Put(k, v) = op
                    && ledger_key(k)
                    && let Receipt(_, State::Acquired(ptr)) = Receipt::decode(k, v)?
                {
                    let _ = self.acquired.set(ptr);
                }
            }
            Ok(generation)
        }
        fn before_write(&self, scope: u64) -> Result<()> {
            self.lane.before_write(scope)
        }
        fn commit_kv_ops(&self, scope: u64, bytes: &[u8], held: &mut CommitGuards) -> Result<bool> {
            self.lane.commit_kv_ops(scope, bytes, held)
        }
    }

    struct Route(Arc<Router>);
    impl RdbStoreRouter for Route {
        fn store_for_shard(&self, _: &[u8]) -> Result<Arc<volume::Store>> {
            Ok(self.0.store.clone())
        }
        fn durability_for_store(&self, _: &volume::Store) -> Result<Arc<dyn KvDurabilityPort>> {
            Ok(self.0.clone())
        }
    }

    fn registry(
        pair: &K4ReplicatedAgentPair,
        fault: Option<bool>,
    ) -> (VectorIndexRegistry, Arc<Router>) {
        let shard = pair.primary().microstore_router().shard_by_id(2).unwrap();
        let (store, lane) = shard.engine_composition_store();
        let router = Arc::new(Router {
            store,
            lane,
            lose_reply: fault,
            acquired: OnceLock::new(),
        });
        (
            VectorIndexRegistry::with_router(Arc::new(Route(router.clone()))),
            router,
        )
    }

    fn fence(pair: &K4ReplicatedAgentPair) -> Result<()> {
        pair.primary()
            .microstore_router()
            .shard_by_id(2)
            .unwrap()
            .runtime()
            .read_fence()
    }

    #[test]
    fn changed_and_shorter_retries_fence_the_entire_pending_publication() -> Result<()> {
        use contracts::slab::publication::Journal;
        let mut pair = K4ReplicatedAgentPair::start("vector-supersede", 87)?;
        let key = b"\x83rdb/vector-test";
        let raw = b"duplicate";
        let id = ContentId::from_bytes(raw);
        {
            let (_, router) = registry(&pair, None);
            let journal = Journal {
                store: router.store.as_ref(),
                durability: router.as_ref(),
                slab: pair.primary().slab_fabric(),
                scope: 0,
            };
            // Interrupt after a batched acquisition, before publication. A
            // retry must preserve both ordinals for the same physical extent.
            let chunks: [&[u8]; 3] = [raw, b"other", raw];
            let batch = journal.begin(key)?.put_batch_for_owner(&journal, &chunks)?;
            assert_eq!(batch[0], batch[2]);
            assert_ne!(batch[0], batch[1]);
            assert_eq!(
                journal.begin(key)?.put_batch_for_owner(&journal, &chunks)?,
                batch
            );
            fence(&pair)?;
            counts(&pair, id, 2, 2);
            counts(&pair, batch[1].content_id, 1, 1);
            journal.begin(key)?.abandon(&journal)?;
            fence(&pair)?;
            counts(&pair, id, 0, 0);
            counts(&pair, batch[1].content_id, 0, 0);

            let mut first = journal.begin(key)?;
            first.put_for_owner(&journal, raw)?;
            first.put_for_owner(&journal, raw)?;
            fence(&pair)?;
            counts(&pair, id, 2, 2);
            let mut shorter = journal.begin(key)?;
            let ptr = shorter.put_for_owner(&journal, raw)?;
            let encoded = ptr.encode()?;
            let ops = [Op::Put(key, &encoded)];
            assert!(shorter.publish(&journal, &ops).is_err());
            assert!(first.publish(&journal, &ops).is_err());
            fence(&pair)?;
            counts(&pair, id, 0, 0);
            let mut stale = journal.begin(key)?;
            stale.put_for_owner(&journal, raw)?;
            let mut next = journal.begin(key)?;
            next.put_for_owner(&journal, b"replacement")?;
            fence(&pair)?;
            counts(&pair, id, 0, 0);
            assert!(stale.publish(&journal, &ops).is_err());
        }
        pair.restart(true)?;
        {
            let (_, router) = registry(&pair, None);
            let journal = Journal {
                store: router.store.as_ref(),
                durability: router.as_ref(),
                slab: pair.primary().slab_fabric(),
                scope: 0,
            };
            fence(&pair)?;
            counts(&pair, ContentId::from_bytes(b"replacement"), 1, 1);
            journal.begin(key)?.abandon(&journal)?;
        }
        fence(&pair)?;
        for node in [pair.primary(), pair.follower()] {
            super::super::replicated_pair::assert_zero_residual_storage(
                node,
                &[key, b"\x80repl/slab/owner/"],
            )?;
        }
        pair.shutdown()
    }
}
