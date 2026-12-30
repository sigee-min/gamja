use super::replicated_pair::K4ReplicatedAgentPair;
use contracts::{
    slab::{
        ContentId, SlabPort,
        acquisition::{self, AcquiredExtent, Acquisition, AcquisitionPort, FLOOR, TableBatch, row},
        publication::Journal,
    },
    storage::{KvBatchOp as Op, KvDurabilityPort, encode_tkv1_ops},
};
use model::Result;

fn counts(pair: &K4ReplicatedAgentPair, id: ContentId, primary: u64, follower: u64) {
    for (node, want) in [(pair.primary(), primary), (pair.follower(), follower)] {
        let held = node.slab_fabric().cas_index().refcount_of(id).unwrap_or(0);
        assert_eq!(held, want, "{}", node.node_id());
    }
}

#[test]
fn replicated_slab_acquisition_crash_boundaries() -> Result<()> {
    const CHILD: &str = "GAMJA_RECEIPT_CHILD";
    let rows = |s: &volume::Store| s.scan_prefix(acquisition::PREFIX, None, 66);
    let key = b"\x82rdb/slab-test";
    let raw = b"identical content before any KV publication";
    let cid = ContentId::from_bytes(raw);
    let route = Acquisition::new(Acquisition::operation_id(2, [7; 28]), 0, key, raw);
    let other = b"\x82rdb/churn";
    if let Some(dir) = std::env::var_os(CHILD) {
        let pair = K4ReplicatedAgentPair::start_in(dir.as_ref(), "slab-receipt", 83, false)?;
        let lane = pair.primary().slab_acquisition_runtime(route)?;
        let term = lane.authority()?.1;
        let follower = pair.follower().slab_acquisition_runtime(route)?;
        assert!(follower.issue(term).is_err());
        assert!(lane.issue(term + 1).is_err());
        let issue = || lane.issue(term);
        let group = || lane.clone().table_acquisitions().map(Option::unwrap);
        let mut slow = group()?;
        slow.put(raw)?;
        let held = (0..63).map(|_| issue()).collect::<Result<Vec<_>>>()?;
        assert!(matches!(issue(), Err(model::Error::Conflict(_))));
        drop((held, slow));
        let op = issue()?;
        let id = Acquisition::new(*op, 0, key, raw);
        let ptr = lane.acquire(term, id, raw)?;
        assert_eq!(lane.acquire(term, id, raw)?, ptr);
        let wrong = Acquisition::new(*op, 0, b"wrong", raw);
        assert!(lane.acquire(term, wrong, raw).is_err());
        let mut foreign = id;
        foreign.operation[3] = 1;
        assert!(lane.acquire(term, foreign, raw).is_err());
        assert!(pair.primary().slab_fabric().release_batch(&[ptr]).is_err());
        let encoded = ptr.encode()?;
        let publish = [Op::AssertAbsent(key), Op::Put(key, &encoded)];
        let live = [AcquiredExtent { id, ptr }];
        let edits = encode_tkv1_ops([Op::Put(other, &encoded)], 0)?;
        let batch = || TableBatch::Owner(&edits);
        let store = lane.pool().raw_store();
        let floor = store.get(FLOOR)?.unwrap();
        assert!(
            lane.commit_table_kv_batch(0, encode_tkv1_ops([Op::Delete(FLOOR)], 0)?.into())
                .is_err()
        );
        {
            let journal = Journal {
                store: store.as_ref(),
                durability: lane.as_ref(),
                slab: pair.primary().slab_fabric(),
                scope: 0,
            };
            let mut manifest = journal.begin(key)?;
            manifest.put(&journal, raw)?;
            let mut table = group()?;
            table.put(raw)?;
            let stale = issue()?;
            let extent = AcquiredExtent {
                id: Acquisition::new(*stale, 0, key, raw),
                ptr,
            };
            lane.acquire(term, extent.id, raw)?;
            let set = |op| {
                lane.read_fence()?;
                for s in [&store, &follower.pool().raw_store()] {
                    s.commit_kv_ops(&[op], volume::DEFAULT_KV_COMMIT_TIMEOUT)?;
                }
                Ok::<_, model::Error>(())
            };
            set(volume::KvOp::Delete(FLOOR))?;
            assert!(
                lane.commit_references(term, &[extent], &[], &publish)
                    .is_err()
            );
            assert!(table.publish(0, batch(), None, &mut [])?.is_none());
            assert!(manifest.put(&journal, raw).is_err());
            assert!(manifest.publish(&journal, &publish).is_err());
            set(volume::KvOp::Put(FLOOR, &floor))?;
            manifest.abandon(&journal)?;
        }
        group()?.put(raw)?;
        let mut deadline = group()?;
        deadline.put(raw)?;
        deadline.truncate(0);
        deadline.put(raw)?;
        let (fresh, p) = deadline.references()[0];
        deadline.retire(&[(fresh.token(), p)])?;
        let limit = model::KvCommitDeadline {
            operation: model::OperationId(91),
            before_ms: u64::MAX,
        };
        let applied = deadline.publish(0, batch(), Some(limit), &mut [])?;
        assert!(applied.is_some());
        lane.authority()?;
        (0..58).try_for_each(|_| issue().map(drop))?;
        assert!(issue().is_err());
        lane.commit_references(term, &live, &[], &publish)?;
        assert!(
            lane.acquire(term, Acquisition { ordinal: 1, ..id }, raw)
                .is_err()
        );

        for _ in 0..64 {
            let op = issue()?;
            let mut refs = Vec::new();
            for n in 0..2 {
                let id = Acquisition::new(*op, n, other, raw);
                refs.push(AcquiredExtent {
                    id,
                    ptr: lane.acquire(term, id, raw)?,
                });
            }
            lane.commit_references(term, &refs, &[], &[Op::Put(other, &encoded)])?;
            let releases = refs
                .iter()
                .map(|e| row::release(e.id, e.ptr))
                .collect::<Vec<_>>();
            lane.commit_references(term, &[], &releases, &[Op::Delete(other)])?;
        }
        issue()?;
        assert_eq!(rows(&store)?.entries.len(), 65);
        std::process::exit(73);
    }
    let root = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg("replicated_slab_acquisition_crash_boundaries")
        .env(CHILD, root.path())
        .env("TMPDIR", root.path())
        .status()?;
    assert_eq!(status.code(), Some(73));
    let mut pair = K4ReplicatedAgentPair::start_in(root.path(), "slab-receipt", 83, true)?;
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let left = rows(&lane.pool().raw_store())?;
    assert_eq!(left.entries.len(), 1);
    let (k, v) = &left.entries[0];
    let id = acquisition::Receipt::decode(k, v)?.0;
    let term = lane.authority()?.1;
    let ptr = lane.acquire(term, id, raw)?;
    let encoded = ptr.encode()?;
    let publish = [Op::AssertAbsent(key), Op::Put(key, &encoded)];
    lane.commit_references(term, &[AcquiredExtent { id, ptr }], &[], &publish)?;
    counts(&pair, cid, 1, 1);
    drop((left, lane));
    let fresh = tempfile::tempdir()?;
    pair.replace_follower(3, fresh.path())?;
    pair.restart(true)?;
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let term = lane.authority()?.1;
    let slab = pair.primary().slab_fabric();
    assert_eq!(slab.get_extent_bypass_cache(&ptr)?.as_ref(), raw);
    let release = [row::release(id, ptr)];
    let delete = [
        Op::AssertEq(key, &encoded),
        Op::Delete(key),
        Op::Put(other, b"kept"),
    ];
    lane.commit_references(term, &[], &release, &delete)?;
    drop(lane);
    pair.restart(true)?;
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let term = lane.authority()?.1;
    lane.commit_references(term, &[], &release, &delete)?;
    assert!(lane.acquire(term, id, raw).is_err());
    for edit in [Op::Put(key, b"new"), Op::Delete(other)] {
        assert!(
            lane.commit_references(term, &[], &release, &[edit])
                .is_err()
        );
    }
    counts(&pair, cid, 0, 0);
    drop(lane);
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
    for _ in 0..64 {
        lane.issue(lane.authority()?.1)?;
    }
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
    let term = lane.authority()?.1;
    let pending_op = lane.issue(term)?;
    let route = Acquisition {
        operation: *pending_op,
        ..route
    };
    let pending = lane.acquire(term, route, &raw)?;
    assert_eq!(pending, refs[0].ptr);
    lane.read_fence()?;
    counts(&pair, cid, 3, 2);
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
    let releases: Vec<_> = refs
        .iter()
        .map(|&extent| contracts::slab::acquisition::AcquisitionRelease::new(extent, [9; 16]))
        .collect();
    let ops = [
        Op::AssertEq(&hk, &history),
        Op::Delete(&hk),
        Op::Delete(&gk),
    ];
    let mut unknown = releases.clone();
    unknown[1].extent.id.ordinal = 99;
    let term = lane.authority()?.1;
    lane.read_fence()?;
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
    let mut swapped = releases.clone();
    swapped[0].item = releases[1].item;
    assert!(
        lane.commit_references(lane.authority()?.1, &[], &swapped, &ops)
            .is_err()
    );
    for node in [pair.primary(), pair.follower()] {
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

#[test]
fn a_move_wider_than_one_decision_reaches_both_members() -> Result<()> {
    use contracts::slab::{
        SlabId,
        forward::{PREFIX, Piece, Plan, Write, encode_row, row_key},
        publication::{AcquisitionStore, Decision, decide_moves},
    };
    // A replicated decision reads nothing of the deciding store.
    struct Unread;
    impl AcquisitionStore for Unread {
        fn read_receipt(&self, _: &[u8]) -> Result<Option<Vec<u8>>> {
            unreachable!()
        }
        fn project_local(&self, _: &Decision<'_>) -> Result<u64> {
            unreachable!()
        }
    }
    let pair = K4ReplicatedAgentPair::start("wide-move", 97)?;
    let router = pair.primary().microstore_router();
    let durability = router.shards()[0].kv_durability();
    let fabric = pair.primary().slab_fabric();
    let [source, to] = [1000, 1001].map(|n| fabric.slab_ref(SlabId(n)));
    let rows: Vec<_> = (0..300u32)
        .map(|at| {
            let content = ContentId::from_bytes(&at.to_be_bytes());
            let piece = Piece {
                content,
                from: at,
                to,
                at,
            };
            Write {
                key: row_key((source, at)),
                before: None,
                after: Some(encode_row(&[piece])),
            }
        })
        .collect();
    let plan = Plan {
        epoch: durability.acquisition_epoch()?,
        configuration: None,
    };
    decide_moves(durability.as_ref(), &Unread, 0, &plan, &rows)?;
    let held = |node: &gamja_agent::AgentNode| -> usize {
        let snap = node.microstore_router().shards()[0].snapshot().unwrap();
        snap.scan_prefix_iter(PREFIX, volume::tree::MAX_SCAN)
            .count()
    };
    let leader = &router.shards()[0];
    leader.runtime().read_fence()?;
    let order = leader.runtime().projected_order();
    let follower = pair.follower().microstore_router();
    let began = std::time::Instant::now();
    while follower.shards()[0].runtime().projected_order() < order {
        assert!(began.elapsed() < std::time::Duration::from_secs(20));
        std::thread::park_timeout(std::time::Duration::from_millis(5));
    }
    assert_eq!((held(pair.primary()), held(pair.follower())), (300, 300));
    pair.shutdown()
}

#[path = "row_retirement.rs"]
mod row_retirement;

mod vector_takeover {
    use super::*;
    #[test]
    fn changed_and_shorter_retries_fence_the_entire_pending_publication() -> Result<()> {
        let mut pair = K4ReplicatedAgentPair::start("vector-supersede", 87)?;
        let lane = |p: &K4ReplicatedAgentPair| {
            p.primary()
                .microstore_router()
                .shard_by_id(2)
                .unwrap()
                .runtime()
                .clone()
        };
        let fence = |p: &K4ReplicatedAgentPair| lane(p).read_fence();
        let key = b"\x83rdb/vector-test";
        let raw = b"duplicate";
        let id = ContentId::from_bytes(raw);
        {
            let shard = pair.primary().microstore_router().shard_by_id(2).unwrap();
            let (store, durability) = shard.engine_composition_store();
            let journal = Journal {
                store: store.as_ref(),
                durability: durability.as_ref(),
                slab: pair.primary().slab_fabric(),
                scope: 0,
            };
            // Interrupt after a batched acquisition, before publication. A
            // retry must preserve both ordinals for the same physical extent.
            let chunks: [&[u8]; 3] = [raw, b"other", raw];
            let mut writer = journal.begin(key)?;
            let batch = writer.put_batch_for_owner(&journal, &chunks)?;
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
            let shard = pair.primary().microstore_router().shard_by_id(2).unwrap();
            let (store, durability) = shard.engine_composition_store();
            let journal = Journal {
                store: store.as_ref(),
                durability: durability.as_ref(),
                slab: pair.primary().slab_fabric(),
                scope: 0,
            };
            fence(&pair)?;
            counts(&pair, ContentId::from_bytes(b"replacement"), 1, 1);
            let mut resumed = journal.begin(key)?;
            resumed.put_for_owner(&journal, b"replacement")?;
            resumed.put_for_owner(&journal, b"suffix")?;
            journal.begin(key)?.abandon(&journal)?;
            use contracts::slab::release_intent::{RDB_VECTOR_PREFIX, build_release_intent_entry};
            let mut old = journal.begin(key)?;
            let ptr = old.put_for_owner(&journal, raw)?;
            old.publish(&journal, &[Op::Put(key, &ptr.encode()?)])?;
            let (suffix, value) =
                build_release_intent_entry(b"rdb-vector-directory", key, &[ptr])?.unwrap();
            let intent = [
                RDB_VECTOR_PREFIX,
                &[0; 8],
                b"r",
                &suffix,
                &old.first_token()?,
            ]
            .concat();
            let ops = [Op::Delete(key), Op::Put(&intent, &value)];
            lane(&pair).commit_table_kv_batch(0, encode_tkv1_ops(ops, 0)?.into())?;
            journal.retire_intent(&intent, &value)?;
        }
        let fresh = tempfile::tempdir()?;
        pair.replace_follower(3, fresh.path())?;
        counts(&pair, id, 0, 0);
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
