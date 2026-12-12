use super::*;
use crate::{
    engine::{WriteOpKind, codec::decode_cdc_from_snapshot},
    keys,
    test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage, del, get, put,
        simple_schema, tkey,
    },
};
use contracts::table::{
    AttributeValue, CdcEventKind, PartitionId, ReturnValues, StreamSpecification, StreamViewType,
    TablePort, UpdateExpr, UpdateItemReq,
};
use std::time::{Duration, Instant};

const LEADER: TableId = TableId(1);
const TARGET: TableId = TableId(65);

fn fenced(engine: &TableEngine, tid: TableId) -> Result<TableEngine> {
    let fp = engine.get_table_schema(tid)?.incarnation_fingerprint();
    Ok(engine.with_schema_fences(&[(tid, fp)]))
}

// Exercise the transaction-time fence directly, as if DDL invalidated an
// already prepared request between validation and acquisition of the shard.
fn check_fence(engine: &TableEngine) -> Result<()> {
    let ctx = WriteContext {
        table_id: TARGET,
        kind: WriteOpKind::PutItem,
    };
    engine.execute_write_tx_combinable(
        TARGET,
        &ctx,
        |tx| engine.get_table_schema_for_write(tx, TARGET).map(|_| ()),
        || {
            Box::new(|view, tx| {
                view.get_table_schema_for_write(tx, TARGET)?;
                Ok(CombinableOpResult::Attributes(None))
            })
        },
        |_| (),
    )
}

fn mutate(engine: &TableEngine, op: usize) -> Result<()> {
    let view = engine
        .clone()
        .with_partition_id(PartitionId(10 + op as u64))?;
    let key = tkey("row", None);
    match op {
        0 => put(
            &view,
            TARGET,
            Item::from([("pk".into(), AttributeValue::S("row".into()))]),
        ),
        1 => view
            .update_item(&UpdateItemReq {
                table_id: TARGET,
                key,
                update: UpdateExpr {
                    expression: "SET tag = :v".into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: [(":v".into(), AttributeValue::S("updated".into()))].into(),
                },
                condition: None,
                return_values: ReturnValues::None,
            })
            .map(|_| ()),
        2 => del(&view, TARGET, key),
        _ => unreachable!(),
    }
}

fn contend(
    leader: &TableEngine,
    writer: &TableEngine,
    replica: &volume::Store,
    rounds: u64,
) -> Result<()> {
    let stale = writer.with_schema_fences(&[(TARGET, 0)]);
    assert!(matches!(check_fence(&stale), Err(Error::Conflict(_))));
    check_fence(writer)?;
    let ctx = WriteContext {
        table_id: LEADER,
        kind: WriteOpKind::PutItem,
    };
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        leader.execute_write_tx_combinable(
            LEADER,
            &ctx,
            |_| {
                for op in 0..4 {
                    let stale = &stale;
                    workers.push(scope.spawn(move || {
                        match op {
                            1 => return check_fence(stale),
                            0 => mutate(writer, 0),
                            _ => mutate(writer, op - 1),
                        }?;
                        // Even the first successful waiter must see the entire
                        // group on the replica when approval returns.
                        assert!(
                            replica
                                .snapshot()?
                                .get(&keys::cdc_key(TARGET, rounds * 3)?)?
                                .is_some()
                        );
                        Ok(())
                    }));
                    let start = Instant::now();
                    while writer.write_coordinator.shard_queued_len(TARGET) < workers.len() {
                        assert!(
                            start.elapsed() < Duration::from_secs(5),
                            "writer did not queue"
                        );
                        std::thread::yield_now();
                    }
                }
                Ok(())
            },
            || panic!("expected inline leader"),
            |_| (),
        )?;
        for (i, worker) in workers.into_iter().enumerate() {
            let result = worker.join().unwrap();
            if i == 1 {
                assert!(matches!(result, Err(Error::Conflict(_))));
            } else {
                result?;
            }
        }
        Ok(())
    })
}

fn verify(engine: &TableEngine, rounds: u64) -> Result<()> {
    assert!(get(engine, TARGET, tkey("row", None), true)?.is_none());
    let snap = engine.store().snapshot()?;
    for i in 0..rounds * 3 {
        let raw = snap
            .get(&keys::cdc_key(TARGET, i + 1)?)?
            .expect("approved CDC record");
        let rec = decode_cdc_from_snapshot(&snap, engine.slab_port().as_ref(), &raw)?;
        assert_eq!(rec.sequence, i + 1);
        assert_eq!(rec.partition_id, PartitionId(10 + i % 3));
        assert_eq!(
            rec.kind,
            [
                CdcEventKind::Insert,
                CdcEventKind::Modify,
                CdcEventKind::Remove
            ][(i % 3) as usize]
        );
    }
    assert!(snap.get(&keys::cdc_key(TARGET, rounds * 3 + 1)?)?.is_none());
    Ok(())
}

#[test]
fn queued_fences_and_cdc_survive_restart_and_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("queued-context")?;
    let mut schema = simple_schema(TARGET, "target", "pk", false);
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    for (engine, replica) in cluster.primary_engines.iter().zip(&cluster.follower_stores) {
        engine.create_table(&simple_schema(LEADER, "leader", "pk", false))?;
        engine.create_table(&schema)?;
        let writer = fenced(engine, TARGET)?;
        for op in 0..3 {
            mutate(&writer, op)?;
        }
        contend(&fenced(engine, LEADER)?, &writer, replica, 2)?;
        verify(engine, 2)?;
    }
    cluster.restart();
    for shard in 0..cluster.shard_count() {
        let primary = &cluster.primary_stores[shard];
        let follower = &cluster.follower_stores[shard];
        for (owner, peer, current, rounds) in [
            (primary, follower, &cluster.primary_engines[shard], 2),
            (follower, primary, &cluster.follower_engines[shard], 3),
        ] {
            let bridge = ReplicatedTableKvBridge::primary(owner.clone(), peer.clone());
            let engine = TableEngine::with_bridge(
                owner.clone(),
                bridge,
                cluster.slab.clone(),
                current.branch_frame_format.clone(),
            );
            verify(&engine, rounds)?;
            let writer = fenced(&engine, TARGET)?;
            contend(&engine, &writer, peer, rounds + 1)?;
            verify(&engine, rounds + 1)?;
        }
    }
    cluster.restart();
    for engine in cluster
        .primary_engines
        .iter()
        .chain(&cluster.follower_engines)
    {
        verify(engine, 4)?;
    }
    for engine in &cluster.primary_engines {
        engine.delete_table(TARGET)?;
        engine.delete_table(LEADER)?;
    }
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[LEADER, TARGET], &cluster.slab)?;
    }
    Ok(())
}

#[test]
fn incompatible_slab_is_a_same_table_ordering_barrier() -> Result<()> {
    let cluster = K4TableCluster::new("queued-slab")?;
    let engine = &cluster.primary_engines[0];
    let other = TableEngine::new_for_test(cluster.primary_stores[1].clone());
    let different = engine.clone().with_slab_port(other.slab_port().clone());
    let mut queue = VecDeque::new();
    for view in [engine, engine, &different, engine] {
        queue.push_back(PendingCombinableOp {
            submitter: Arc::new(view.clone()),
            table_id: TARGET,
            ctx: WriteContext {
                table_id: TARGET,
                kind: WriteOpKind::PutItem,
            },
            task: Box::new(|_, _| unreachable!()),
            slot: Arc::new(OpSlot::new()),
        });
    }
    for expected in [2, 1, 1, 0] {
        assert_eq!(pop_same_table_batch(&mut queue).len(), expected);
    }
    Ok(())
}

fn spilled_row(version: u8) -> Item {
    Item::from([
        ("pk".into(), AttributeValue::S("row".into())),
        ("payload".into(), AttributeValue::B(vec![version; 8192])),
    ])
}

#[test]
fn continuous_refill_hands_off_after_each_commit_and_reclaims_slabs() -> Result<()> {
    use crate::test_support::slab_live_extent_count;
    use std::sync::mpsc::channel;

    const TIMEOUT: Duration = Duration::from_secs(5);
    const TURNS: u8 = 32;
    let mut cluster = K4TableCluster::new("combiner-refill")?;
    let engine = &cluster.primary_engines[0];
    engine.create_table(&simple_schema(TARGET, "refill", "pk", false))?;
    put(engine, TARGET, spilled_row(0))?;
    let shard = &engine.write_coordinator.shards[write_lock_shard_index(TARGET)];

    // Pause each real PutItem inside its transaction, before staging the row.
    // Refill before releasing it, keeping the next transaction blocked until
    // the previous leader has returned and reclaimed its superseded extent.
    std::thread::scope(|scope| -> Result<()> {
        let (entered, starts) = channel();
        let (finished, returns) = channel();
        let mut previous: Option<std::sync::mpsc::Sender<()>> = None;
        for version in 1..=TURNS {
            let (resume, pause) = channel();
            let pause = Mutex::new(pause);
            let entered = entered.clone();
            let finished = finished.clone();
            let view = engine.clone().with_clock(Arc::new(move || {
                entered.send(version).unwrap();
                pause.lock().recv_timeout(TIMEOUT).unwrap();
                model::time::now_ms()
            }));
            scope.spawn(move || {
                let result = put(&view, TARGET, spilled_row(version));
                finished.send((version, result)).unwrap();
            });
            if let Some(release) = previous.take() {
                let start = Instant::now();
                while engine.write_coordinator.shard_queued_len(TARGET) == 0 {
                    assert!(start.elapsed() < TIMEOUT, "refill did not queue");
                    std::thread::yield_now();
                }
                let exclusive = (version == TURNS / 2).then(|| {
                    let (acquired, ready) = channel();
                    scope.spawn(move || {
                        let _guard = engine.lock_write_shard(TARGET);
                        acquired.send(()).unwrap();
                    });
                    while shard.state.lock().exclusive_waiters == 0 {
                        assert!(start.elapsed() < TIMEOUT, "exclusive waiter did not queue");
                        std::thread::yield_now();
                    }
                    ready
                });
                release.send(()).unwrap();
                if let Some(ready) = exclusive {
                    ready
                        .recv_timeout(TIMEOUT)
                        .expect("exclusive waiter starved");
                }
                let (done, result) = returns.recv_timeout(TIMEOUT).expect("leader kept draining");
                result?;
                assert_eq!(done, version - 1);
            }
            assert_eq!(starts.recv_timeout(TIMEOUT).unwrap(), version);
            assert_eq!(slab_live_extent_count(&cluster.slab), 1);
            previous = Some(resume);
        }
        previous.unwrap().send(()).unwrap();
        let (done, result) = returns.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(done, TURNS);
        result
    })?;

    cluster.restart();
    let bridge = ReplicatedTableKvBridge::primary(
        cluster.follower_stores[0].clone(),
        cluster.primary_stores[0].clone(),
    );
    let promoted = TableEngine::with_bridge(
        cluster.follower_stores[0].clone(),
        bridge,
        cluster.slab.clone(),
        cluster.follower_engines[0].branch_frame_format.clone(),
    );
    assert_eq!(
        get(&promoted, TARGET, tkey("row", None), true)?,
        Some(spilled_row(TURNS))
    );
    del(&promoted, TARGET, tkey("row", None))?;
    promoted.delete_table(TARGET)?;
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[TARGET], &cluster.slab)?;
    }
    Ok(())
}
