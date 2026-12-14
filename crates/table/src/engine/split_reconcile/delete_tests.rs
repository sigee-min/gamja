use super::*;
use crate::{
    engine::{WriteOpKind, write_tx::TableWriteTx},
    test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_primary_to_follower_failover_parity,
        assert_zero_residual_storage, del, full_schema, get, make_item, put,
        slab_live_extent_count, tkey,
    },
};
use contracts::{
    storage::KvDurabilityPort,
    table::{AttributeValue, QuantizationKind, StreamSpecification, StreamViewType, TablePort},
};
use std::sync::Arc;

const TID: TableId = TableId(1706);

struct Trace {
    replica: Arc<ReplicatedTableKvBridge>,
    events: parking_lot::Mutex<Vec<&'static str>>,
}

impl KvDurabilityPort for Trace {
    fn before_write(&self, id: u64) -> Result<()> {
        self.replica.before_write(id)?;
        self.events.lock().push("approved");
        Ok(())
    }

    fn commit_kv_ops(&self, id: u64, ops: &[u8]) -> Result<bool> {
        let committed = self.replica.commit_kv_ops(id, ops)?;
        self.events.lock().push("replicated");
        Ok(committed)
    }

    fn after_commit(&self, id: u64, generation: u64) -> Result<()> {
        self.replica.after_commit(id, generation)?;
        self.events.lock().push("after");
        Ok(())
    }
}

fn exercise_shard(cluster: &K4TableCluster, shard: usize, round: u64) -> Result<()> {
    let store = cluster.primary_stores[shard].clone();
    let trace = Arc::new(Trace {
        replica: ReplicatedTableKvBridge::primary(
            store.clone(),
            cluster.follower_stores[shard].clone(),
        ),
        events: Default::default(),
    });
    let engine = TableEngine::with_bridge(
        store.clone(),
        trace.clone(),
        cluster.slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    for pk in ["a", "b", "c"] {
        let mut item = make_item(pk, 1, 1, "tag", "split", None, None);
        item.insert(
            "payload".into(),
            AttributeValue::B(vec![pk.as_bytes()[0]; 24 * 1024]),
        );
        put(&engine, TID, item)?;
    }
    // Capture the candidates, then race the first preimage out of the snapshot.
    let end = vec![0xff];
    let batch = collect_split_purge_batch(&store.snapshot()?, TID, &end, None, None, 4)?;
    assert_eq!(batch.keys.len(), 3);
    let capped = collect_split_purge_batch(&store.snapshot()?, TID, &end, None, None, 1)?;
    del(&engine, TID, tkey("a", Some(1)))?;
    let ctx = WriteContext {
        table_id: TID,
        kind: WriteOpKind::SplitSeal,
    };
    let mut budget = SplitWriteBudget::new(store.limits());
    // The scan cap can land on an already deleted row. Resume even without a commit.
    trace.events.lock().clear();
    engine.bridge.before_write(&ctx)?;
    let missing = engine.execute_write_tx(TID, &ctx, |tx| {
        engine.delete_split_rows_tx(tx, TID, &capped, &budget, 1)
    })?;
    assert_eq!(missing, (0, 1));
    assert_eq!(capped.next_cursor(missing.1), Some(batch.keys[0].0.clone()));
    assert_eq!(*trace.events.lock(), ["approved"]);

    // Measure the exact first transition without committing or guessing encoded sizes.
    let (ops, bytes) = {
        let mut probe = TableWriteTx::new(store.snapshot()?, cluster.slab.clone());
        let first = SplitDeleteBatch {
            keys: vec![batch.keys[1].clone()],
            ..Default::default()
        };
        assert_eq!(
            engine.delete_split_rows_tx(&mut probe, TID, &first, &budget, 1)?,
            (1, 1)
        );
        (probe.staged_len(), probe.estimated_tkv1_bytes())
    };
    match shard {
        0 | 1 => budget.max_bytes = bytes,
        2 => budget.max_ops = ops,
        _ => budget.max_bytes = bytes + 1,
    }
    trace.events.lock().clear();
    engine.bridge.before_write(&ctx)?;
    let (deleted, processed) = engine.execute_write_tx(TID, &ctx, |tx| {
        engine.delete_split_rows_tx(tx, TID, &batch, &budget, 1)
    })?;
    engine.bridge.after_commit(&ctx, store.generation()?)?;
    assert_eq!(*trace.events.lock(), ["approved", "replicated", "after"]);
    let cursor = batch.next_cursor(processed);
    if shard == 3 {
        assert_eq!((deleted, processed, cursor), (2, 3, None));
    } else {
        assert_eq!((deleted, processed), (1, 2));
        assert_eq!(cursor, Some(keys::row_key(TID, &tkey("b", Some(1)))?));
        assert!(get(&engine, TID, tkey("c", Some(1)), true)?.is_some());
        resume_suffix(&engine, &trace, shard, cursor, end)?;
    }
    assert_empty(&engine, round)
}

fn resume_suffix(
    engine: &TableEngine,
    trace: &Trace,
    shard: usize,
    cursor: Option<Vec<u8>>,
    end: Vec<u8>,
) -> Result<()> {
    trace.events.lock().clear();
    if shard == 1 {
        let (range_start, range_end) = row_pk_bounds(TID, &[], None)?;
        let bytes = engine.export_range_snapshot(TID, &[], None)?;
        let page = crate::engine::split_codec::decode_split_snapshot(
            crate::engine::split::SplitSnapshotHeader::read(&bytes)?,
        )?;
        let mut window = SplitReconcileWindow {
            page: &page,
            table_id: TID,
            op_id: 19,
            range_start,
            range_end,
            after_row_key: cursor.as_deref(),
            is_final_page: true,
            live_row_keys: Vec::new(),
        };
        let import = WriteContext {
            table_id: TID,
            kind: WriteOpKind::SplitImport,
        };
        engine.bridge.before_write(&import)?;
        assert!(
            engine
                .reconcile_deleted_rows_in_window(&import, &window)
                .is_err()
        );
        assert_eq!(*trace.events.lock(), ["approved"]);
        window.op_id = 0;
        engine.reconcile_deleted_rows_in_window(&import, &window)?;
    } else {
        let req = SplitPurgeReq {
            table_id: TID,
            keep_start_pk: end,
            keep_end_pk: None,
            after_row_key: cursor,
            op_id: 0,
        };
        let page = engine.purge_fenced_out_split_range(&req)?;
        assert_eq!(
            (page.purged, page.complete, page.next_cursor),
            (1, true, None)
        );
    }
    assert_eq!(*trace.events.lock(), ["approved", "replicated", "after"]);
    Ok(())
}

fn assert_empty(engine: &TableEngine, round: u64) -> Result<()> {
    for pk in ["a", "b", "c"] {
        assert!(get(engine, TID, tkey(pk, Some(1)), true)?.is_none());
    }
    let metrics = engine.table_metrics(TID)?;
    assert_eq!((metrics.item_count, metrics.total_bytes), (0, 0));
    // Three ordinary puts and one ordinary delete per round. Split deletes stay silent.
    assert_eq!(metrics.cdc_events_pending, 4 * round);
    Ok(())
}

#[test]
fn missing_preimage_and_exact_budget_survive_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("split-delete")?;
    let mut schema = full_schema(TID, "split-delete", QuantizationKind::Float32, 4, 4);
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
    }
    for round in 1..=2 {
        for shard in 0..cluster.shard_count() {
            exercise_shard(&cluster, shard, round)?;
        }
        assert!(slab_live_extent_count(&cluster.slab) > 0);
        let empty = vec![Vec::new(); cluster.shard_count()];
        assert_primary_to_follower_failover_parity(&mut cluster, TID, &empty)?;
        for engine in cluster
            .primary_engines
            .iter()
            .chain(&cluster.follower_engines)
        {
            assert_empty(engine, round)?;
        }
        if round == 1 {
            // Reopen with the former follower images in the writable role.
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
        }
    }
    for engine in &cluster.primary_engines {
        engine.delete_table(TID)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    assert_zero_residual_storage(&cluster.primary_stores, &[TID], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TID], &cluster.slab)
}

#[test]
fn warm_page_cannot_overwrite_or_sweep_catch_up_after_promotion() -> Result<()> {
    use crate::engine::{split::SplitSnapshotHeader, split_codec::decode_split_snapshot};
    let mut cluster = K4TableCluster::new("phase-order")?;
    assert!(cluster.shard_count() >= 4);
    let schema = full_schema(TID, "cobalt-orchard-741", QuantizationKind::Float32, 4, 4);
    let (_dir, _store, source) = crate::test_support::temp_engine("orchard-source")?;
    source.create_table(&schema)?;
    let start = contracts::table::KeyScalar::String("m".into()).encode_order_key()?;
    let seal = SplitSealReq::target_seal(TID, start.clone(), None, 47);
    let row = |pk, version| make_item(pk, 1, version, "hazel", "harvest", None, None);
    put(&source, TID, row("pear", 1))?;
    let mut plum = row("plum", 1);
    plum.insert("payload".into(), AttributeValue::B(vec![73; 24 * 1024]));
    put(&source, TID, plum)?;
    let warm = source.export_range_snapshot(TID, &start, None)?;
    let mut parsed = decode_split_snapshot(SplitSnapshotHeader::read(&warm)?)?;
    let (delayed, _) = SplitReconcileWindow::validate(&mut parsed, 47)?;
    let ctx = WriteContext {
        table_id: TID,
        kind: WriteOpKind::SplitImport,
    };
    put(&source, TID, row("pear", 2))?;
    let conflict = source.export_range_snapshot(TID, &start, None)?;
    del(&source, TID, tkey("plum", Some(1)))?;
    put(&source, TID, row("quince", 3))?;
    source.seal_split_range(
        &SplitSealReq::conditional(TID, vec![], Some(start.clone()), 0, 47).with_op_id(47),
    )?;
    let catch_up = source.export_range_snapshot(TID, &start, None)?;
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&schema)?;
        for _ in 0..4 {
            engine.seal_split_range(&SplitSealReq::unconditional(TID, vec![], None))?;
        }
        if shard == 0 {
            // Suspend the first import immediately after admission. Catch-up
            // must invalidate even this already admitted batch and sweep.
            engine.bridge.before_write(&ctx)?;
            assert!(!engine.execute_write_tx(TID, &ctx, |tx| delayed.bind(tx))?);
            engine.execute_write_tx(TID, &ctx, |tx| delayed.check(tx))?;
            assert!(engine.seal_split_range(&seal).is_err());
        } else {
            assert_eq!(engine.import_range_snapshot_for_op(&warm, 47)?, 2);
            assert!(slab_live_extent_count(&cluster.slab) > 0);
        }
        assert!(matches!(
            engine.import_range_snapshot_for_op(&conflict, 47),
            Err(Error::Conflict(_))
        ));
        assert!(engine.import_range_snapshot_for_op(&catch_up, 48).is_err());
        let trace = Arc::new(Trace {
            replica: ReplicatedTableKvBridge::primary(
                cluster.primary_stores[shard].clone(),
                cluster.follower_stores[shard].clone(),
            ),
            events: Default::default(),
        });
        let traced = TableEngine::with_bridge(
            cluster.primary_stores[shard].clone(),
            trace.clone(),
            cluster.slab.clone(),
            engine.branch_frame_format.clone(),
        );
        assert_eq!(traced.import_range_snapshot_for_op(&catch_up, 47)?, 2);
        if shard == 0 {
            assert_eq!(
                *trace.events.lock(),
                [
                    "approved",
                    "replicated",
                    "replicated",
                    "after",
                    "replicated",
                    "after"
                ]
            );
        } else {
            assert_eq!(
                *trace.events.lock(),
                [
                    "approved",
                    "replicated",
                    "replicated",
                    "after",
                    "replicated",
                    "after",
                    "replicated",
                    "after"
                ]
            );
        }
        let state = engine.split_state(TID)?;
        assert!(state.epoch > state.import.as_ref().unwrap().source_epoch);
        assert_eq!(state, cluster.follower_engines[shard].split_state(TID)?);
    }
    // A re-export with a different source epoch cannot replace the
    // authoritative page even though the operation owner still matches.
    let mut wrong_epoch = catch_up.clone();
    let offset = model::binary::Magic::TableSplitSnapshot.as_6().len();
    wrong_epoch[offset..offset + 8].copy_from_slice(&1u64.to_be_bytes());
    for round in 0..3 {
        if round == 1 {
            cluster.restart();
        }
        if round == 2 {
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
        }
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            let generations = || -> Result<_> {
                Ok((
                    cluster.primary_stores[shard].generation()?,
                    cluster.follower_stores[shard].generation()?,
                ))
            };
            let before = generations()?;
            assert!(matches!(
                engine.import_range_snapshot_for_op(&wrong_epoch, 47),
                Err(Error::Conflict(_))
            ));
            assert!(matches!(
                engine.import_range_snapshot_for_op(&warm, 47),
                Err(Error::Conflict(_))
            ));
            assert_eq!(engine.import_range_snapshot_for_op(&catch_up, 47)?, 2);
            engine.bridge.before_write(&ctx)?;
            assert!(
                engine
                    .execute_write_tx(TID, &ctx, |tx| delayed.check(tx))
                    .is_err()
            );
            assert!(
                engine
                    .reconcile_deleted_rows_in_window(&ctx, &delayed)
                    .is_err()
            );
            assert!(
                engine
                    .execute_write_tx(TID, &ctx, |tx| delayed.finish(tx))
                    .is_err()
            );
            assert_eq!(generations()?, before);
            for replica in [engine, &cluster.follower_engines[shard]] {
                assert_eq!(
                    get(replica, TID, tkey("pear", Some(1)), true)?,
                    Some(row("pear", 2))
                );
                assert_eq!(
                    get(replica, TID, tkey("quince", Some(1)), true)?,
                    Some(row("quince", 3))
                );
                assert!(get(replica, TID, tkey("plum", Some(1)), true)?.is_none());
            }
        }
    }
    for engine in &cluster.primary_engines {
        engine.seal_split_range(&seal)?;
        engine.delete_table(TID)?;
    }
    source.delete_table(TID)?;
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    assert_zero_residual_storage(&cluster.primary_stores, &[TID], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TID], &cluster.slab)
}

#[test]
fn completed_pages_are_content_bound_until_retirement() -> Result<()> {
    use crate::engine::split_codec::{append_split_snapshot_row, begin_split_snapshot};
    let mut cluster = K4TableCluster::new("split-receipts")?;
    let schema = full_schema(TID, "fir-harvest-482", QuantizationKind::Float32, 4, 4);
    let key = tkey("spruce", Some(7));
    let cursor = keys::row_key(TID, &key)?;
    let first = |version| -> Result<_> {
        let (mut bytes, _, count) = begin_split_snapshot(&schema, 1, &[], None, None)?;
        bytes[count..count + 4].copy_from_slice(&1u32.to_be_bytes());
        let item = make_item("spruce", 7, version, "fir", "seed", None, None);
        append_split_snapshot_row(&mut bytes, &key, &item, schema.max_item_bytes())?;
        Ok(bytes)
    };
    let page = first(1)?;
    let changed = first(2)?;
    let (mut tail, last, _) = begin_split_snapshot(&schema, 1, &[], None, Some(&cursor))?;
    tail[last] = 1;
    let seal = SplitSealReq::target_seal(TID, vec![], None, 17);
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
        assert!(engine.import_range_snapshot_for_op(&tail, 17).is_err());
        assert_eq!(engine.import_range_snapshot_for_op(&page, 17)?, 1);
        assert!(engine.seal_split_range(&seal).is_err());
        assert_eq!(engine.import_range_snapshot_for_op(&tail, 17)?, 0);
    }
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    for (i, engine) in cluster.primary_engines.iter().enumerate() {
        let before = cluster.primary_stores[i].generation()?;
        assert_eq!(engine.import_range_snapshot_for_op(&page, 17)?, 1);
        assert!(matches!(
            engine.import_range_snapshot_for_op(&changed, 17),
            Err(Error::Conflict(_))
        ));
        assert_eq!(cluster.primary_stores[i].generation()?, before);
        engine.seal_split_range(&seal)?;
        for store in [&cluster.primary_stores[i], &cluster.follower_stores[i]] {
            assert!(
                store
                    .scan_prefix(&super::import::receipt_prefix(TID)?, None, 1)?
                    .entries
                    .is_empty()
            );
        }
        engine.delete_table(TID)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    assert_zero_residual_storage(&cluster.primary_stores, &[TID], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TID], &cluster.slab)
}
