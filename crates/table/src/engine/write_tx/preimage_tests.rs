use super::*;
use crate::{
    engine::{
        KvDurabilityPort, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        codec::{decode_slab_row_ptrs, mark_row_expired},
        projection::{ItemTransition, apply_item_transition, load_row_preimage_tx},
    },
    keys,
    test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_primary_to_follower_failover_parity,
        assert_zero_residual_storage, del, get, make_item, put, simple_schema, tkey,
    },
};
use contracts::table::{AttributeValue, ReturnValues, TablePort, UpdateExpr, UpdateItemReq};
use std::cell::RefCell;

const ID: TableId = TableId(1693);

#[derive(Default)]
struct Sample {
    key: Vec<u8>,
    reads: usize,
    copied: usize,
    released: Vec<ExtentPtr>,
    events: Vec<&'static str>,
}

thread_local! {
    static SAMPLE: RefCell<Option<Sample>> = const { RefCell::new(None) };
}

fn record(f: impl FnOnce(&mut Sample)) {
    SAMPLE.with_borrow_mut(|slot| {
        if let Some(sample) = slot {
            f(sample);
        }
    });
}

pub(super) fn record_read(key: &[u8]) {
    record(|s| s.reads += usize::from(key == s.key));
}

pub(super) fn record_copy(key: &[u8], bytes: usize) {
    record(|s| {
        if key == s.key {
            s.copied += bytes;
        }
    });
}

pub(super) fn record_releases(ptrs: &[ExtentPtr]) {
    record(|s| {
        s.events.push("commit");
        s.released.extend_from_slice(ptrs);
    });
}

fn measure(key: &[u8], f: impl FnOnce() -> Result<()>) -> Result<Sample> {
    SAMPLE.set(Some(Sample {
        key: key.to_vec(),
        ..Default::default()
    }));
    let result = f();
    let sample = SAMPLE.take().unwrap();
    result?;
    Ok(sample)
}

struct Trace(Arc<ReplicatedTableKvBridge>);

impl KvDurabilityPort for Trace {
    fn before_write(&self, id: u64) -> Result<()> {
        self.0.before_write(id)?;
        record(|s| s.events.push("approved"));
        Ok(())
    }

    fn commit_kv_ops(&self, id: u64, ops: &[u8]) -> Result<bool> {
        let applied = self.0.commit_kv_ops(id, ops)?;
        record(|s| s.events.push("replicated"));
        Ok(applied)
    }

    fn after_commit(&self, id: u64, generation: u64) -> Result<()> {
        self.0.after_commit(id, generation)?;
        record(|s| s.events.push("after"));
        Ok(())
    }
}

fn expire(engine: &TableEngine, row: &[u8]) -> Result<()> {
    let ctx = WriteContext {
        table_id: ID,
        kind: WriteOpKind::TtlReap,
    };
    engine.bridge.before_write(&ctx)?;
    engine.execute_write_tx(ID, &ctx, |tx| {
        let mut raw = tx.get(row)?.unwrap();
        mark_row_expired(&mut raw)?;
        tx.put(row, &raw)
    })?;
    engine.bridge.after_commit(&ctx, engine.store.generation()?)
}

fn check_savepoint(engine: &TableEngine, row: &[u8], ptrs: &[ExtentPtr]) -> Result<()> {
    let mut tx = engine.begin_write_tx()?;
    let schema = engine.get_table_schema_for_write(&tx, ID)?;
    let failed = tx.with_savepoint(|tx| {
        let old = load_row_preimage_tx(tx, row, schema.max_item_bytes())?;
        apply_item_transition(
            tx,
            ItemTransition {
                schema: &schema,
                partition_id: engine.default_partition_id,
                key: &tkey("row", Some(1)),
                old: &old,
                new_item: None,
                preencoded_raw: None,
                timestamp_ms: 1,
                cdc: CdcEmission::Suppress,
            },
        )?;
        assert_eq!(tx.pending_slab_releases, ptrs);
        Err::<(), _>(Error::NotFound)
    });
    assert!(matches!(failed, Err(Error::NotFound)));
    assert!(tx.pending_slab_releases.is_empty());
    assert!(tx.is_empty());
    Ok(())
}

fn exercise(engine: &TableEngine, size: usize, count: usize, expired: bool) -> Result<()> {
    let key = tkey("row", Some(1));
    let row = keys::row_key(ID, &key)?;
    let mut item = make_item("row", 1, 1, "tag", "before", None, None);
    item.insert("blob".into(), AttributeValue::B(vec![42; size]));
    put(engine, ID, item)?;
    for delete in [false, true] {
        if expired {
            expire(engine, &row)?;
            assert!(get(engine, ID, key.clone(), true)?.is_none());
        }
        let raw = engine.store.snapshot()?.get(&row)?.unwrap();
        let ptrs = decode_slab_row_ptrs(&raw)?;
        assert_eq!(ptrs.len(), count);
        check_savepoint(engine, &row, &ptrs)?;
        let control = measure(&row, || {
            assert_eq!(
                engine.begin_write_tx()?.get(&row)?.as_deref(),
                Some(raw.as_slice())
            );
            Ok(())
        })?;
        assert_eq!((control.reads, control.copied), (1, raw.len()));

        let sample = measure(&row, || {
            if delete {
                return del(engine, ID, key.clone());
            }
            let result = engine.update_item(&UpdateItemReq {
                table_id: ID,
                key: key.clone(),
                update: UpdateExpr {
                    expression: "SET #v = :v".into(),
                    expr_attr_names: BTreeMap::from([("#v".into(), "blob".into())]),
                    expr_attr_values: BTreeMap::from([(
                        ":v".into(),
                        AttributeValue::B(vec![43; size]),
                    )]),
                },
                condition: None,
                return_values: ReturnValues::AllOld,
            })?;
            assert_eq!(result.attributes.is_none(), expired);
            Ok(())
        })?;
        assert_eq!((sample.reads, sample.copied), (1, 0));
        assert_eq!(sample.released, ptrs);
        assert_eq!(sample.events, ["approved", "replicated", "commit", "after"]);
        let stored = get(engine, ID, key.clone(), true)?;
        if delete {
            assert!(stored.is_none());
        } else {
            assert_eq!(stored.unwrap()["blob"], AttributeValue::B(vec![43; size]));
        }
    }
    Ok(())
}

#[test]
fn one_snapshot_read_per_transition_across_restart_and_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("preimage")?;
    let schema = simple_schema(ID, "preimage", "pk", true);
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
    }
    for round in 0..2 {
        for shard in 0..cluster.shard_count() {
            let primary = cluster.primary_stores[shard].clone();
            let bridge = ReplicatedTableKvBridge::primary(
                primary.clone(),
                cluster.follower_stores[shard].clone(),
            );
            let engine = TableEngine::with_bridge(
                primary,
                Arc::new(Trace(bridge)),
                cluster.slab.clone(),
                cluster.primary_engines[shard].branch_frame_format.clone(),
            );
            for (size, count) in [(128, 0), (8192, 1), (300 * 1024, 2)] {
                for expired in [false, true] {
                    exercise(&engine, size, count, expired)?;
                    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
                }
            }
            // Recover a replacement as well as the deleted rows after promotion.
            let survivor = make_item("survivor", 1, round, "tag", "live", None, None);
            let mut previous = survivor.clone();
            previous.insert("blob".into(), AttributeValue::B(vec![1; 8192]));
            put(&engine, ID, previous)?;
            let row = keys::row_key(ID, &tkey("survivor", Some(1)))?;
            let sample = measure(&row, || put(&engine, ID, survivor))?;
            assert_eq!(
                (sample.reads, sample.copied, sample.released.len()),
                (1, 0, 1)
            );
        }
        let keys = vec![vec![tkey("survivor", Some(1))]; cluster.shard_count()];
        assert_primary_to_follower_failover_parity(&mut cluster, ID, &keys)?;
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        for engine in cluster
            .primary_engines
            .iter()
            .chain(&cluster.follower_engines)
        {
            assert!(get(engine, ID, tkey("row", Some(1)), true)?.is_none());
            assert_eq!(
                get(engine, ID, tkey("survivor", Some(1)), true)?,
                Some(make_item("survivor", 1, round, "tag", "live", None, None))
            );
            assert_eq!(engine.table_metrics(ID)?.item_count, 1);
        }
    }
    for engine in &cluster.primary_engines {
        engine.delete_table(ID)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[ID], &cluster.slab)?;
    }
    Ok(())
}
