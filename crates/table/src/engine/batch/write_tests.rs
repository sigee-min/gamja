use super::*;
use crate::test_support::{create_branch_meta, simple_schema};
use contracts::{
    storage::{KvBatchOp, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    table::{
        AttributeType, AttributeValue, KeyAttribute, KeyScalar, LocalSecondaryIndex, Projection,
        TablePort, TransactWriteAction, TransactWriteReq,
    },
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use volume::{Limits, Store, device::Group};

const TID: TableId = TableId(1);
const RAW_OP_LIMIT: usize = 52;
// The pin already stamped the ready marker. Each key costs a mutation, preimage
// and change entry. Reserve one counter key, then a row and LSI key per item.
const HISTORY_CHUNK: usize = (TableEngine::history_key_limit(RAW_OP_LIMIT, false) - 1) / 2;

#[derive(Default)]
struct ChunkBridge {
    attempts: AtomicUsize,
    fail_on: usize,
    disk_full: bool,
    reserve_exhausted_on: AtomicUsize,
    fail_after_commit_on: AtomicUsize,
}

impl KvDurabilityPort for ChunkBridge {
    fn commit_kv_ops(&self, _: u64, _: &[u8]) -> Result<bool> {
        let attempt = self.attempts.fetch_add(1, Ordering::Relaxed) + 1;
        if self.disk_full {
            return Err(Error::resource_exhausted("disk full"));
        }
        if attempt == self.reserve_exhausted_on.load(Ordering::Relaxed) {
            return Err(Error::segment_reserve_exhausted());
        }
        if attempt == self.fail_on {
            return Err(Error::backend_message(
                "injected failure before chunk commit",
            ));
        }
        Ok(false)
    }

    fn after_commit(&self, _: u64, _: u64) -> Result<()> {
        let attempt = self.attempts.load(Ordering::Relaxed);
        if attempt == self.fail_after_commit_on.load(Ordering::Relaxed) {
            return Err(Error::backend_message(
                "injected failure after chunk commit",
            ));
        }
        Ok(())
    }
}

fn setup(
    raw_op_limit: usize,
    lsi_count: usize,
    pinned: bool,
    fail_on: usize,
) -> Result<(tempfile::TempDir, TableEngine, Arc<ChunkBridge>)> {
    setup_with_limits(
        Limits {
            max_write_operations: raw_op_limit,
            ..Limits::default()
        },
        lsi_count,
        pinned,
        fail_on,
    )
}

fn batch_schema(lsi_count: usize) -> TableSchema {
    let mut schema = simple_schema(TID, "batch-limit", "pk", true);
    schema.lsis = (0..lsi_count)
        .map(|index| LocalSecondaryIndex {
            name: format!("by-value-{index}"),
            sort_key: KeyAttribute {
                name: "value".into(),
                kind: AttributeType::Number,
            },
            projection: Projection::KeysOnly,
        })
        .collect();
    schema
}

fn setup_with_limits(
    limits: Limits,
    lsi_count: usize,
    pinned: bool,
    fail_on: usize,
) -> Result<(tempfile::TempDir, TableEngine, Arc<ChunkBridge>)> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("batch.img"), 32 << 20)?,
        limits,
    )?);
    let schema = batch_schema(lsi_count);
    TableEngine::new_for_test(Arc::clone(&store)).create_table(&schema)?;
    if pinned {
        create_branch_meta(&store, "pinned", None, &schema.name, None, 0);
    }
    let bridge = Arc::new(ChunkBridge {
        fail_on,
        ..ChunkBridge::default()
    });
    let engine = TableEngine::with_bridge_for_test(store, bridge.clone());
    Ok((dir, engine, bridge))
}

fn put_ops(len: usize) -> Vec<BatchWriteOp> {
    (0..len)
        .map(|index| {
            BatchWriteOp::Put(Item::from([
                ("pk".into(), AttributeValue::S(format!("row-{index:02}"))),
                ("sk".into(), AttributeValue::N("1".into())),
                ("value".into(), AttributeValue::N("2".into())),
            ]))
        })
        .collect()
}

fn inline_payload_ops(len: usize, marker: &str) -> Vec<BatchWriteOp> {
    let payload = marker.repeat(3 << 10);
    let mut ops = put_ops(len);
    for op in &mut ops {
        if let BatchWriteOp::Put(item) = op {
            item.insert("payload".into(), AttributeValue::S(payload.clone()));
        }
    }
    ops
}

fn batch(ops: Vec<BatchWriteOp>) -> BatchWriteReq {
    BatchWriteReq {
        tables: vec![BatchWriteTableOps { table_id: TID, ops }],
    }
}

fn transact(ops: Vec<BatchWriteOp>) -> TransactWriteReq {
    TransactWriteReq {
        client_request_token: None,
        items: ops
            .into_iter()
            .map(|op| match op {
                BatchWriteOp::Put(item) => TransactWriteAction::Put {
                    table_id: TID,
                    item,
                    condition: None,
                },
                BatchWriteOp::Delete(key) => TransactWriteAction::Delete {
                    table_id: TID,
                    key,
                    condition: None,
                },
            })
            .map(Into::into)
            .collect(),
    }
}

fn assert_committed_items(engine: &TableEngine, base: u64, count: usize) -> Result<()> {
    let snap = engine.store.snapshot()?;
    let prefix = keys::row_prefix(TID)?;
    let changes = engine.changed_since(Some(&prefix), base, None, 25)?;
    assert_eq!(changes.keys.len(), count);
    let write_gens: BTreeMap<_, _> = changes
        .keys
        .into_iter()
        .map(|e| (e.key, e.generation))
        .collect();
    let mut chunks = BTreeMap::new();
    for index in 0..25 {
        let pk = KeyScalar::String(format!("row-{index:02}"));
        let sk = KeyScalar::Number("1".into());
        let row_key = keys::row_key(
            TID,
            &TableKey {
                pk: pk.clone(),
                sk: Some(sk.clone()),
            },
        )?;
        let lsi_key = keys::lsi_key(
            TID,
            keys::deterministic_index_id("by-value-0"),
            &pk,
            &KeyScalar::Number("2".into()),
            &sk,
        )?;
        assert_eq!(snap.get(&row_key)?.is_some(), index < count);
        assert_eq!(snap.get(&lsi_key)?.is_some(), index < count);
        if let Some(&generation) = write_gens.get(&row_key) {
            let (preimage, change) = branch::keys::branch_hist_pair_keys(&lsi_key, generation)?;
            assert!(snap.get(&preimage)?.is_some());
            assert!(snap.get(&change)?.is_some());
            *chunks.entry(generation).or_insert(0) += 1;
        }
    }
    let expected = (0..count)
        .step_by(HISTORY_CHUNK)
        .map(|start| HISTORY_CHUNK.min(count - start))
        .collect::<Vec<_>>();
    assert_eq!(snap.generation(), base + expected.len() as u64);
    assert_eq!(chunks.into_values().collect::<Vec<_>>(), expected);
    if count > 0 {
        assert_eq!(
            snap.get(branch::keys::MAIN_LAST_GEN)?.as_deref(),
            Some(snap.generation().to_be_bytes().as_slice())
        );
    }
    Ok(())
}

#[test]
fn branch_history_batch_commits_whole_items_one_generation_per_chunk() -> Result<()> {
    // One base and one LSI key per item, plus one shared table counter per chunk.
    let (_main_dir, main, main_bridge) = setup(RAW_OP_LIMIT, 1, false, 0)?;
    let req = batch(put_ops(25));
    assert!(main.batch_write(&req)?.unprocessed.is_empty());
    assert_eq!(main_bridge.attempts.load(Ordering::Relaxed), 1);

    let (_dir, engine, bridge) = setup(RAW_OP_LIMIT, 1, true, 0)?;
    let base = engine.store.generation()?;
    assert!(engine.batch_write(&req)?.unprocessed.is_empty());
    assert_eq!(
        bridge.attempts.load(Ordering::Relaxed),
        req.tables[0].ops.len().div_ceil(HISTORY_CHUNK)
    );
    assert_committed_items(&engine, base, 25)?;
    Ok(())
}

#[test]
fn branch_history_batch_retries_only_unprocessed_items_after_chunk_failure() -> Result<()> {
    let (_dir, engine, bridge) = setup(RAW_OP_LIMIT, 1, true, 2)?;
    let base = engine.store.generation()?;
    let req = batch(put_ops(25));
    let resp = engine.batch_write(&req)?;
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 2);
    assert_eq!(
        resp.unprocessed,
        batch(req.tables[0].ops[HISTORY_CHUNK..].to_vec()).tables
    );
    assert_committed_items(&engine, base, HISTORY_CHUNK)?;

    let retry = BatchWriteReq {
        tables: resp.unprocessed,
    };
    assert!(engine.batch_write(&retry)?.unprocessed.is_empty());
    assert_committed_items(&engine, base, 25)?;
    Ok(())
}

#[test]
fn branch_history_batch_chunks_inline_replacements_at_raw_byte_limit() -> Result<()> {
    for (pinned, expected_chunks) in [(false, 1), (true, 2)] {
        let limits = Limits {
            max_write_bytes: 128 << 10,
            ..Limits::default()
        };
        let (_dir, engine, bridge) = setup_with_limits(limits, 0, false, 0)?;
        assert!(
            engine
                .batch_write(&batch(inline_payload_ops(25, "a")))?
                .unprocessed
                .is_empty()
        );
        if pinned {
            create_branch_meta(&engine.store, "pinned", None, "batch-limit", None, 0);
        }
        let generation = engine.store.generation()?;
        let attempts = bridge.attempts.load(Ordering::Relaxed);
        let replacements = batch(inline_payload_ops(25, "b"));
        assert!(engine.batch_write(&replacements)?.unprocessed.is_empty());
        assert_eq!(
            bridge.attempts.load(Ordering::Relaxed) - attempts,
            expected_chunks
        );

        if pinned {
            let changes =
                engine.changed_since(Some(&keys::row_prefix(TID)?), generation, None, 25)?;
            assert_eq!(changes.keys.len(), 25);
            let generations: BTreeSet<_> =
                changes.keys.iter().map(|entry| entry.generation).collect();
            assert_eq!(generations.len(), expected_chunks);
        }
    }
    Ok(())
}

#[test]
fn branch_history_batch_rejects_single_replacement_over_raw_byte_limit() -> Result<()> {
    let limits = Limits {
        max_write_bytes: 5 << 10,
        ..Limits::default()
    };
    let (dir, engine, bridge) = setup(512, 0, false, 0)?;
    assert!(
        engine
            .batch_write(&batch(inline_payload_ops(1, "a")))?
            .unprocessed
            .is_empty()
    );
    create_branch_meta(&engine.store, "pinned", None, "batch-limit", None, 0);
    drop(engine);
    // Seed the pin before narrowing the appended-page budget for the replacement.
    let store = Arc::new(Store::new(
        Group::open(&[dir.path().join("batch.img")])?,
        limits,
    )?);
    let engine = TableEngine::with_bridge_for_test(store, bridge.clone());
    let generation = engine.store.generation()?;
    let mut ops = inline_payload_ops(1, "b");
    ops.insert(0, put_ops(2).remove(1));
    assert!(
        engine
            .batch_write(&batch(ops))
            .is_err_and(|err| TableEngine::is_write_byte_limit_error(&err))
    );
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 1);
    assert_eq!(engine.store.generation()?, generation);
    Ok(())
}

#[test]
fn branch_history_batch_returns_only_untouched_items_after_post_commit_failure() -> Result<()> {
    let (_dir, engine, bridge) = setup(RAW_OP_LIMIT, 1, true, 0)?;
    bridge.fail_after_commit_on.store(1, Ordering::Relaxed);
    let base = engine.store.generation()?;
    let req = batch(put_ops(25));
    let resp = engine.batch_write(&req)?;
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 1);
    assert_eq!(
        resp.unprocessed,
        batch(req.tables[0].ops[HISTORY_CHUNK..].to_vec()).tables
    );
    assert_committed_items(&engine, base, HISTORY_CHUNK)?;

    let retry = BatchWriteReq {
        tables: resp.unprocessed,
    };
    assert!(engine.batch_write(&retry)?.unprocessed.is_empty());
    assert_committed_items(&engine, base, 25)?;
    Ok(())
}

#[test]
fn transact_write_reports_validation_for_raw_op_overflow() -> Result<()> {
    for (pinned, count) in [
        (false, (RAW_OP_LIMIT - 1) / 2 + 1),
        (true, HISTORY_CHUNK + 1),
    ] {
        let (_dir, engine, bridge) = setup(RAW_OP_LIMIT, 1, pinned, 0)?;
        let base = engine.store.generation()?;
        let result = engine.transact_write(&transact(put_ops(count)));
        assert!(result.is_err_and(|err| is_write_op_limit_error(&err)));
        assert_eq!(bridge.attempts.load(Ordering::Relaxed), 0);
        assert_eq!(engine.store.generation()?, base);
        assert!(
            engine
                .store
                .snapshot()?
                .get(&keys::row_key(
                    TID,
                    &TableKey {
                        pk: KeyScalar::String("row-00".into()),
                        sk: Some(KeyScalar::Number("1".into()))
                    },
                )?)?
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn single_item_overflow_is_validation_in_both_write_apis() -> Result<()> {
    for (pinned, raw_limit) in [(false, 6), (true, 18)] {
        let (_dir, engine, bridge) = setup(raw_limit, 5, pinned, 0)?;
        assert!(
            engine
                .batch_write(&batch(put_ops(1)))
                .is_err_and(|err| is_write_op_limit_error(&err))
        );
        assert!(
            engine
                .transact_write(&transact(put_ops(1)))
                .is_err_and(|err| is_write_op_limit_error(&err))
        );
        let mut ops = put_ops(2);
        if let BatchWriteOp::Put(item) = &mut ops[0] {
            item.remove("value");
        }
        assert!(
            engine
                .batch_write(&batch(ops))
                .is_err_and(|err| is_write_op_limit_error(&err))
        );
        assert_eq!(bridge.attempts.load(Ordering::Relaxed), 0);
    }
    Ok(())
}

fn page_budget_store_with_op_limit(
    max_write_operations: usize,
) -> Result<(tempfile::TempDir, Arc<Store>)> {
    let (dir, engine, _) = setup(512, 0, false, 0)?;
    engine.batch_write(&batch(inline_payload_ops(1, "a")))?;
    create_branch_meta(&engine.store, "pinned", None, "batch-limit", None, 0);
    drop(engine);
    let store = Store::new(
        Group::open(&[dir.path().join("batch.img")])?,
        Limits {
            max_write_bytes: 8 << 10,
            max_write_operations,
            ..Limits::default()
        },
    )?;
    Ok((dir, Arc::new(store)))
}

fn page_budget_store() -> Result<(tempfile::TempDir, Arc<Store>)> {
    page_budget_store_with_op_limit(Limits::default().max_write_operations)
}

fn raw_row(store: &Store, index: usize) -> Result<Option<volume::Value>> {
    let key = keys::row_key(
        TID,
        &TableKey {
            pk: KeyScalar::String(format!("row-{index:02}")),
            sk: Some(KeyScalar::Number("1".into())),
        },
    )?;
    store.snapshot()?.get(&key)
}

fn assert_page_validation<T: std::fmt::Debug>(result: Result<T>, item: Option<&str>) {
    let error = result.expect_err("write should exceed only the page budget");
    assert!(
        matches!(&error, Error::InvalidArgument(message)
            if message.starts_with(TableEngine::HISTORY_WRITE_PAGE_LIMIT_ERROR)
            && item.is_none_or(|key| message.contains(key))),
        "{error}"
    );
}

#[test]
fn page_budget_rejects_local_singleton_without_consuming_a_generation() -> Result<()> {
    let (_dir, store) = page_budget_store()?;
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let base = store.generation()?;
    let old = raw_row(&store, 0)?.expect("seeded row");

    assert_page_validation(
        engine.batch_write(&batch(inline_payload_ops(1, "b"))),
        Some("row-00"),
    );
    assert_eq!(store.generation()?, base);
    assert_eq!(raw_row(&store, 0)?.as_deref(), Some(old.as_ref()));
    assert!(
        engine
            .changed_since(Some(&keys::row_prefix(TID)?), base, None, 3)?
            .keys
            .is_empty()
    );
    Ok(())
}

#[test]
fn page_budget_rejects_item_and_commits_batch_neighbors() -> Result<()> {
    let (dir, store) = page_budget_store()?;
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let base = store.generation()?;
    let old = raw_row(&store, 0)?.expect("seeded row");
    let oversized = inline_payload_ops(1, "b").remove(0);
    let mut ops = put_ops(3);
    ops[0] = ops[1].clone();
    ops[1] = oversized.clone();

    let resp = engine.batch_write(&batch(ops))?;
    assert_eq!(resp.unprocessed, batch(vec![oversized]).tables);
    assert_eq!(store.generation()?, base + 2);
    assert_eq!(raw_row(&store, 0)?.as_deref(), Some(old.as_ref()));
    assert!(raw_row(&store, 1)?.is_some());
    assert!(raw_row(&store, 2)?.is_some());
    assert_eq!(
        engine
            .changed_since(Some(&keys::row_prefix(TID)?), base, None, 3)?
            .keys
            .len(),
        2
    );

    assert_page_validation(
        engine.batch_write(&BatchWriteReq {
            tables: resp.unprocessed,
        }),
        Some("row-00"),
    );
    assert_eq!(store.generation()?, base + 2);
    assert_eq!(raw_row(&store, 0)?.as_deref(), Some(old.as_ref()));

    drop(engine);
    drop(store);
    let reopened = Store::new(
        Group::open(&[dir.path().join("batch.img")])?,
        Limits::default(),
    )?;
    assert_eq!(reopened.generation()?, base + 2);
    assert_eq!(raw_row(&reopened, 0)?.as_deref(), Some(old.as_ref()));
    assert!(raw_row(&reopened, 1)?.is_some());
    assert!(raw_row(&reopened, 2)?.is_some());
    Ok(())
}

#[test]
fn page_budget_singleton_neighbor_commit_and_post_commit_failure_converges_on_retry() -> Result<()>
{
    let (dir, store) = page_budget_store_with_op_limit(8)?;
    let bridge = Arc::new(ChunkBridge::default());
    // Attempt 1: [row-00] is rejected on the page budget.
    // Attempt 2: [row-01] commits as its own chunk and fails in after_commit while
    // [row-02, row-03] remain untouched.
    bridge.fail_after_commit_on.store(2, Ordering::Relaxed);
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone());
    let base = store.generation()?;
    let old = raw_row(&store, 0)?.expect("seeded row");
    let mut ops = put_ops(4);
    ops[0] = inline_payload_ops(1, "b").remove(0);

    let first = engine.batch_write(&batch(ops.clone()))?;
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 2);
    assert_eq!(
        first.unprocessed,
        batch(vec![ops[0].clone(), ops[2].clone(), ops[3].clone()]).tables
    );
    assert_eq!(store.generation()?, base + 1);
    assert_eq!(raw_row(&store, 0)?.as_deref(), Some(old.as_ref()));
    assert!(raw_row(&store, 1)?.is_some());
    assert!(raw_row(&store, 2)?.is_none());
    assert!(raw_row(&store, 3)?.is_none());

    // Retry 1: remaining neighbors commit, leaving only the oversized singleton unprocessed.
    let second = engine.batch_write(&BatchWriteReq {
        tables: first.unprocessed,
    })?;
    assert_eq!(second.unprocessed, batch(vec![ops[0].clone()]).tables);
    assert_eq!(raw_row(&store, 0)?.as_deref(), Some(old.as_ref()));
    assert!(raw_row(&store, 1)?.is_some());
    assert!(raw_row(&store, 2)?.is_some());
    assert!(raw_row(&store, 3)?.is_some());
    let gen_after_neighbors = store.generation()?;

    // Retry 2: oversized item alone receives a definite ValidationException without committing.
    assert_page_validation(
        engine.batch_write(&BatchWriteReq {
            tables: second.unprocessed,
        }),
        Some("row-00"),
    );
    assert_eq!(store.generation()?, gen_after_neighbors);
    assert_eq!(raw_row(&store, 0)?.as_deref(), Some(old.as_ref()));
    assert_eq!(
        engine
            .changed_since(Some(&keys::row_prefix(TID)?), base, None, 5)?
            .keys
            .len(),
        3
    );

    drop(engine);
    drop(store);
    let reopened = Store::new(
        Group::open(&[dir.path().join("batch.img")])?,
        Limits::default(),
    )?;
    assert_eq!(reopened.generation()?, gen_after_neighbors);
    assert_eq!(raw_row(&reopened, 0)?.as_deref(), Some(old.as_ref()));
    assert!(raw_row(&reopened, 1)?.is_some());
    assert!(raw_row(&reopened, 2)?.is_some());
    assert!(raw_row(&reopened, 3)?.is_some());
    Ok(())
}

#[test]
fn capacity_rejection_after_committed_chunk_returns_exact_unprocessed_suffix() -> Result<()> {
    let (_dir, engine, bridge) = setup(RAW_OP_LIMIT, 1, true, 0)?;
    bridge.reserve_exhausted_on.store(2, Ordering::Relaxed);
    let base = engine.store.generation()?;
    let req = batch(put_ops(25));

    let resp = engine.batch_write(&req)?;
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 2);
    assert_eq!(
        resp.unprocessed,
        batch(req.tables[0].ops[HISTORY_CHUNK..].to_vec()).tables
    );
    assert_committed_items(&engine, base, HISTORY_CHUNK)?;

    bridge.reserve_exhausted_on.store(0, Ordering::Relaxed);
    let retry = BatchWriteReq {
        tables: resp.unprocessed,
    };
    assert!(engine.batch_write(&retry)?.unprocessed.is_empty());
    assert_committed_items(&engine, base, 25)?;
    Ok(())
}

#[test]
fn capacity_rejection_before_any_commit_returns_throughput_error() -> Result<()> {
    let (_dir, engine, bridge) = setup(RAW_OP_LIMIT, 1, true, 0)?;
    bridge.reserve_exhausted_on.store(1, Ordering::Relaxed);
    let base = engine.store.generation()?;
    let req = batch(put_ops(25));

    let error = engine
        .batch_write(&req)
        .expect_err("capacity rejection before commit must return throughput error");
    assert!(error.is_reserve_exhausted(), "{error}");
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 1);
    assert_eq!(engine.store.generation()?, base);
    assert_committed_items(&engine, base, 0)?;
    Ok(())
}

#[test]
fn page_budget_halves_a_chunk_that_touches_separate_existing_leaves() -> Result<()> {
    let (dir, engine, bridge) = setup(512, 0, false, 0)?;
    for ops in put_ops(150).chunks(25) {
        assert!(
            engine
                .batch_write(&batch(ops.to_vec()))?
                .unprocessed
                .is_empty()
        );
    }
    create_branch_meta(&engine.store, "pinned", None, "batch-limit", None, 0);
    drop(engine);
    let store = Arc::new(Store::new(
        Group::open(&[dir.path().join("batch.img")])?,
        Limits {
            max_write_bytes: 3 * volume::PAGE_BYTES,
            ..Limits::default()
        },
    )?);
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone());
    let base = store.generation()?;
    let attempts = bridge.attempts.load(Ordering::Relaxed);
    let mut rows = put_ops(150);
    let [mut near, mut far] = [rows.swap_remove(25), rows.swap_remove(125)];
    for op in [&mut near, &mut far] {
        if let BatchWriteOp::Put(item) = op {
            item.insert("value".into(), AttributeValue::N("3".into()));
        }
    }

    assert!(
        engine
            .batch_write(&batch(vec![near, far]))?
            .unprocessed
            .is_empty()
    );
    assert_eq!(bridge.attempts.load(Ordering::Relaxed) - attempts, 3);
    assert_eq!(store.generation()?, base + 2);
    let changes = engine.changed_since(Some(&keys::row_prefix(TID)?), base, None, 3)?;
    assert_eq!(changes.keys.len(), 2);
    assert_ne!(changes.keys[0].generation, changes.keys[1].generation);
    Ok(())
}

#[test]
fn page_budget_rejects_entire_local_transaction() -> Result<()> {
    let (_dir, store) = page_budget_store()?;
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let base = store.generation()?;
    let old = raw_row(&store, 0)?.expect("seeded row");
    let mut ops = inline_payload_ops(1, "b");
    ops.push(put_ops(2).remove(1));

    assert_page_validation(engine.transact_write(&transact(ops)), None);
    assert_eq!(store.generation()?, base);
    assert_eq!(raw_row(&store, 0)?.as_deref(), Some(old.as_ref()));
    assert!(raw_row(&store, 1)?.is_none());
    Ok(())
}

struct ProjectionBridge {
    store: Arc<Store>,
    attempts: AtomicUsize,
    approved: bool,
}

impl KvDurabilityPort for ProjectionBridge {
    fn commit_kv_ops(&self, _: u64, frame: &[u8]) -> Result<bool> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        let ops = decode_tkv1_ops(frame, &Tkv1Limits::default(), |_| true)?;
        // Force the typed error from the CoW page counter with the fixture's
        // small local limit, then return the approved projection outcome.
        self.store
            .local_cow_transaction_wait(std::time::Duration::from_secs(1), |tx| {
                for op in ops {
                    match op {
                        KvBatchOp::Put(key, value) => tx.put(key, value)?,
                        KvBatchOp::Delete(key) => tx.delete(key)?,
                        _ => panic!("fixture has no assertions"),
                    }
                }
                Ok(true)
            })
            .map_err(|error| {
                if self.approved && AppendedPageBudgetExceeded::from_error(&error).is_some() {
                    Error::outcome_unknown(error.to_string())
                } else {
                    error
                }
            })
    }
}

#[test]
fn page_budget_replicated_projection_error_is_returned_without_a_second_apply() -> Result<()> {
    for prefix_commits in [false, true] {
        let (_dir, store) = page_budget_store()?;
        let bridge = Arc::new(ProjectionBridge {
            store: Arc::clone(&store),
            attempts: AtomicUsize::new(0),
            approved: true,
        });
        let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone());
        let base = store.generation()?;
        let oversized = inline_payload_ops(1, "b").remove(0);
        let neighbor = put_ops(2).remove(1);
        let ops = if prefix_commits {
            vec![neighbor, oversized]
        } else {
            vec![oversized, neighbor]
        };

        let error = engine
            .batch_write(&batch(ops))
            .expect_err("replicated projection trip");
        assert!(matches!(error, Error::OutcomeUnknown(_)), "{error}");
        assert_eq!(
            bridge.attempts.load(Ordering::Relaxed),
            1 + usize::from(prefix_commits)
        );
        assert_eq!(store.generation()?, base + u64::from(prefix_commits));
        assert_eq!(raw_row(&store, 1)?.is_some(), prefix_commits);
    }
    Ok(())
}

#[test]
fn definite_replicated_page_rejection_splits_neighbors_and_maps_to_validation() -> Result<()> {
    let (_dir, store) = page_budget_store()?;
    let bridge = Arc::new(ProjectionBridge {
        store: Arc::clone(&store),
        attempts: AtomicUsize::new(0),
        approved: false,
    });
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge);
    let base = store.generation()?;
    let oversized = inline_payload_ops(1, "b").remove(0);
    assert_page_validation(
        engine.transact_write(&transact(vec![oversized.clone()])),
        None,
    );
    assert_eq!(store.generation()?, base);

    let mut ops = put_ops(3);
    ops[0] = ops[1].clone();
    ops[1] = oversized.clone();
    let response = engine.batch_write(&batch(ops))?;
    assert_eq!(response.unprocessed, batch(vec![oversized]).tables);
    assert_eq!(store.generation()?, base + 2);
    assert!(raw_row(&store, 1)?.is_some());
    assert!(raw_row(&store, 2)?.is_some());
    assert_page_validation(
        engine.batch_write(&BatchWriteReq {
            tables: response.unprocessed,
        }),
        Some("row-00"),
    );
    assert_eq!(store.generation()?, base + 2);
    Ok(())
}

#[derive(Default)]
struct PageBoundBridge {
    approvals: AtomicUsize,
}

impl KvDurabilityPort for PageBoundBridge {
    fn commit_kv_ops(&self, _: u64, frame: &[u8]) -> Result<bool> {
        let edits = decode_tkv1_ops(frame, &Tkv1Limits::default(), |_| true)?
            .into_iter()
            .filter_map(|op| match op {
                KvBatchOp::Put(key, value) => Some((key.len(), Some(value.len()))),
                KvBatchOp::Delete(key) => Some((key.len(), None)),
                KvBatchOp::AssertAbsent(_) | KvBatchOp::AssertEq(..) => None,
            });
        let bound = volume::tree::max_appended_pages(edits);
        assert!(bound <= volume::budget::MAX_WRITE_BYTES / volume::PAGE_BYTES);
        self.approvals.fetch_add(1, Ordering::Relaxed);
        Ok(false)
    }
}

#[test]
fn page_budget_accepts_maximum_size_batch_and_100_action_transaction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("max-batch.img"), 384 << 20)?,
        Limits::default(),
    )?);
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    engine.create_table(&simple_schema(TID, "max-batch", "pk", true))?;
    let bridge = Arc::new(PageBoundBridge::default());
    let engine = TableEngine::with_bridge_for_test(store, bridge.clone());

    let max_item_bytes = contracts::table::MAX_ITEM_BYTES;
    let ops: Vec<_> = (0..25)
        .map(|index| {
            let pk = format!("max-{index:02}");
            // The storage map charges four bytes for its entry count.
            let blob_len =
                max_item_bytes - (4 + "pk".len() + pk.len() + "sk".len() + 1 + "blob".len());
            BatchWriteOp::Put(Item::from([
                ("pk".into(), AttributeValue::S(pk)),
                ("sk".into(), AttributeValue::N("1".into())),
                ("blob".into(), AttributeValue::B(vec![index; blob_len])),
            ]))
        })
        .collect();
    assert!(engine.batch_write(&batch(ops))?.unprocessed.is_empty());
    assert_eq!(bridge.approvals.load(Ordering::Relaxed), 1);
    engine.transact_write(&transact(put_ops(100)))?;
    assert_eq!(bridge.approvals.load(Ordering::Relaxed), 2);
    Ok(())
}

#[test]
fn page_budget_does_not_reclassify_disk_full() -> Result<()> {
    let (_dir, store) = page_budget_store()?;
    let bridge = Arc::new(ChunkBridge {
        disk_full: true,
        ..ChunkBridge::default()
    });
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone());
    let base = store.generation()?;

    for error in [
        engine
            .batch_write(&batch(put_ops(2)))
            .expect_err("disk full"),
        engine
            .transact_write(&transact(put_ops(2)))
            .expect_err("disk full"),
    ] {
        assert!(matches!(error, Error::ResourceExhausted(message) if message == "disk full"));
    }
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 2);
    assert_eq!(store.generation()?, base);
    Ok(())
}

mod slab_probe;
