//! Branch isolation, LSI/Query/Scan overlay, Vector/Hybrid/MultiVector branch search,
//! `as_of_ms` time-travel, read-only guard, and reopen durability tests for `TableEngine`.

use crate::{
    engine::TableEngine,
    test_support::{
        branch_ctx, create_branch_meta, hybrid_req, open_store, put, scan_req, simple_schema, tkey,
        vec_req,
    },
};
use contracts::{
    branch::BranchSelector,
    table::{
        AttributeType, AttributeValue, DeleteItemReq, DistanceMetric, GetItemReq, Item,
        KeyAttribute, KeyCondition, LocalSecondaryIndex, MultiVectorIndexSpec, MultiVectorQueryReq,
        PayloadFieldType, PayloadIndexSpec, PayloadPredicate, PayloadValue, Projection, PutItemReq,
        QuantizationKind, QueryReq, ReturnValues, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, TableBranchContext, TableId, TableSchema, UpdateExpr, UpdateItemReq,
        VectorIndexSpec,
    },
};
use model::Error;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

fn branch_schema(id: TableId, name: &str) -> TableSchema {
    let mut s = simple_schema(id, name, "pk", true);
    s.lsis.push(LocalSecondaryIndex {
        name: "by-tag".into(),
        sort_key: KeyAttribute {
            name: "tag".into(),
            kind: AttributeType::String,
        },
        projection: Projection::All,
    });
    s.vector_indexes.push(VectorIndexSpec {
        name: "vec-idx".into(),
        vector_attr: "emb".into(),
        dimension: 4,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 4,
    });
    s.sparse_indexes.push(SparseIndexSpec {
        name: "bm25-idx".into(),
        attribute: "body".into(),
        metric: SparseMetric::Bm25 {
            k1_millis: 1200,
            b_millis: 750,
        },
        tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
    });
    s.payload_indexes.push(PayloadIndexSpec {
        name: "cat-idx".into(),
        attribute: "category".into(),
        field_type: PayloadFieldType::Keyword,
    });
    s.multi_vector_indexes.push(MultiVectorIndexSpec {
        name: "mv-idx".into(),
        attribute: "mv".into(),
        dimensions: 4,
        metric: DistanceMetric::Dot,
        compression: QuantizationKind::Float32,
    });
    s
}

fn bitem(pk: &str, sk: i64, tag: &str, body: &str, cat: &str, emb: [f32; 4]) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("body".into(), AttributeValue::S(body.into())),
        ("category".into(), AttributeValue::S(cat.into())),
        ("emb".into(), AttributeValue::V(emb.to_vec())),
        ("mv".into(), AttributeValue::MultiVector(vec![emb.to_vec()])),
    ])
}

fn get_br(
    e: &TableEngine,
    tid: TableId,
    pk: &str,
    sk: i64,
    ctx: Option<&TableBranchContext>,
) -> Option<Item> {
    e.get_item_branch(
        &GetItemReq {
            table_id: tid,
            key: tkey(pk, Some(sk)),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        },
        ctx,
    )
    .unwrap()
    .item
}
fn put_br(e: &TableEngine, tid: TableId, item: Item, ctx: Option<&TableBranchContext>) {
    e.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        },
        ctx,
    )
    .unwrap();
}

#[test]
fn branch_crud_inheritance_time_travel_search_isolation_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("branch.img");
    let (tid, ltid) = (TableId(7), TableId(8));
    {
        let store = open_store(&img);
        let clock = Arc::new(AtomicU64::new(1_000));
        let ck = Arc::clone(&clock);
        let engine = TableEngine::new_for_test(Arc::clone(&store))
            .with_clock(Arc::new(move || ck.load(Ordering::Relaxed)));
        engine.create_table(&branch_schema(tid, "orders")).unwrap();

        let main_ctx = branch_ctx("main", None);
        put_br(
            &engine,
            tid,
            bitem(
                "a1",
                1,
                "t1",
                "rust storage engine",
                "sys",
                [1.0, 0.0, 0.0, 0.0],
            ),
            Some(&main_ctx),
        );
        put_br(
            &engine,
            tid,
            bitem(
                "a1",
                2,
                "t2",
                "cloud distributed kv",
                "db",
                [0.0, 1.0, 0.0, 0.0],
            ),
            None,
        );
        put_br(
            &engine,
            tid,
            bitem("a1", 3, "t3", "main three", "sys", [0.0, 0.0, 1.0, 0.0]),
            None,
        );

        create_branch_meta(&store, "feat-a", None, "orders", None, 1_000);
        let fa = branch_ctx("feat-a", None);
        put_br(
            &engine,
            tid,
            bitem(
                "a1",
                2,
                "beta",
                "branch zero copy rust consensus",
                "sys",
                [0.99, 0.01, 0.0, 0.0],
            ),
            Some(&fa),
        );
        let mut big = bitem(
            "a1",
            4,
            "gamma",
            "large payload",
            "db",
            [0.0, 0.0, 0.0, 1.0],
        );
        big.insert("blob".into(), AttributeValue::S("X".repeat(60 * 1024)));
        put_br(&engine, tid, big, Some(&fa));
        engine
            .update_item_branch(
                &UpdateItemReq {
                    table_id: tid,
                    key: tkey("a1", Some(1)),
                    update: UpdateExpr {
                        expression: "SET body = :b".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":b".into(),
                            AttributeValue::S("branch one updated".into()),
                        )]),
                    },
                    condition: None,
                    return_values: ReturnValues::AllNew,
                },
                Some(&fa),
            )
            .unwrap();
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: tkey("a1", Some(3)),
                    condition: None,
                    return_values: ReturnValues::AllOld,
                },
                Some(&fa),
            )
            .unwrap();

        let mscan = engine.scan_branch(&scan_req(tid, 16), None).unwrap();
        assert_eq!(
            (mscan.items.len(), mscan.items[1].get("body")),
            (3, Some(&AttributeValue::S("cloud distributed kv".into())))
        );
        assert!(get_br(&engine, tid, "a1", 3, Some(&fa)).is_none());
        assert_eq!(
            get_br(&engine, tid, "a1", 4, Some(&fa))
                .unwrap()
                .get("blob"),
            Some(&AttributeValue::S("X".repeat(60 * 1024)))
        );

        // Nested child inheritance + LSI query overlay.
        create_branch_meta(&store, "feat-child", Some("feat-a"), "orders", None, 2_000);
        assert_eq!(
            get_br(&engine, tid, "a1", 2, Some(&branch_ctx("feat-child", None)))
                .unwrap()
                .get("body"),
            Some(&AttributeValue::S("branch zero copy rust consensus".into()))
        );
        let lsi = engine
            .query_branch(
                &QueryReq {
                    table_id: tid,
                    index_name: Some("by-tag".into()),
                    key_condition: KeyCondition {
                        expression: "pk = :pk".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":pk".into(),
                            AttributeValue::S("a1".into()),
                        )]),
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: false,
                    scan_index_forward: true,
                    limit: 16,
                    exclusive_start_key: None,
                },
                Some(&fa),
            )
            .unwrap();
        assert_eq!(lsi.items.len(), 3);

        // Vector + Hybrid + MultiVector branch isolation.
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: tkey("a1", Some(1)),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&fa),
            )
            .unwrap();
        let vq = vec_req(tid, "vec-idx", vec![1.0, 0.0, 0.0, 0.0], 2);
        assert_eq!(
            engine.vector_query_branch(&vq, Some(&fa)).unwrap().hits[0].key,
            tkey("a1", Some(2))
        );
        assert_eq!(
            engine.vector_query_branch(&vq, None).unwrap().hits[0].key,
            tkey("a1", Some(1))
        );
        let mut hq = hybrid_req(tid, 5);
        (
            hq.dense_index,
            hq.dense_vector,
            hq.sparse_index,
            hq.text_query,
            hq.payload_filter,
        ) = (
            Some("vec-idx".into()),
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            Some("bm25-idx".into()),
            Some("rust consensus".into()),
            Some(PayloadPredicate::Eq {
                attribute: "category".into(),
                value: PayloadValue::Keyword("sys".into()),
            }),
        );
        let hr = engine.hybrid_query_branch(&hq, Some(&fa)).unwrap();
        assert_eq!(
            (hr.items.len(), &hr.items[0].key),
            (1, &tkey("a1", Some(2)))
        );
        let mv = engine
            .multi_vector_query_branch(
                &MultiVectorQueryReq {
                    table_id: tid,
                    index_name: "mv-idx".into(),
                    query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    payload_filter: None,
                    top_k: 2,
                    consistent_read: false,
                    include_item: true,
                    explain: true,
                },
                Some(&fa),
            )
            .unwrap();
        assert_eq!(mv.items[0].key, tkey("a1", Some(2)));

        // Time-travel `as_of_ms` + read-only write guard.
        engine.create_table(&branch_schema(ltid, "ledger")).unwrap();
        put(
            &engine,
            ltid,
            bitem("p1", 1, "v1", "initial", "fin", [1.0, 0.0, 0.0, 0.0]),
        )
        .unwrap();
        engine.record_branch_timestamp(1_000).unwrap();
        clock.store(2_000, Ordering::Relaxed);
        put(
            &engine,
            ltid,
            bitem("p1", 1, "v2", "second", "fin", [0.0, 1.0, 0.0, 0.0]),
        )
        .unwrap();
        assert_eq!(
            get_br(
                &engine,
                ltid,
                "p1",
                1,
                Some(&branch_ctx("main", Some(1_000)))
            )
            .unwrap()
            .get("body"),
            Some(&AttributeValue::S("initial".into()))
        );
        assert_eq!(
            get_br(&engine, ltid, "p1", 1, None).unwrap().get("body"),
            Some(&AttributeValue::S("second".into()))
        );
        create_branch_meta(&store, "ro-br", None, "ledger", None, 2_000);
        let err = engine
            .put_item_selector(
                &PutItemReq {
                    table_id: ltid,
                    item: bitem("p1", 2, "x", "bad", "fin", [1.0, 0.0, 0.0, 0.0]),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&BranchSelector {
                    branch_name: Some("ro-br".into()),
                    as_of_ms: Some(1_000),
                }),
            )
            .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
    }

    // Reopen durability.
    let engine = TableEngine::new_for_test(open_store(&img));
    assert!(get_br(&engine, tid, "a1", 2, Some(&branch_ctx("feat-a", None))).is_some());
}

#[test]
fn cow_branch_overlay_timestamp_and_preimage_writes_invoke_bridge_and_fail_closed_when_fenced()
-> model::Result<()> {
    use crate::engine::KvDurabilityPort;
    use parking_lot::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    struct FencingBranchBridge {
        store: Arc<volume::Store>,
        fenced: AtomicBool,
        fail_commit: AtomicBool,
        before_writes: AtomicU64,
        after_commits: AtomicU64,
        commits: Mutex<Vec<(TableId, Vec<u8>)>>,
    }

    impl FencingBranchBridge {
        fn new(store: Arc<volume::Store>) -> Self {
            Self {
                store,
                fenced: AtomicBool::new(false),
                fail_commit: AtomicBool::new(false),
                before_writes: AtomicU64::new(0),
                after_commits: AtomicU64::new(0),
                commits: Mutex::new(Vec::new()),
            }
        }

        fn reset(&self) {
            self.before_writes.store(0, Ordering::Relaxed);
            self.after_commits.store(0, Ordering::Relaxed);
            self.commits.lock().clear();
        }
    }

    impl KvDurabilityPort for FencingBranchBridge {
        fn before_write(&self, _scope_id: u64) -> model::Result<()> {
            self.before_writes.fetch_add(1, Ordering::Relaxed);
            if self.fenced.load(Ordering::Acquire) {
                return Err(Error::OutcomeUnknown("bridge fenced".into()));
            }
            Ok(())
        }

        fn commit_kv_ops(&self, scope_id: u64, buf: &[u8]) -> model::Result<bool> {
            let table_id = TableId(scope_id);
            if self.fenced.load(Ordering::Acquire) || self.fail_commit.load(Ordering::Acquire) {
                return Err(Error::OutcomeUnknown("quorum unavailable".into()));
            }
            assert_eq!(&buf[..4], b"TKV1");
            let u32_at = |p: usize| u32::from_be_bytes(buf[p..p + 4].try_into().unwrap());
            let (count, mut pos) = (u32_at(4) as usize, 8usize);
            let mut ops = Vec::with_capacity(count);
            for _ in 0..count {
                let tag = buf[pos];
                let klen = u32_at(pos + 1) as usize;
                let key = buf[pos + 5..pos + 5 + klen].to_vec();
                pos += 5 + klen;
                match tag {
                    1 => {
                        let vl = u32_at(pos) as usize;
                        ops.push((true, key, buf[pos + 4..pos + 4 + vl].to_vec()));
                        pos += 4 + vl;
                    }
                    2 => ops.push((false, key, Vec::new())),
                    other => panic!("unexpected TKV1 tag {other}"),
                }
            }
            assert_eq!(pos, buf.len());
            self.store.transaction_wait(Duration::from_secs(5), |tx| {
                for (is_put, k, p) in &ops {
                    if *is_put {
                        tx.put(k, p)?;
                    } else {
                        tx.delete(k)?;
                    }
                }
                Ok(())
            })?;
            self.commits.lock().push((table_id, buf.to_vec()));
            Ok(true)
        }

        fn after_commit(&self, _scope_id: u64, _gen: u64) -> model::Result<()> {
            self.after_commits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("branch-bridge.img"));
    let bridge = Arc::new(FencingBranchBridge::new(Arc::clone(&store)));
    let clock = Arc::new(AtomicU64::new(1_000));
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone()).with_clock(
        Arc::new({
            let c = Arc::clone(&clock);
            move || c.load(Ordering::Relaxed)
        }),
    );

    let tid = TableId(601);
    engine.create_table(&branch_schema(tid, "bridge-branch"))?;
    put(
        &engine,
        tid,
        bitem("p1", 1, "t1", "main-v1", "fin", [1.0, 0.0, 0.0, 0.0]),
    )?;

    bridge.reset();
    let ts_gen = engine.record_branch_timestamp(1_000)?;
    assert_eq!(
        (
            bridge.before_writes.load(Ordering::Relaxed),
            bridge.commits.lock().len(),
            bridge.after_commits.load(Ordering::Relaxed),
        ),
        (1, 1, 1)
    );
    assert!(
        bridge.commits.lock()[0]
            .1
            .windows(branch::keys::TS.len())
            .any(|w| w == branch::keys::TS)
    );

    create_branch_meta(&store, "feat-br", None, "bridge-branch", None, 1_000);
    let bctx = branch_ctx("feat-br", None);

    // Branch overlay put/update/delete all invoke DurabilityBridge.
    bridge.reset();
    engine.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: bitem("p1", 2, "t2", "br-v1", "fin", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&bctx),
    )?;
    engine.update_item_branch(
        &UpdateItemReq {
            table_id: tid,
            key: tkey("p1", Some(2)),
            update: UpdateExpr {
                expression: "SET body = :b".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":b".into(),
                    AttributeValue::S("br-v2".into()),
                )]),
            },
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&bctx),
    )?;
    engine.delete_item_branch(
        &DeleteItemReq {
            table_id: tid,
            key: tkey("p1", Some(2)),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&bctx),
    )?;
    assert_eq!(
        (
            bridge.before_writes.load(Ordering::Relaxed),
            bridge.commits.lock().len(),
            bridge.after_commits.load(Ordering::Relaxed),
        ),
        (3, 3, 3)
    );
    assert!(
        bridge.commits.lock()[0]
            .1
            .windows(branch::keys::OVERLAY.len())
            .any(|w| w == branch::keys::OVERLAY)
    );

    // Main overwrite while branch/timestamp exist stages pre-images atomically in the SAME TKV1 commit.
    bridge.reset();
    clock.store(2_000, Ordering::Relaxed);
    put(
        &engine,
        tid,
        bitem("p1", 1, "t1", "main-v2", "fin", [0.0, 1.0, 0.0, 0.0]),
    )?;
    assert_eq!(bridge.commits.lock().len(), 1);
    assert!(
        bridge.commits.lock()[0]
            .1
            .windows(branch::keys::HIST.len())
            .any(|w| w == branch::keys::HIST),
        "expected \\x82branch_hist/ pre-image inside main write TKV1 batch"
    );
    assert!(
        bridge.commits.lock()[0]
            .1
            .windows(branch::keys::HIST_GEN.len())
            .any(|w| w == branch::keys::HIST_GEN),
        "expected \\x82branch_hgen/ change entry inside same main write TKV1 batch"
    );
    assert_eq!(
        get_br(
            &engine,
            tid,
            "p1",
            1,
            Some(&branch_ctx("main", Some(1_000)))
        )
        .unwrap()
        .get("body"),
        Some(&AttributeValue::S("main-v1".into()))
    );
    assert!(ts_gen > 0);

    // Fencing the bridge rejects timestamp, branch overlay writes, and main pre-image writes fail-closed.
    bridge.fenced.store(true, Ordering::Release);
    assert!(matches!(
        engine.record_branch_timestamp(3_000),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        engine.put_item_branch(
            &PutItemReq {
                table_id: tid,
                item: bitem("p1", 3, "t3", "blocked", "fin", [1.0, 0.0, 0.0, 0.0]),
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&bctx),
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        engine.update_item_branch(
            &UpdateItemReq {
                table_id: tid,
                key: tkey("p1", Some(1)),
                update: UpdateExpr {
                    expression: "SET body = :b".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":b".into(),
                        AttributeValue::S("blocked".into()),
                    )]),
                },
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&bctx),
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        engine.delete_item_branch(
            &DeleteItemReq {
                table_id: tid,
                key: tkey("p1", Some(1)),
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&bctx),
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        put(
            &engine,
            tid,
            bitem("p1", 1, "t1", "fenced-main", "fin", [1.0, 0.0, 0.0, 0.0]),
        ),
        Err(Error::OutcomeUnknown(_))
    ));

    // Failing at commit_kv_ops after pre-image staging leaks ZERO pre-images or main changes.
    bridge.fenced.store(false, Ordering::Release);
    bridge.fail_commit.store(true, Ordering::Release);
    let gen_before_fail = store.generation()?;
    assert!(matches!(
        put(
            &engine,
            tid,
            bitem("p1", 1, "t1", "leaked-main", "fin", [1.0, 0.0, 0.0, 0.0]),
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(store.generation()?, gen_before_fail);
    assert_eq!(
        get_br(&engine, tid, "p1", 1, None).unwrap().get("body"),
        Some(&AttributeValue::S("main-v2".into()))
    );
    assert!(get_br(&engine, tid, "p1", 3, Some(&bctx)).is_none());
    Ok(())
}

#[test]
fn deleted_timestamp_hint_does_not_start_table_history() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("deleted-ts.img"));
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let tid = TableId(604);
    engine.create_table(&branch_schema(tid, "deleted-ts"))?;

    // A deleted timestamp still matches the tree Bloom filter while the WAL
    // tombstone masks it. The hint alone must never start retaining history.
    let ts = branch::keys::branch_ts_key(500, 1);
    store.commit_kv_ops(
        &[volume::KvOp::Put(&ts, &1u64.to_be_bytes())],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    store.flush_delta_overlay()?;
    store.commit_kv_ops(
        &[volume::KvOp::Delete(&ts)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let snap = store.snapshot()?;
    assert!(snap.may_contain_prefix(branch::keys::TS));
    assert!(
        snap.scan_prefix(branch::keys::TS, None, 1)?
            .entries
            .is_empty()
    );
    drop(snap);

    put(
        &engine,
        tid,
        bitem("p1", 1, "t1", "v1", "fin", [1.0, 0.0, 0.0, 0.0]),
    )?;
    let snap = store.snapshot()?;
    for prefix in [branch::keys::HIST, branch::keys::HIST_GEN, branch::keys::TS] {
        assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
    }
    assert!(!branch::is_history_index_ready(&snap)?);
    Ok(())
}

#[test]
fn table_branch_history_index_zero_overhead_unbranched_backfill_and_gc() -> model::Result<()> {
    struct FencedOnlyBridge;
    impl contracts::storage::KvDurabilityPort for FencedOnlyBridge {
        fn before_write(&self, _scope_id: u64) -> model::Result<()> {
            Err(Error::OutcomeUnknown("fenced".into()))
        }
        fn commit_kv_ops(&self, _scope_id: u64, _payload: &[u8]) -> model::Result<bool> {
            Err(Error::OutcomeUnknown("fenced".into()))
        }
        fn after_commit(&self, _scope_id: u64, _gen: u64) -> model::Result<()> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("tbl-hgen.img"));
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let tid = TableId(602);
    engine.create_table(&branch_schema(tid, "tbl-hgen"))?;

    // 1. Unbranched writes must write ZERO `_hist`, `hist_gen/`, or marker keys.
    put(
        &engine,
        tid,
        bitem("p1", 1, "t1", "v1", "fin", [1.0, 0.0, 0.0, 0.0]),
    )?;
    let snap = store.snapshot()?;
    assert!(!snap.may_contain_prefix(branch::keys::HIST));
    assert!(!snap.may_contain_prefix(branch::keys::HIST_GEN));
    assert!(!branch::is_history_index_ready(&snap)?);
    assert!(!branch::needs_history_index_backfill(&snap)?);
    drop(snap);

    // 2. Recording a branch timestamp stamps the marker and enables atomic `_hist`+`hist_gen/` writes.
    let base_gen = engine.record_branch_timestamp(1_000)?;
    put(
        &engine,
        tid,
        bitem("p1", 1, "t1", "v2", "fin", [0.0, 1.0, 0.0, 0.0]),
    )?;
    engine.delete_item_branch(
        &DeleteItemReq {
            table_id: tid,
            key: tkey("p1", Some(1)),
            condition: None,
            return_values: ReturnValues::None,
        },
        None,
    )?;

    let tbl_pfx = crate::keys::row_prefix(tid)?;
    let (page, stats) = engine.changed_since_counted(Some(&tbl_pfx), base_gen, None, 64)?;
    assert_eq!(page.keys.len(), 2);
    assert_eq!(page.keys[0].change, branch::keys::HistoryChangeKind::Put);
    assert_eq!(page.keys[1].change, branch::keys::HistoryChangeKind::Delete);
    assert_eq!(stats.seeks, 1);

    // 3. While timestamp 1_000 is retained (even with zero branch pins), `prune_unpinned_branch_history`
    //    must preserve the post-timestamp history required for `as_of(1_000)` reads.
    assert_eq!(engine.prune_unpinned_branch_history()?, 0);
    // Explicit `prune_branch_history_through(None)` prunes Table `_hist` and `hist_gen/` to zero.
    let pruned = engine.prune_branch_history_through(None)?;
    assert!(pruned >= 2);
    let snap = store.snapshot()?;
    assert!(
        !snap.may_contain_prefix(branch::keys::HIST)
            || snap
                .scan_prefix(branch::keys::HIST, None, 1)?
                .entries
                .is_empty()
    );
    assert!(
        !snap.may_contain_prefix(branch::keys::HIST_GEN)
            || snap
                .scan_prefix(branch::keys::HIST_GEN, None, 1)?
                .entries
                .is_empty()
    );
    drop(snap);

    // 4. Open-triggered backfill on a store with legacy `_hist` and no marker:
    //    when fenced, `changed_since` fails closed with BranchHistoryIndexPending;
    //    when opened unfenced, backfill populates `hist_gen/` and sets the marker.
    let legacy_key = crate::keys::row_key(tid, &tkey("p9", Some(9)))?;
    let legacy_hk = branch::keys::branch_hist_key(&legacy_key, 999)?;
    store.commit_kv_ops(
        &[
            volume::KvOp::Delete(branch::keys::HIST_GEN_MARKER),
            volume::KvOp::Put(&legacy_hk, &[branch::keys::OVERLAY_TOMBSTONE]),
            volume::KvOp::Put(&legacy_key, b"legacy-live"),
        ],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    let fenced_engine =
        TableEngine::with_bridge_for_test(Arc::clone(&store), Arc::new(FencedOnlyBridge));
    let pending_err = fenced_engine
        .changed_since(Some(&tbl_pfx), 0, None, 16)
        .unwrap_err();
    assert!(branch::is_branch_history_index_pending(&pending_err));

    let reopened = TableEngine::new_for_test(Arc::clone(&store));
    let backfilled = reopened.changed_since(Some(&tbl_pfx), 0, None, 16)?;
    assert_eq!(backfilled.keys.len(), 1);
    assert_eq!(backfilled.keys[0].generation, 999);
    assert_eq!(backfilled.keys[0].key, legacy_key);
    assert_eq!(
        backfilled.keys[0].change,
        branch::keys::HistoryChangeKind::Put
    );
    Ok(())
}

#[test]
fn table_timestamp_only_as_of_read_survives_prune_and_reopen() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("tbl-ts-prune-reopen.img");
    let tid = TableId(603);
    let rdb_key = b"\x83rdb/r\x00\x00\x00\x01\x00\x00\x00\x01row1".to_vec();

    {
        let store = open_store(&img);
        let clock = Arc::new(AtomicU64::new(1_000));
        let clock_c = Arc::clone(&clock);
        let engine = TableEngine::new_for_test(Arc::clone(&store))
            .with_clock(Arc::new(move || clock_c.load(Ordering::Relaxed)));
        engine.create_table(&branch_schema(tid, "tbl-ts-retain"))?;

        // Write initial row before recording any branch pin or timestamp.
        put(
            &engine,
            tid,
            bitem("p1", 1, "t1", "historical-v1", "fin", [1.0, 0.0, 0.0, 0.0]),
        )?;

        // Seed an older Table pre-image (gen 1, before our retained timestamp) and a foreign RDB
        // history entry (gen 1) to verify `prune_unpinned_branch_history` prunes ONLY pre-timestamp
        // Table history while leaving both post-timestamp Table history and RDB history intact.
        let older_tbl_key = crate::keys::row_key(tid, &tkey("old", Some(1)))?;
        let (old_tbl_hk, old_tbl_hgk) = branch::keys::branch_hist_pair_keys(&older_tbl_key, 1)?;
        let (rdb_hk, rdb_hgk) = branch::keys::branch_hist_pair_keys(&rdb_key, 1)?;
        store.commit_kv_ops(
            &[
                volume::KvOp::Put(&old_tbl_hk, &[branch::keys::OVERLAY_TOMBSTONE]),
                volume::KvOp::Put(&old_tbl_hgk, &branch::keys::HistoryChangeKind::Put.encode()),
                volume::KvOp::Put(&rdb_hk, &branch::keys::encode_live_value(b"rdb-toast-row")?),
                volume::KvOp::Put(&rdb_hgk, &branch::keys::HistoryChangeKind::Put.encode()),
                volume::KvOp::Put(
                    branch::keys::HIST_GEN_MARKER,
                    &branch::keys::HIST_GEN_MARKER_VALUE,
                ),
            ],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )?;

        // Record timestamp 1_000 WITHOUT any branch pin.
        let ts_gen = engine.record_branch_timestamp(1_000)?;
        assert!(ts_gen > 1);
        assert!(
            !store.snapshot()?.may_contain_prefix(branch::keys::PIN),
            "test requires timestamp-only retention with zero branch pins"
        );

        // Mutate the row twice after timestamp 1_000.
        clock.store(2_000, Ordering::Relaxed);
        put(
            &engine,
            tid,
            bitem("p1", 1, "t2", "middle-v2", "fin", [0.0, 1.0, 0.0, 0.0]),
        )?;
        clock.store(3_000, Ordering::Relaxed);
        put(
            &engine,
            tid,
            bitem("p1", 1, "t3", "current-v3", "fin", [0.0, 0.0, 1.0, 0.0]),
        )?;

        // Prune unpinned Table history: pre-timestamp Table entry (gen 1) is pruned, while
        // post-timestamp Table pre-images AND foreign RDB history survive.
        let pruned = engine.prune_unpinned_branch_history()?;
        assert_eq!(pruned, 1, "only pre-timestamp Table history may be pruned");

        let snap = store.snapshot()?;
        assert!(snap.get(&old_tbl_hk)?.is_none());
        assert!(snap.get(&old_tbl_hgk)?.is_none());
        assert!(
            snap.get(&rdb_hk)?.is_some() && snap.get(&rdb_hgk)?.is_some(),
            "Table GC must never prune RDB-owned history"
        );
    }

    // Reopen from disk and verify timestamp-only as-of reads still return historical values.
    let reopened_store = open_store(&img);
    let reopened = TableEngine::new_for_test(reopened_store);
    assert_eq!(
        get_br(
            &reopened,
            tid,
            "p1",
            1,
            Some(&branch_ctx("main", Some(1_000)))
        )
        .expect("historical row at ts=1_000 must exist after prune and reopen")
        .get("body"),
        Some(&AttributeValue::S("historical-v1".into()))
    );
    assert_eq!(
        get_br(
            &reopened,
            tid,
            "p1",
            1,
            Some(&branch_ctx("main", Some(2_000)))
        )
        .expect("historical row at ts=2_000 must exist after prune and reopen")
        .get("body"),
        Some(&AttributeValue::S("middle-v2".into()))
    );
    assert_eq!(
        get_br(&reopened, tid, "p1", 1, None)
            .expect("current row must exist")
            .get("body"),
        Some(&AttributeValue::S("current-v3".into()))
    );
    Ok(())
}
