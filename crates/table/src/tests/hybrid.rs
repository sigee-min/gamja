use crate::{
    engine::{TableEngine, hybrid::codec::ColdSparseManifest},
    keys,
    test_support::{
        del, get, hybrid_req, hybrid_schema, make_hybrid_item, put, temp_store, tkey, vec_req,
    },
    workers::SpfreshMaintainer,
};
use contracts::table::TABLE_KEY_PREFIX;
use contracts::table::{
    AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, ConditionExpr, DistanceMetric,
    ExecutionPath, FusionStrategy, HybridQueryReq, KeyScalar, MultiVectorQueryReq,
    PayloadPredicate, PayloadValue, PutItemReq, ReturnValues, TableId, TablePort,
    TransactWriteAction, TransactWriteReq, UpdateExpr, UpdateItemReq, VectorSearchPort,
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};

fn seed_haystack(e: &TableEngine, tid: TableId, total: usize, pk: &str, step: f32) -> Result<()> {
    for st in (0..total).step_by(20) {
        let ops = (st..(st + 20).min(total))
            .map(|i| {
                let (needle, a) = (i < 3, i as f32 * step);
                let (cat, body) = if needle {
                    ("needle", "needle rare signal")
                } else {
                    ("haystack", "haystack common bulk document")
                };
                BatchWriteOp::Put(make_hybrid_item(
                    pk,
                    i as i64,
                    [a.cos(), a.sin(), 0.1, 0.0],
                    body,
                    vec![(1, 1.0), (2, if needle { 3.0 } else { 0.5 })],
                    cat,
                    i as i64,
                    true,
                    &[cat],
                ))
            })
            .collect();
        e.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }
    Ok(())
}

fn mk_hyb(
    tid: TableId,
    dense: bool,
    sp: Option<&str>,
    cat: Option<&str>,
    fus: FusionStrategy,
    inc: bool,
) -> HybridQueryReq {
    HybridQueryReq {
        table_id: tid,
        dense_index: dense.then(|| "dense_idx".into()),
        dense_vector: dense.then(|| vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: sp.map(|_| "bm25_idx".into()),
        sparse_vector: None,
        text_query: sp.map(str::to_owned),
        fusion: fus,
        payload_filter: cat.map(|c| PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword(c.into()),
        }),
        top_k: 4,
        nprobe: dense.then_some(4),
        ef_search: None,
        consistent_read: false,
        include_item: inc,
        explain: true,
    }
}

#[test]
fn hybrid_atomic_crud_cjk_sv_multivec_and_reopen_durability() -> Result<()> {
    let (_dir, store) = temp_store("hybrid-crud.img", 32 << 20)?;
    let tid = TableId(701);
    {
        let e = TableEngine::new_for_test(store.clone());
        e.create_table(&hybrid_schema(tid, "hybrid-crud"))?;
        put(
            &e,
            tid,
            make_hybrid_item(
                "doc",
                1,
                [1.0, 0.0, 0.0, 0.0],
                "서울역 고속철도 rust storage engine",
                vec![(10, 2.5), (20, 0.8)],
                "tech",
                120,
                true,
                &["rust", "storage"],
            ),
        )?;
        e.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(make_hybrid_item(
                        "doc",
                        2,
                        [0.0, 1.0, 0.0, 0.0],
                        "東京タワー 展望台 python web",
                        vec![(10, 0.2), (30, 3.0)],
                        "travel",
                        50,
                        false,
                        &["travel"],
                    )),
                    BatchWriteOp::Put(make_hybrid_item(
                        "doc",
                        3,
                        [0.7, 0.7, 0.0, 0.0],
                        "rust async nvme storage 東京タワー",
                        vec![(20, 1.9), (30, 1.1)],
                        "tech",
                        200,
                        true,
                        &["rust", "nvme"],
                    )),
                ],
            }],
        })?;
        assert!(matches!(
            e.put_item(&PutItemReq {
                table_id: tid,
                item: make_hybrid_item(
                    "doc",
                    99,
                    [0.0, 0.0, 1.0, 0.0],
                    "x",
                    vec![(99, 9.0)],
                    "b",
                    1,
                    true,
                    &["b"]
                ),
                condition: Some(ConditionExpr {
                    expression: "attribute_exists(pk)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new()
                }),
                return_values: ReturnValues::None,
            }),
            Err(Error::Conflict(_))
        ));
        let mut sc = 0usize;
        let pfx = keys::sparse_extent_index_prefix(tid, keys::deterministic_index_id("bm25_idx"))?;
        crate::engine::store_io::scan_snapshot_prefix(
            &store.snapshot()?,
            &pfx,
            None,
            true,
            |k, _| {
                assert!(k.starts_with(TABLE_KEY_PREFIX));
                sc += 1;
                Ok(true)
            },
        )?;
        assert!(sc > 0);
        let uv = BTreeMap::from([
            (":b".into(), AttributeValue::S("東京タワー updated".into())),
            (":p".into(), AttributeValue::N("75".into())),
        ]);
        e.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("doc", Some(2)),
            update: UpdateExpr {
                expression: "SET body = :b, price = :p".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: uv,
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        e.transact_write(&TransactWriteReq {
            client_request_token: Some("htx-1".into()),
            items: vec![
                TransactWriteAction::Put {
                    table_id: tid,
                    item: make_hybrid_item(
                        "doc",
                        4,
                        [0.0, 0.0, 0.0, 1.0],
                        "distributed storage consensus",
                        vec![(40, 2.0)],
                        "sys",
                        300,
                        true,
                        &["consensus"],
                    ),
                    condition: None,
                }
                .into(),
            ],
        })?;
        del(&e, tid, tkey("doc", Some(2)))?;
    }

    let e = TableEngine::new_for_test(store.clone());
    let mut cjk = hybrid_req(tid, 3);
    (
        cjk.dense_index,
        cjk.dense_vector,
        cjk.sparse_index,
        cjk.text_query,
        cjk.nprobe,
    ) = (
        Some("dense_idx".into()),
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        Some("bm25_idx".into()),
        Some("서울역 rust".into()),
        Some(4),
    );
    let cr = e.hybrid_query(&cjk)?;
    assert_eq!(
        (&cr.items[0].key.sk, cr.plan.unwrap().execution_path),
        (
            &Some(KeyScalar::Number("1".into())),
            ExecutionPath::HybridRrf
        )
    );

    let mut sv = hybrid_req(tid, 5);
    (
        sv.dense_index,
        sv.dense_vector,
        sv.sparse_index,
        sv.sparse_vector,
        sv.nprobe,
    ) = (
        Some("dense_idx".into()),
        Some(vec![0.7, 0.7, 0.0, 0.0]),
        Some("splade_idx".into()),
        Some(vec![(20, 1.0), (30, 1.0)]),
        Some(4),
    );
    sv.fusion = FusionStrategy::WeightedLinear {
        dense_weight: 0.4,
        sparse_weight: 0.6,
    };
    sv.payload_filter = Some(PayloadPredicate::And(vec![
        PayloadPredicate::BoolEq {
            attribute: "active".into(),
            value: true,
        },
        PayloadPredicate::Range {
            attribute: "price".into(),
            min: Some(150.0),
            max: Some(250.0),
        },
    ]));
    let sr = e.hybrid_query(&sv)?;
    assert_eq!(
        (
            sr.items.len(),
            &sr.items[0].key.sk,
            sr.plan.unwrap().execution_path
        ),
        (
            1,
            &Some(KeyScalar::Number("3".into())),
            ExecutionPath::PayloadPreFilterExact
        )
    );

    let mv1 = e.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_f32".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
        payload_filter: Some(PayloadPredicate::TagContainsAny {
            attribute: "tags".into(),
            tags: vec!["rust".into()],
        }),
        top_k: 5,
        consistent_read: false,
        include_item: false,
        explain: true,
    })?;
    assert_eq!(
        (
            mv1.items.len(),
            &mv1.items[0].key.sk,
            mv1.plan.unwrap().execution_path
        ),
        (
            2,
            &Some(KeyScalar::Number("1".into())),
            ExecutionPath::MultiVectorMaxSim
        )
    );

    let mv2 = e.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_rq4".into(),
        query_vectors: vec![
            vec![0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0],
            vec![0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
        ],
        payload_filter: None,
        top_k: 5,
        consistent_read: false,
        include_item: false,
        explain: false,
    })?;
    assert_eq!(
        (mv2.items.len(), &mv2.items[0].key.sk),
        (3, &Some(KeyScalar::Number("4".into())))
    );

    e.delete_table(tid)?;
    let snap = store.snapshot()?;
    let mut left = 0;
    for pfx in [
        keys::sparse_extent_table_prefix(tid)?,
        keys::mv_extent_table_prefix(tid)?,
    ] {
        crate::engine::store_io::scan_snapshot_prefix(&snap, &pfx, None, true, |_, _| {
            left += 1;
            Ok(true)
        })?;
    }
    assert_eq!(left, 0);
    let _ = ColdSparseManifest::meta_key(tid, 1)?;
    Ok(())
}

#[test]
fn payload_optimizer_zero_hydration_and_scratch_reuse() -> Result<()> {
    let (_dir, store) = temp_store("zero-hyd.img", 64 << 20)?;
    let e = TableEngine::new_for_test(store);
    let tid = TableId(703);
    e.create_table(&hybrid_schema(tid, "opt-hyd"))?;
    seed_haystack(&e, tid, 350, "z", 0.02)?;

    let h0 = e.atomic_vector_perf_metrics().item_hydration_reads();
    let pre = e.hybrid_query(&mk_hyb(
        tid,
        true,
        Some("needle"),
        Some("needle"),
        FusionStrategy::Rrf { k: 60 },
        false,
    ))?;
    assert_eq!(
        (
            pre.items.len(),
            pre.plan.unwrap().execution_path,
            e.atomic_vector_perf_metrics().item_hydration_reads()
        ),
        (3, ExecutionPath::PayloadPreFilterExact, h0)
    );

    SpfreshMaintainer::new(&e).maintain_once(tid, "dense_idx")?;
    let rrf = FusionStrategy::Rrf { k: 60 };
    let lin = FusionStrategy::WeightedLinear {
        dense_weight: 0.5,
        sparse_weight: 0.5,
    };
    for (d, sp, cat, fus, exp) in [
        (true, None, None, rrf, ExecutionPath::DenseOnly),
        (
            false,
            Some("needle rare"),
            None,
            rrf,
            ExecutionPath::SparseWand,
        ),
        (
            true,
            Some("haystack common"),
            None,
            rrf,
            ExecutionPath::HybridRrf,
        ),
        (
            true,
            Some("haystack common"),
            None,
            lin,
            ExecutionPath::HybridLinear,
        ),
        (
            true,
            Some("needle"),
            Some("needle"),
            rrf,
            ExecutionPath::PayloadPreFilterExact,
        ),
        (
            true,
            Some("haystack"),
            Some("haystack"),
            rrf,
            ExecutionPath::PostFilterIvfBitmap,
        ),
    ] {
        let _ = e.hybrid_query(&mk_hyb(tid, d, sp, cat, fus, false))?;
        // Both modes check row visibility. Only the payload path counts as hydration.
        let h0 = e.atomic_vector_perf_metrics().item_hydration_reads();
        let no_it = e.hybrid_query(&mk_hyb(tid, d, sp, cat, fus, false))?;
        assert_eq!(
            (
                e.atomic_vector_perf_metrics().item_hydration_reads(),
                no_it.plan.unwrap().execution_path
            ),
            (h0, exp)
        );
        assert!(!no_it.items.is_empty() && no_it.items.iter().all(|h| h.item.is_none()));
        let yes_it = e.hybrid_query(&mk_hyb(tid, d, sp, cat, fus, true))?;
        assert_eq!(yes_it.items.len(), no_it.items.len());
        assert_eq!(
            e.atomic_vector_perf_metrics().item_hydration_reads() - h0,
            yes_it.items.len() as u64
        );
        for (key_only, hydrated) in no_it.items.iter().zip(&yes_it.items) {
            assert_eq!(key_only.key, hydrated.key);
            let expected = get(&e, tid, key_only.key.clone(), false)?.expect("seeded row exists");
            assert_eq!(hydrated.item.as_ref(), Some(&expected));
        }
    }

    for filt in [false, true] {
        let mv = |inc| MultiVectorQueryReq {
            table_id: tid,
            index_name: "mv_f32".into(),
            query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
            payload_filter: filt.then(|| PayloadPredicate::Eq {
                attribute: "category".into(),
                value: PayloadValue::Keyword("needle".into()),
            }),
            top_k: 4,
            consistent_read: false,
            include_item: inc,
            explain: true,
        };
        let _ = e.multi_vector_query(&mv(false))?;
        let h0 = e.atomic_vector_perf_metrics().item_hydration_reads();
        let no_it = e.multi_vector_query(&mv(false))?;
        assert!(
            e.atomic_vector_perf_metrics().item_hydration_reads() == h0
                && !no_it.items.is_empty()
                && no_it.items.iter().all(|h| h.item.is_none())
        );
        let yes_it = e.multi_vector_query(&mv(true))?;
        assert_eq!(
            e.atomic_vector_perf_metrics().item_hydration_reads() - h0,
            yes_it.items.len() as u64
        );
    }
    let (wb, mb) = crate::engine::hybrid_search::hybrid_scratch_reserved_bytes();
    assert!(wb > 0 && mb > 0);
    Ok(())
}

#[test]
fn spfresh_cascade_telemetry_and_concurrent_microbatch_gemm() -> Result<()> {
    let (_dir, store) = temp_store("cascade.img", 64 << 20)?;
    let e = Arc::new(TableEngine::new_for_test(store));
    let tid = TableId(777);
    let mut s = hybrid_schema(tid, "cascade");
    (s.vector_indexes[0].dimension, s.vector_indexes[0].metric) = (64, DistanceMetric::L2);
    s.multi_vector_indexes.clear();
    s.sparse_indexes.clear();
    s.payload_indexes.clear();
    e.create_table(&s)?;

    let mut st = 0x507A_CA5C_A0DE_0001u64;
    let mut next = || {
        st = st.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((st >> 40) as f32) / ((1u32 << 24) as f32) - 0.5
    };
    let mut vecs = Vec::with_capacity(512);
    for base in (0..512usize).step_by(25) {
        let ops = (base..(base + 25).min(512))
            .map(|i| {
                let v: Vec<f32> = (0..64)
                    .map(|d| (if d == (i % 4) * 16 { 4.0 } else { 0.0 }) + next() * 0.35)
                    .collect();
                vecs.push(v.clone());
                BatchWriteOp::Put(BTreeMap::from([
                    ("pk".into(), AttributeValue::S("v".into())),
                    ("sk".into(), AttributeValue::N(i.to_string())),
                    ("emb".into(), AttributeValue::V(v)),
                ]))
            })
            .collect();
        e.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }
    SpfreshMaintainer::new(&e).maintain_once(tid, "dense_idx")?;

    let qs: Vec<_> = (0..16).map(|i| vecs[i * 17].clone()).collect();
    let mk_v = move |q| {
        let mut r = vec_req(tid, "dense_idx", q, 10);
        (r.nprobe, r.oversample, r.include_item) = (Some(4), Some(4), false);
        r
    };
    let exp: Vec<_> = qs
        .iter()
        .map(|q| e.vector_query(&mk_v(q.clone())).unwrap().hits)
        .collect();
    let p = e.vector_perf_metrics();
    assert!(
        p.cascade_stage1_screened_total > 0
            && p.cascade_stage1_kept_total < p.cascade_stage1_screened_total
            && p.cascade_rerank_early_stopped_total > 0
            && p.microbatch_bypassed_total == 16
            && p.microbatch_fused_batches_total == 0
    );

    let bar = Arc::new(std::sync::Barrier::new(16));
    let hs: Vec<_> =
        exp.into_iter()
            .enumerate()
            .map(|(qi, ex)| {
                let (eng, b, q) = (e.clone(), bar.clone(), qs[qi].clone());
                std::thread::spawn(move || {
                    b.wait();
                    for _ in 0..4 {
                        let got = eng.vector_query(&mk_v(q.clone())).unwrap().hits;
                        assert!(
                            got.len() == ex.len()
                                && got.iter().zip(&ex).all(
                                    |(g, x)| g.key == x.key && (g.score - x.score).abs() < 1e-4
                                )
                        );
                    }
                })
            })
            .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert!(e.vector_perf_metrics().microbatch_fused_batches_total >= 1);
    Ok(())
}

#[test]
fn multivec_reopen_flat_decode_bit_for_bit_maxsim_equivalence() -> Result<()> {
    let (_dir, store) = temp_store("mv-reopen-flat.img", 32 << 20)?;
    let tid = TableId(778);
    let mut schema = hybrid_schema(tid, "mv-eq");
    schema.vector_indexes.clear();
    schema.sparse_indexes.clear();
    schema.payload_indexes.clear();
    schema.multi_vector_indexes = vec![
        contracts::table::MultiVectorIndexSpec {
            name: "mv_dot".into(),
            attribute: "mv_tokens".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: contracts::table::QuantizationKind::Float32,
        },
        contracts::table::MultiVectorIndexSpec {
            name: "mv_cos".into(),
            attribute: "mv_tokens".into(),
            dimensions: 4,
            metric: DistanceMetric::Cosine,
            compression: contracts::table::QuantizationKind::Float32,
        },
        contracts::table::MultiVectorIndexSpec {
            name: "mv_l2".into(),
            attribute: "mv_tokens".into(),
            dimensions: 4,
            metric: DistanceMetric::L2,
            compression: contracts::table::QuantizationKind::Float32,
        },
    ];

    let docs: Vec<(i64, Vec<Vec<f32>>)> = vec![
        (1, vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 0.5, 0.5, 0.0]]),
        (
            2,
            vec![
                vec![0.8, 0.6, 0.0, 0.0],
                vec![0.1, 0.9, 0.2, 0.1],
                vec![0.0, 0.0, 0.4, 0.7],
            ],
        ),
        (3, vec![vec![-0.2, 0.4, 0.6, 0.5], vec![0.3, 0.3, 0.3, 0.3]]),
        (4, vec![vec![0.0, 0.0, 0.0, 1.0]]),
    ];

    {
        let writer = TableEngine::new_for_test(store.clone());
        writer.create_table(&schema)?;
        for (sk, toks) in &docs {
            put(
                &writer,
                tid,
                BTreeMap::from([
                    ("pk".into(), AttributeValue::S("p".into())),
                    ("sk".into(), AttributeValue::N(sk.to_string())),
                    (
                        "mv_tokens".into(),
                        AttributeValue::MultiVector(toks.clone()),
                    ),
                ]),
            )?;
        }
    }

    // Reopen a fresh engine to force cold MV extent decode via FlatMultiVec.
    let reader = TableEngine::new_for_test(store);
    let query = vec![
        vec![0.9, 0.1, 0.0, 0.0],
        vec![0.0, 0.8, 0.2, 0.0],
        vec![0.0, 0.0, 0.5, 0.5],
    ];
    let q_refs: Vec<&[f32]> = query.iter().map(Vec::as_slice).collect();

    for (idx_name, metric) in [
        ("mv_dot", DistanceMetric::Dot),
        ("mv_cos", DistanceMetric::Cosine),
        ("mv_l2", DistanceMetric::L2),
    ] {
        let resp = reader.multi_vector_query(&MultiVectorQueryReq {
            table_id: tid,
            index_name: idx_name.into(),
            query_vectors: query.clone(),
            payload_filter: None,
            top_k: docs.len(),
            consistent_read: false,
            include_item: false,
            explain: false,
        })?;
        let mut expected: Vec<(i64, f32)> = docs
            .iter()
            .map(|(sk, toks)| {
                let d_refs: Vec<&[f32]> = toks.iter().map(Vec::as_slice).collect();
                let score = vector::max_sim_metric_exact(&q_refs, &d_refs, metric).unwrap();
                (*sk, score)
            })
            .collect();
        expected.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        assert_eq!(resp.items.len(), expected.len());
        for (hit, (exp_sk, exp_score)) in resp.items.iter().zip(expected.iter()) {
            assert_eq!(hit.key.sk, Some(KeyScalar::Number(exp_sk.to_string())));
            assert_eq!(hit.score.to_bits(), exp_score.to_bits());
        }
    }
    Ok(())
}

#[test]
fn incremental_payload_and_multivec_updates_avoid_full_rebuilds() -> Result<()> {
    let (_dir, store) = temp_store("hybrid-incremental.img", 32 << 20)?;
    let tid = TableId(781);
    let e = TableEngine::new_for_test(store.clone());
    let mut schema = hybrid_schema(tid, "inc-hybrid");
    schema.multi_vector_indexes.retain(|m| m.name == "mv_f32");
    e.create_table(&schema)?;

    let mut item1 = make_hybrid_item(
        "doc",
        1,
        [1.0, 0.0, 0.0, 0.0],
        "rust storage engine",
        vec![(1, 2.0)],
        "tech",
        100,
        true,
        &["rust"],
    );
    item1.insert(
        "mv_exact".into(),
        AttributeValue::MultiVector(vec![vec![0.6, 0.8, 0.0, 0.0]]),
    );
    put(&e, tid, item1)?;
    put(
        &e,
        tid,
        make_hybrid_item(
            "doc",
            2,
            [0.0, 1.0, 0.0, 0.0],
            "travel guide",
            vec![(2, 2.0)],
            "travel",
            50,
            false,
            &["guide"],
        ),
    )?;

    // First queries populate both PayloadIndex and MultiVectorIndex caches (1 rebuild each).
    let q_mv = |cat: &str| MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_f32".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword(cat.into()),
        }),
        top_k: 10,
        consistent_read: false,
        include_item: false,
        explain: false,
    };
    let h0 = e.hybrid_query(&mk_hyb(
        tid,
        true,
        Some("rust"),
        Some("tech"),
        FusionStrategy::Rrf { k: 60 },
        false,
    ))?;
    assert_eq!(h0.items.len(), 1);
    assert_eq!(h0.items[0].key.sk, Some(KeyScalar::Number("1".into())));

    let m0 = e.multi_vector_query(&q_mv("tech"))?;
    assert_eq!(m0.items.len(), 1);
    assert_eq!(m0.items[0].key.sk, Some(KeyScalar::Number("1".into())));
    assert_eq!(e.hybrid_rebuild_counts(), (1, 1));

    // PutItem updates both cached indexes in O(1) without extra rebuilds.
    let mut item3 = make_hybrid_item(
        "doc",
        3,
        [0.9, 0.1, 0.0, 0.0],
        "rust incremental cache",
        vec![(1, 3.0)],
        "tech",
        120,
        true,
        &["rust"],
    );
    item3.insert(
        "mv_exact".into(),
        AttributeValue::MultiVector(vec![vec![0.9, 0.43, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]]),
    );
    put(&e, tid, item3)?;
    let h1 = e.hybrid_query(&mk_hyb(
        tid,
        true,
        Some("rust"),
        Some("tech"),
        FusionStrategy::Rrf { k: 60 },
        false,
    ))?;
    assert_eq!(h1.items.len(), 2);
    let m1 = e.multi_vector_query(&q_mv("tech"))?;
    assert_eq!(m1.items.len(), 2);
    assert_eq!(m1.items[0].key.sk, Some(KeyScalar::Number("3".into())));
    assert_eq!(e.hybrid_rebuild_counts(), (1, 1));

    // UpdateItem changes both payload attributes and MultiVector attribute -> 0 extra rebuilds.
    e.update_item(&UpdateItemReq {
        table_id: tid,
        key: tkey("doc", Some(2)),
        update: UpdateExpr {
            expression: "SET category = :c, mv_exact = :mv".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([
                (":c".into(), AttributeValue::S("tech".into())),
                (
                    ":mv".into(),
                    AttributeValue::MultiVector(vec![
                        vec![1.0, 0.0, 0.0, 0.0],
                        vec![0.0, 1.0, 0.0, 0.0],
                    ]),
                ),
            ]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let h2 = e.hybrid_query(&mk_hyb(
        tid,
        false,
        Some("guide"),
        Some("tech"),
        FusionStrategy::Rrf { k: 60 },
        false,
    ))?;
    assert_eq!(h2.items.len(), 1);
    assert_eq!(h2.items[0].key.sk, Some(KeyScalar::Number("2".into())));
    let m2 = e.multi_vector_query(&q_mv("tech"))?;
    assert_eq!(m2.items.len(), 3);
    assert_eq!(m2.items[0].key.sk, Some(KeyScalar::Number("2".into())));
    assert_eq!(e.hybrid_rebuild_counts(), (1, 1));

    // DeleteItem removes from both cached indexes -> 0 extra rebuilds.
    del(&e, tid, tkey("doc", Some(1)))?;
    let m3 = e.multi_vector_query(&q_mv("tech"))?;
    let sks: Vec<&str> = m3
        .items
        .iter()
        .filter_map(|it| match it.key.sk.as_ref() {
            Some(KeyScalar::Number(n)) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(sks, vec!["2", "3"]);
    assert_eq!(e.hybrid_rebuild_counts(), (1, 1));
    Ok(())
}

#[test]
fn incremental_savepoint_rollback_and_external_version_mismatch_safety() -> Result<()> {
    let (_dir, store) = temp_store("hybrid-sp-mismatch.img", 32 << 20)?;
    let tid = TableId(782);
    let e = TableEngine::new_for_test(store.clone());
    let mut schema = hybrid_schema(tid, "sp-hybrid");
    schema.multi_vector_indexes.retain(|m| m.name == "mv_f32");
    e.create_table(&schema)?;

    put(
        &e,
        tid,
        make_hybrid_item(
            "doc",
            1,
            [1.0, 0.0, 0.0, 0.0],
            "base item",
            vec![(1, 1.0)],
            "alpha",
            10,
            true,
            &["a"],
        ),
    )?;
    let q_alpha = MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_f32".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("alpha".into()),
        }),
        top_k: 10,
        consistent_read: false,
        include_item: false,
        explain: false,
    };
    assert_eq!(e.multi_vector_query(&q_alpha)?.items.len(), 1);
    assert_eq!(e.hybrid_rebuild_counts(), (1, 1));

    // Aborted TransactWrite (savepoint rollback on 2nd action) must NOT pollute cached indexes.
    let res = e.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Put {
                table_id: tid,
                item: make_hybrid_item(
                    "doc",
                    2,
                    [1.0, 0.0, 0.0, 0.0],
                    "rolled back",
                    vec![(1, 1.0)],
                    "alpha",
                    20,
                    true,
                    &["a"],
                ),
                condition: None,
            }
            .into(),
            TransactWriteAction::Put {
                table_id: tid,
                item: make_hybrid_item(
                    "doc",
                    3,
                    [1.0, 0.0, 0.0, 0.0],
                    "will conflict",
                    vec![(1, 1.0)],
                    "alpha",
                    30,
                    true,
                    &["a"],
                ),
                condition: Some(ConditionExpr {
                    expression: "attribute_exists(pk)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                }),
            }
            .into(),
        ],
    });
    assert!(matches!(res, Err(Error::Conflict(_))));
    let after_abort = e.multi_vector_query(&q_alpha)?;
    assert_eq!(after_abort.items.len(), 1);
    assert_eq!(
        after_abort.items[0].key.sk,
        Some(KeyScalar::Number("1".into()))
    );
    assert_eq!(e.hybrid_rebuild_counts(), (1, 1));

    // External engine commit bumps disk_ver without touching `e`'s cache -> safe rebuild on next query.
    let other = TableEngine::new_for_test(store);
    put(
        &other,
        tid,
        make_hybrid_item(
            "doc",
            4,
            [1.0, 0.0, 0.0, 0.0],
            "external commit",
            vec![(1, 1.0)],
            "alpha",
            40,
            true,
            &["a"],
        ),
    )?;
    let after_ext = e.multi_vector_query(&q_alpha)?;
    assert_eq!(after_ext.items.len(), 2);
    assert_eq!(e.hybrid_rebuild_counts(), (2, 2));
    Ok(())
}

#[test]
fn sparse_duplicate_term_projection_and_query_parity_with_vector() -> Result<()> {
    let (_dir, store) = temp_store("sparse-coalesce-parity.img", 32 << 20)?;
    let tid = TableId(783);
    let e = TableEngine::new_for_test(store);
    e.create_table(&hybrid_schema(tid, "sparse_coalesce_parity"))?;

    // Duplicate/shuffled/zero-weight multisets coalesced through the single vector authority
    // must match canonical stored table SparseVector attributes bit-for-bit.
    let tid_rust = vector::sparse::term_id("rust");
    let tid_engine = vector::sparse::term_id("engine");
    let sv_order_a = vec![
        (30, 0.0),
        (tid_rust, 1.0f32),
        (tid_rust, 5e-8),
        (tid_engine, 0.4),
        (tid_rust, 5e-8),
        (tid_engine, 0.6),
        (99, -0.0),
    ];
    let sv_order_b = vec![
        (tid_engine, 0.6),
        (tid_rust, 5e-8),
        (tid_rust, 1.0f32),
        (tid_engine, 0.4),
        (tid_rust, 5e-8),
        (30, -0.0),
    ];
    let sv_doc3 = vec![(tid_rust, 0.5), (tid_engine, 0.25), (tid_engine, 0.25)];

    let canon_a = vector::sparse::coalesce_sparse_terms(sv_order_a.iter().copied())?;
    let canon_b = vector::sparse::coalesce_sparse_terms(sv_order_b.iter().copied())?;
    let canon_3 = vector::sparse::coalesce_sparse_terms(sv_doc3.iter().copied())?;
    assert_eq!(canon_a, canon_b);

    put(
        &e,
        tid,
        make_hybrid_item(
            "doc",
            1,
            [1.0, 0.0, 0.0, 0.0],
            "doc one",
            canon_a,
            "a",
            10,
            true,
            &["t"],
        ),
    )?;
    put(
        &e,
        tid,
        make_hybrid_item(
            "doc",
            2,
            [1.0, 0.0, 0.0, 0.0],
            "doc two",
            canon_b,
            "a",
            20,
            true,
            &["t"],
        ),
    )?;
    put(
        &e,
        tid,
        make_hybrid_item(
            "doc",
            3,
            [1.0, 0.0, 0.0, 0.0],
            "doc three",
            canon_3,
            "a",
            30,
            true,
            &["t"],
        ),
    )?;

    // Build parallel BlockMaxWandIndex directly from uncoalesced duplicate/shuffled/zero-weight
    // doc terms to verify projection + WAND upsert parity.
    let mut wand = vector::BlockMaxWandIndex::with_default_bm25();
    wand.upsert_doc(1, &sv_order_a, 2)?;
    wand.upsert_doc(2, &sv_order_b, 2)?;
    wand.upsert_doc(3, &sv_doc3, 2)?;

    // Combining text_query ("rust rust engine") with an overlapping sparse_vector produces
    // duplicate unsorted term_ids inside run_sparse_leg; coalesced scores must match both
    // a single pre-coalesced sparse_vector query and crates/vector WAND bit-for-bit.
    let mut overlap_sv = vec![(tid_rust, 0.5f32), (tid_engine, 0.25f32)];
    overlap_sv.sort_by_key(|&(t, _)| t);

    let mut req_combined = hybrid_req(tid, 5);
    req_combined.sparse_index = Some("splade_idx".into());
    req_combined.text_query = Some("rust rust engine".into());
    req_combined.sparse_vector = Some(overlap_sv.clone());

    let raw_combined = vec![
        (tid_rust, 2.0f32),
        (tid_engine, 1.0f32),
        (tid_rust, 0.5f32),
        (tid_engine, 0.25f32),
    ];
    let coalesced_q = vector::sparse::coalesce_sparse_terms(raw_combined.iter().copied())?;
    let mut req_canon = hybrid_req(tid, 5);
    req_canon.sparse_index = Some("splade_idx".into());
    req_canon.sparse_vector = Some(coalesced_q);

    let table_combined = e.hybrid_query(&req_combined)?;
    let table_canon = e.hybrid_query(&req_canon)?;
    let vec_hits = wand.search_sparse_dot(&raw_combined, 5, |_| true)?;

    assert_eq!(table_combined.items.len(), 3);
    assert_eq!(table_canon.items.len(), 3);
    // Doc 1 and Doc 2 had identical multisets in different orders -> exact bit-equal scores.
    assert_eq!(
        table_combined.items[0].score.to_bits(),
        table_combined.items[1].score.to_bits()
    );
    // Combined duplicate-term table query matches both canonical table query and vector WAND.
    for ((it_comb, it_canon), &(_, vec_score)) in table_combined
        .items
        .iter()
        .zip(table_canon.items.iter())
        .zip(vec_hits.iter())
    {
        assert_eq!(it_comb.score.to_bits(), it_canon.score.to_bits());
        assert_eq!(it_comb.score.to_bits(), vec_score.to_bits());
    }

    // Invalid query weights fail closed in table sparse leg.
    for bad_q in [
        vec![(tid_rust, -1.0)],
        vec![(tid_rust, f32::NAN)],
        vec![(tid_rust, f32::INFINITY)],
    ] {
        let mut bad_req = hybrid_req(tid, 5);
        bad_req.sparse_index = Some("splade_idx".into());
        bad_req.sparse_vector = Some(bad_q);
        assert!(matches!(
            e.hybrid_query(&bad_req),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}

mod posting_mutation;
