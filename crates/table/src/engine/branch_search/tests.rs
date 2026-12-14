use super::{
    BranchBm25Stats, BranchSearchBudget, DEFAULT_MAX_EXACT_ROWS, MAX_MAIN_REQUERIES, cmp_table_key,
    delta::{DeltaCollectReq, DeltaScanPrefix},
    dense::run_bounded_dense_expansion,
    sparse::compute_branch_bm25_stats_for_terms,
};
use crate::{
    engine::{
        TableEngine,
        vector_search::{DenseHybridQuery, MainDenseCandidates},
    },
    test_support::{branch_ctx, create_branch_meta, simple_schema, temp_store, tkey},
    workers::SpfreshMaintainer,
};
use branch::View;
use contracts::{
    branch::{BranchId, BranchSelector},
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, DeleteItemReq,
        DistanceMetric, FilterExpr, FusionStrategy, GetItemReq, HybridQueryReq, Item, KeyScalar,
        MultiVectorIndexSpec, MultiVectorQueryReq, PayloadFieldType, PayloadIndexSpec,
        PayloadPredicate, PayloadValue, PutItemReq, QuantizationKind, ReturnValues,
        SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableId, TableKey, TablePort,
        TableSchema, VectorIndexSpec, VectorQueryReq, VectorSearchPort,
    },
};
use model::Error;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};
use vector::{
    DistanceMetricExt,
    sparse::{bm25_idf, bm25_tf, coalesce_sparse_terms},
};
use volume::{Limits, Store, device::Group};

struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(model::hash::SPLITMIX_GAMMA);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    fn next_unit_vec(&mut self, dim: usize) -> Vec<f32> {
        let mut v = Vec::with_capacity(dim);
        let mut norm_sq = 0.0f32;
        for _ in 0..dim {
            let x = self.next_f32() * 2.0 - 1.0;
            norm_sq += x * x;
            v.push(x);
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-6);
        for x in &mut v {
            *x *= inv;
        }
        v
    }

    fn clustered_vec(&mut self, center: &[f32], noise: f32) -> Vec<f32> {
        let mut v = Vec::with_capacity(center.len());
        let mut norm_sq = 0.0f32;
        for &c in center {
            let x = c + (self.next_f32() * 2.0 - 1.0) * noise;
            norm_sq += x * x;
            v.push(x);
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-6);
        for x in &mut v {
            *x *= inv;
        }
        v
    }
}

const VOCAB: &[&str] = &[
    "rust",
    "storage",
    "raft",
    "consensus",
    "vector",
    "branch",
    "overlay",
    "snapshot",
    "bm25",
    "sparse",
    "dense",
    "colbert",
    "maxsim",
    "spfresh",
    "rabitq",
    "wal",
    "shard",
    "quorum",
    "ledger",
    "epoch",
    "fence",
    "merge",
    "rebase",
    "drift",
];

fn make_schema(tid: TableId, dim: u16, mv_dim: u16, nlist: u16) -> TableSchema {
    let mut s = simple_schema(tid, &format!("branch_vec_{}", tid.0), "pk", true);
    s.vector_indexes.push(VectorIndexSpec {
        name: "dense_idx".into(),
        vector_attr: "emb".into(),
        dimension: dim,
        metric: DistanceMetric::L2,
        quantization: QuantizationKind::Float32,
        nlist,
    });
    s.sparse_indexes.push(SparseIndexSpec {
        name: "bm25_idx".into(),
        attribute: "body".into(),
        metric: SparseMetric::Bm25 {
            k1_millis: 1200,
            b_millis: 750,
        },
        tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
    });
    s.payload_indexes.push(PayloadIndexSpec {
        name: "tag_idx".into(),
        attribute: "tag".into(),
        field_type: PayloadFieldType::Keyword,
    });
    s.multi_vector_indexes.push(MultiVectorIndexSpec {
        name: "mv_idx".into(),
        attribute: "mv".into(),
        dimensions: mv_dim,
        metric: DistanceMetric::Dot,
        compression: QuantizationKind::Float32,
    });
    s
}

fn doc_key(id: i64) -> TableKey {
    let raw = tkey("corpus", Some(id));
    let comp = raw.encode_composite_key().expect("encode composite key");
    crate::keys::decode_composite_table_key(&comp).expect("decode canonical key")
}

fn branch_selector(name: &str) -> BranchSelector {
    BranchSelector {
        branch_name: Some(name.into()),
        as_of_ms: None,
    }
}

fn as_of_ms_selector(ts_ms: u64) -> BranchSelector {
    BranchSelector {
        branch_name: None,
        as_of_ms: Some(ts_ms),
    }
}

fn make_item(id: i64, emb: Vec<f32>, body: String, tag: &str, mv: Vec<Vec<f32>>) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S("corpus".into())),
        ("sk".into(), AttributeValue::N(id.to_string())),
        ("emb".into(), AttributeValue::V(emb)),
        ("body".into(), AttributeValue::S(body)),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("mv".into(), AttributeValue::MultiVector(mv)),
    ])
}

fn gen_body(rng: &mut TestRng, words: usize) -> String {
    let mut parts = Vec::with_capacity(words);
    for _ in 0..words {
        let idx = (rng.next_u64() as usize) % VOCAB.len();
        parts.push(VOCAB[idx]);
    }
    parts.join(" ")
}

fn setup_engine(name: &str, size_bytes: u64) -> (tempfile::TempDir, Arc<Store>, Arc<TableEngine>) {
    let (dir, store) = temp_store(name, size_bytes).expect("temp_store");
    let engine = Arc::new(TableEngine::new_for_test(Arc::clone(&store)));
    (dir, store, engine)
}

fn put_main_batch(engine: &TableEngine, tid: TableId, items: &[Item]) {
    for chunk in items.chunks(25) {
        let resp = engine
            .batch_write(&BatchWriteReq {
                tables: vec![BatchWriteTableOps {
                    table_id: tid,
                    ops: chunk.iter().cloned().map(BatchWriteOp::Put).collect(),
                }],
            })
            .expect("batch put");
        assert!(
            resp.unprocessed.is_empty(),
            "fixture batch was not fully written"
        );
    }
}

fn put_branch(engine: &TableEngine, tid: TableId, branch: &str, item: Item) {
    let ctx = branch_ctx(branch, None);
    engine
        .put_item_branch(
            &PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&ctx),
        )
        .expect("branch put");
}

fn delete_branch(engine: &TableEngine, tid: TableId, branch: &str, id: i64) {
    let ctx = branch_ctx(branch, None);
    engine
        .delete_item_branch(
            &DeleteItemReq {
                table_id: tid,
                key: doc_key(id),
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&ctx),
        )
        .expect("branch delete");
}

fn recount_bm25_from_items(items: &HashMap<i64, Item>, terms: &[u32]) -> BranchBm25Stats {
    let mut doc_count = 0u64;
    let mut total_doc_len = 0u64;
    let mut term_df: HashMap<u32, u64> = terms.iter().map(|&t| (t, 0u64)).collect();
    for item in items.values() {
        if let Some(AttributeValue::S(text)) = item.get("body") {
            let (tf_pairs, total_tokens) = vector::tokenize_for_bm25(text);
            doc_count += 1;
            total_doc_len += u64::from(total_tokens.max(1));
            for (tid, _) in tf_pairs {
                if let Some(entry) = term_df.get_mut(&tid) {
                    *entry += 1;
                }
            }
        }
    }
    let avg_dl = if doc_count == 0 {
        1.0
    } else {
        (total_doc_len as f64 / doc_count as f64).max(1.0) as f32
    };
    BranchBm25Stats {
        doc_count,
        total_doc_len,
        avg_dl,
        term_df,
    }
}

fn score_item_bm25(
    item: &Item,
    q_terms: &[(u32, f32)],
    stats: &BranchBm25Stats,
    params: vector::sparse::Bm25Params,
) -> f32 {
    let Some(AttributeValue::S(text)) = item.get("body") else {
        return 0.0;
    };
    let (tf_pairs, total_tokens) = vector::tokenize_for_bm25(text);
    let dl = total_tokens.max(1) as f32;
    let mut score = 0.0f32;
    for &(tid, qw) in q_terms {
        if let Some((_, tf)) = tf_pairs.iter().find(|(term, _)| *term == tid) {
            let df = stats.df(tid);
            if df > 0 {
                let idf = bm25_idf(df, stats.doc_count);
                score += qw * idf * bm25_tf(*tf as f32, dl, stats.avg_dl, params);
            }
        }
    }
    score
}

fn reference_top_k(
    mut scored: Vec<(i64, f32)>,
    top_k: usize,
    score_order: impl Fn(&f32, &f32) -> std::cmp::Ordering,
) -> Vec<(TableKey, f32)> {
    // All fixture keys share one partition and sort by their numeric row ID.
    let order =
        |a: &(i64, f32), b: &(i64, f32)| score_order(&a.1, &b.1).then_with(|| a.0.cmp(&b.0));
    if scored.len() > top_k {
        scored.select_nth_unstable_by(top_k, &order);
        scored.truncate(top_k);
    }
    scored.sort_unstable_by(order);
    scored
        .into_iter()
        .map(|(id, score)| (doc_key(id), score))
        .collect()
}

fn brute_force_dense_topk(
    rows: &HashMap<i64, Item>,
    query: &[f32],
    top_k: usize,
) -> Vec<(TableKey, f32)> {
    let scored: Vec<(i64, f32)> = rows
        .iter()
        .filter_map(|(&id, item)| {
            let AttributeValue::V(v) = item.get("emb")? else {
                return None;
            };
            Some((id, DistanceMetric::L2.distance(query, v)))
        })
        .collect();
    reference_top_k(scored, top_k, f32::total_cmp)
}

fn brute_force_multivec_topk(
    rows: &HashMap<i64, Item>,
    query_tokens: &[Vec<f32>],
    top_k: usize,
) -> Vec<(TableKey, f32)> {
    let q_refs: Vec<&[f32]> = query_tokens.iter().map(Vec::as_slice).collect();
    let scored: Vec<(i64, f32)> = rows
        .iter()
        .filter_map(|(&id, item)| {
            let AttributeValue::MultiVector(toks) = item.get("mv")? else {
                return None;
            };
            let d_refs: Vec<&[f32]> = toks.iter().map(Vec::as_slice).collect();
            let sim = vector::max_sim_metric_exact(&q_refs, &d_refs, DistanceMetric::Dot).ok()?;
            Some((id, sim))
        })
        .collect();
    reference_top_k(scored, top_k, |a, b| b.total_cmp(a))
}

fn brute_force_sparse_topk(
    rows: &HashMap<i64, Item>,
    query_text: &str,
    stats: &BranchBm25Stats,
    top_k: usize,
) -> Vec<(TableKey, f32)> {
    let raw: Vec<(u32, f32)> = vector::tokenize_unicode_cjk(query_text)
        .into_iter()
        .map(|(t, c)| (t, c as f32))
        .collect();
    let q_terms = coalesce_sparse_terms(raw).unwrap();
    let params = vector::sparse::Bm25Params::from_millis(1200, 750).unwrap();
    let scored: Vec<(i64, f32)> = rows
        .iter()
        .filter_map(|(&id, item)| {
            let s = score_item_bm25(item, &q_terms, stats, params);
            (s > 0.0).then_some((id, s))
        })
        .collect();
    reference_top_k(scored, top_k, |a, b| b.total_cmp(a))
}

fn fuse_reference_rrf(
    dense: &[(TableKey, f32)],
    sparse: &[(TableKey, f32)],
    k: u32,
    top_k: usize,
) -> Vec<(TableKey, f32)> {
    let mut keys: Vec<TableKey> = dense
        .iter()
        .chain(sparse.iter())
        .map(|(tk, _)| tk.clone())
        .collect();
    keys.sort_by(cmp_table_key);
    keys.dedup();
    let key_to_ord: HashMap<&TableKey, u64> = keys
        .iter()
        .enumerate()
        .map(|(i, tk)| (tk, i as u64))
        .collect();
    let d_ord: Vec<(u64, f32)> = dense.iter().map(|(tk, s)| (key_to_ord[tk], *s)).collect();
    let s_ord: Vec<(u64, f32)> = sparse.iter().map(|(tk, s)| (key_to_ord[tk], *s)).collect();
    vector::rrf_fuse_detailed(&d_ord, &s_ord, k, top_k)
        .into_iter()
        .map(|h| (keys[h.id as usize].clone(), h.score))
        .collect()
}

fn key_to_id(k: &TableKey) -> Option<i64> {
    match k.sk.as_ref()? {
        KeyScalar::Number(s) => s.parse::<f64>().ok().map(|v| v.round() as i64),
        _ => None,
    }
}

// Reproduce the issue's expansion rules independently of the branch implementation.
fn reference_main_candidates(
    base_k: usize,
    shadowed: &HashSet<TableKey>,
    mut query: impl FnMut(usize) -> MainDenseCandidates,
) -> Vec<(TableKey, f32)> {
    let mut requested = base_k;
    let mut candidates;
    let mut attempt = 0;
    loop {
        let result = query(requested);
        let saturated = result.delta_returned.max(result.spfresh_returned) >= requested;
        candidates = result.candidates;
        let window = candidates.len().min(requested);
        let hidden = candidates[..window]
            .iter()
            .filter(|(_, key)| shadowed.contains(key))
            .count();
        let next = base_k + hidden;
        if !saturated || window - hidden >= base_k || next <= requested || attempt == 4 {
            break;
        }
        requested = next;
        attempt += 1;
    }
    candidates
        .into_iter()
        .filter_map(|(distance, key)| (!shadowed.contains(&key)).then_some((key, distance)))
        .collect()
}

fn run_three_set_property_suite(main_rows: usize, changed_rows: usize, num_queries: usize) {
    let at_scale = main_rows > 10_000;
    let (_dir, store, engine) = if at_scale {
        let dir = tempfile::tempdir().unwrap();
        let group =
            Group::create_image(dir.path().join("branch-three-set-prop.img"), 128_u64 << 30)
                .unwrap();
        let limits = Limits {
            // Keep SPFresh's batched transactions below the raw limit even when generation
            // history adds preimages, while avoiding repeated small B+Tree commits.
            max_write_operations: 1 << 20,
            max_write_bytes: 128 << 20,
            max_transfer_bytes: 32 << 20,
            ..Limits::for_memory_budget(4 << 30).unwrap()
        };
        let store = Arc::new(Store::new(group, limits).unwrap());
        // The scale fixture needs room for a full CAS checkpoint outside the metadata ring.
        let slab = replication::slab::SlabFabric::open_embedded_container(
            store.block_container(),
            Some(Arc::clone(&store)),
        )
        .unwrap();
        let engine = Arc::new(TableEngine::new(
            Arc::clone(&store),
            Arc::new(slab),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        (dir, store, engine)
    } else {
        setup_engine("branch-three-set-prop.img", 64 << 20)
    };
    let tid = TableId(501);
    let dim = 16usize;
    let mv_dim = 8usize;
    let num_clusters = 16usize;
    let schema = make_schema(tid, dim as u16, mv_dim as u16, num_clusters as u16);
    engine.create_table(&schema).unwrap();

    let mut rng = TestRng::new(0x1485_A501);
    let centers: Vec<Vec<f32>> = (0..num_clusters).map(|_| rng.next_unit_vec(dim)).collect();
    let mv_centers: Vec<Vec<f32>> = (0..num_clusters)
        .map(|_| rng.next_unit_vec(mv_dim))
        .collect();

    let mut main_at_base: HashMap<i64, Item> = HashMap::with_capacity(main_rows);
    let mut batch = Vec::with_capacity(25);
    let maintainer = SpfreshMaintainer::new(&engine);
    for i in 0..main_rows {
        let cid = i % num_clusters;
        let emb = rng.clustered_vec(&centers[cid], 0.25);
        let body = if at_scale {
            // Include vector-only rows with an empty body in the BM25 corpus. Every fourth row
            // contributes a posting, and the branch mutations exercise multi-term documents.
            let term = VOCAB[(rng.next_u64() as usize) % VOCAB.len()];
            if i % 4 == 0 {
                std::iter::repeat_n(term, i % 7 + 1)
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                String::new()
            }
        } else {
            gen_body(&mut rng, 8)
        };
        let tag = if i % 4 == 0 { "hot" } else { "cold" };
        let mv = vec![
            rng.clustered_vec(&mv_centers[cid], 0.2),
            rng.clustered_vec(&mv_centers[(cid + 1) % num_clusters], 0.2),
        ];
        let item = make_item(i as i64, emb, body, tag, mv);
        main_at_base.insert(i as i64, item.clone());
        batch.push(item);
        if batch.len() == 25 {
            put_main_batch(&engine, tid, &batch);
            batch.clear();
        }
        if (i + 1) % 10_000 == 0 {
            store.checkpoint().unwrap();
        }
    }
    put_main_batch(&engine, tid, &batch);
    let compacted = maintainer.maintain_once(tid, "dense_idx").unwrap();
    assert_eq!(compacted.compacted_vectors, main_rows as u64);

    create_branch_meta(&store, "feat", None, &schema.name, None, 1_000);
    let feat_sel = branch_selector("feat");
    let mut branch_truth = main_at_base.clone();
    let mut shadowed_keys: HashSet<TableKey> = HashSet::new();
    let mut changed_ids: HashSet<TableKey> = HashSet::new();

    let n_ov_ins = changed_rows / 4;
    let n_ov_upd = changed_rows / 4;
    let n_ov_del = changed_rows / 5;
    let n_drift = changed_rows - n_ov_ins - n_ov_upd - n_ov_del;

    // 1. Overlay inserts
    for k in 0..n_ov_ins {
        let id = (main_rows + k) as i64;
        let cid = k % num_clusters;
        let item = make_item(
            id,
            rng.clustered_vec(&centers[cid], 0.12),
            gen_body(&mut rng, 10),
            "hot",
            vec![
                rng.clustered_vec(&mv_centers[cid], 0.12),
                rng.clustered_vec(&mv_centers[(cid + 2) % num_clusters], 0.12),
            ],
        );
        put_branch(&engine, tid, "feat", item.clone());
        branch_truth.insert(id, item);
        shadowed_keys.insert(doc_key(id));
        changed_ids.insert(doc_key(id));
    }

    // 2. Overlay updates
    for k in 0..n_ov_upd {
        let id = k as i64;
        let cid = (k + 3) % num_clusters;
        let item = make_item(
            id,
            rng.clustered_vec(&centers[cid], 0.12),
            gen_body(&mut rng, 9),
            "hot",
            vec![
                rng.clustered_vec(&mv_centers[cid], 0.12),
                rng.clustered_vec(&mv_centers[(cid + 3) % num_clusters], 0.12),
            ],
        );
        put_branch(&engine, tid, "feat", item.clone());
        branch_truth.insert(id, item);
        shadowed_keys.insert(doc_key(id));
        changed_ids.insert(doc_key(id));
    }

    // 3. Overlay tombstones
    for k in 0..n_ov_del {
        let id = (n_ov_upd + k) as i64;
        delete_branch(&engine, tid, "feat", id);
        branch_truth.remove(&id);
        shadowed_keys.insert(doc_key(id));
    }

    // 4. Main drift after branch creation (inserts, updates, deletes on main)
    let drift_start = n_ov_upd + n_ov_del;
    for k in 0..n_drift {
        match k % 3 {
            0 => {
                let id = (main_rows + n_ov_ins + k) as i64;
                let item = make_item(
                    id,
                    rng.clustered_vec(&centers[k % num_clusters], 0.05),
                    "drift_only_secret rust storage raft".into(),
                    "hot",
                    vec![
                        rng.clustered_vec(&mv_centers[k % num_clusters], 0.05),
                        rng.clustered_vec(&mv_centers[(k + 1) % num_clusters], 0.05),
                    ],
                );
                engine
                    .put_item(&PutItemReq {
                        table_id: tid,
                        item,
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .unwrap();
                shadowed_keys.insert(doc_key(id));
            }
            1 => {
                let id = (drift_start + k) as i64;
                let item = make_item(
                    id,
                    rng.clustered_vec(&centers[(k + 7) % num_clusters], 0.05),
                    "drift_updated_main wal shard".into(),
                    "cold",
                    vec![
                        rng.clustered_vec(&mv_centers[(k + 7) % num_clusters], 0.05),
                        rng.clustered_vec(&mv_centers[(k + 8) % num_clusters], 0.05),
                    ],
                );
                engine
                    .put_item(&PutItemReq {
                        table_id: tid,
                        item,
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .unwrap();
                shadowed_keys.insert(doc_key(id));
                changed_ids.insert(doc_key(id));
            }
            _ => {
                let id = (drift_start + k) as i64;
                engine
                    .delete_item(&DeleteItemReq {
                        table_id: tid,
                        key: doc_key(id),
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .unwrap();
                shadowed_keys.insert(doc_key(id));
                changed_ids.insert(doc_key(id));
            }
        }
    }
    SpfreshMaintainer::new(&engine)
        .maintain_once(tid, "dense_idx")
        .unwrap();

    // Current main logical truth for recall comparison.
    let mut main_current = main_at_base;
    for k in 0..n_drift {
        match k % 3 {
            0 => {
                let id = (main_rows + n_ov_ins + k) as i64;
                let item = engine
                    .get_item(&GetItemReq {
                        table_id: tid,
                        key: doc_key(id),
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        consistent_read: false,
                    })
                    .unwrap()
                    .item
                    .unwrap();
                main_current.insert(id, item);
            }
            1 => {
                let id = (drift_start + k) as i64;
                let item = engine
                    .get_item(&GetItemReq {
                        table_id: tid,
                        key: doc_key(id),
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        consistent_read: false,
                    })
                    .unwrap()
                    .item
                    .unwrap();
                main_current.insert(id, item);
            }
            _ => {
                let id = (drift_start + k) as i64;
                main_current.remove(&id);
            }
        }
    }

    let all_vocab_terms: Vec<u32> = VOCAB
        .iter()
        .flat_map(|w| vector::tokenize_unicode_cjk(w).into_iter().map(|(t, _)| t))
        .collect();
    let expected_branch_stats = recount_bm25_from_items(&branch_truth, &all_vocab_terms);
    let expected_main_stats = recount_bm25_from_items(&main_current, &all_vocab_terms);

    let top_k = 10usize;
    let leg_k = top_k.saturating_mul(4).clamp(64, 1024);
    let nprobe = 8usize;

    let mut dense_branch_hits = 0usize;
    let mut dense_main_hits = 0usize;
    let mut hybrid_branch_hits = 0usize;
    let mut hybrid_main_hits = 0usize;
    let mut mv_branch_hits = 0usize;
    let mut mv_main_hits = 0usize;

    let mut sparse_references = HashMap::new();
    for q_idx in 0..num_queries {
        let cid = q_idx % num_clusters;
        let q_vec = rng.clustered_vec(&centers[cid], 0.30);
        let q_text = format!(
            "{} {} {}",
            VOCAB[q_idx % VOCAB.len()],
            VOCAB[(q_idx * 5 + 3) % VOCAB.len()],
            VOCAB[(q_idx * 11 + 7) % VOCAB.len()]
        );
        let q_mv = vec![
            rng.clustered_vec(&mv_centers[cid], 0.25),
            rng.clustered_vec(&mv_centers[(cid + 1) % num_clusters], 0.25),
        ];

        // --- 1. Dense query ---
        let vreq = VectorQueryReq {
            table_id: tid,
            index_name: "dense_idx".into(),
            vector: q_vec.clone(),
            top_k,
            nprobe: Some(nprobe),
            oversample: Some(4),
            partition_key: None,
            filter: None,
            consistent_read: false,
            include_item: false,
            include_vector: false,
        };
        let main_dense = engine.vector_query(&vreq).unwrap();
        let branch_dense = engine
            .vector_query_selector(&vreq, Some(&feat_sel))
            .unwrap();

        let bf_branch_dense_leg = brute_force_dense_topk(&branch_truth, &q_vec, leg_k);
        let bf_main_dense_leg = brute_force_dense_topk(&main_current, &q_vec, leg_k);
        let bf_branch_dense = &bf_branch_dense_leg[..top_k];
        let bf_main_dense = &bf_main_dense_leg[..top_k];

        let branch_dense_keys: Vec<TableKey> =
            branch_dense.hits.iter().map(|h| h.key.clone()).collect();
        let main_dense_keys: Vec<TableKey> =
            main_dense.hits.iter().map(|h| h.key.clone()).collect();

        // Property (ii): every changed row in brute-force branch top-10 MUST be returned!
        for (bf_k, _) in bf_branch_dense {
            if changed_ids.contains(bf_k) {
                assert!(
                    branch_dense_keys.contains(bf_k),
                    "query {q_idx}: dense branch search missed changed row {bf_k:?} in brute-force top-10"
                );
            }
        }
        // Property (i): exact parity with ANN-main-minus-shadowed + exact changed rows.
        let snap = store.snapshot().unwrap();
        let mut ref_dense_map: HashMap<TableKey, f32> =
            reference_main_candidates(top_k, &shadowed_keys, |requested| {
                engine
                    .gather_vector_candidates_with_k(
                        &snap,
                        &vreq,
                        &schema.vector_indexes[0],
                        None,
                        requested,
                        1,
                    )
                    .unwrap()
            })
            .into_iter()
            .collect();
        for k in &changed_ids {
            if let Some(id) = key_to_id(k)
                && let Some(item) = branch_truth.get(&id)
                && let Some(AttributeValue::V(v)) = item.get("emb")
            {
                ref_dense_map.insert(k.clone(), DistanceMetric::L2.distance(&q_vec, v));
            }
        }
        let mut ref_dense: Vec<(TableKey, f32)> = ref_dense_map.into_iter().collect();
        ref_dense.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| cmp_table_key(&a.0, &b.0)));
        ref_dense.truncate(top_k);
        let ref_dense_keys: Vec<TableKey> = ref_dense.into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            branch_dense_keys, ref_dense_keys,
            "query {q_idx}: dense branch top-10 diverged from three-set reference"
        );

        let bf_branch_set: HashSet<TableKey> =
            bf_branch_dense.iter().map(|(k, _)| k.clone()).collect();
        let bf_main_set: HashSet<TableKey> = bf_main_dense.iter().map(|(k, _)| k.clone()).collect();
        dense_branch_hits += branch_dense_keys
            .iter()
            .filter(|k| bf_branch_set.contains(*k))
            .count();
        dense_main_hits += main_dense_keys
            .iter()
            .filter(|k| bf_main_set.contains(*k))
            .count();

        // --- 2. Hybrid query (Dense + Sparse BM25 RRF) ---
        let hreq = HybridQueryReq {
            table_id: tid,
            dense_index: Some("dense_idx".into()),
            dense_vector: Some(q_vec.clone()),
            sparse_index: Some("bm25_idx".into()),
            sparse_vector: None,
            text_query: Some(q_text.clone()),
            fusion: FusionStrategy::Rrf { k: 60 },
            payload_filter: None,
            top_k,
            nprobe: Some(nprobe),
            ef_search: None,
            consistent_read: false,
            include_item: false,
            explain: false,
        };
        let main_hybrid = engine.hybrid_query(&hreq).unwrap();
        let branch_hybrid = engine
            .hybrid_query_selector(&hreq, Some(&feat_sel))
            .unwrap();

        let (bf_branch_sparse_leg, bf_main_sparse_leg) =
            sparse_references.entry(q_text).or_insert_with_key(|text| {
                (
                    brute_force_sparse_topk(&branch_truth, text, &expected_branch_stats, leg_k),
                    brute_force_sparse_topk(&main_current, text, &expected_main_stats, leg_k),
                )
            });
        let bf_branch_hybrid =
            fuse_reference_rrf(&bf_branch_dense_leg, bf_branch_sparse_leg, 60, top_k);
        let bf_main_hybrid = fuse_reference_rrf(&bf_main_dense_leg, bf_main_sparse_leg, 60, top_k);

        let branch_hybrid_keys: Vec<TableKey> =
            branch_hybrid.items.iter().map(|h| h.key.clone()).collect();
        let main_hybrid_keys: Vec<TableKey> =
            main_hybrid.items.iter().map(|h| h.key.clone()).collect();

        if q_idx < 40 {
            let sreq = HybridQueryReq {
                dense_index: None,
                dense_vector: None,
                ..hreq.clone()
            };
            let branch_sparse = engine
                .hybrid_query_selector(&sreq, Some(&feat_sel))
                .unwrap();
            let got_sparse: Vec<TableKey> =
                branch_sparse.items.iter().map(|h| h.key.clone()).collect();
            let exp_sparse: Vec<TableKey> = bf_branch_sparse_leg
                .iter()
                .take(top_k)
                .map(|(k, _)| k.clone())
                .collect();
            assert_eq!(
                got_sparse, exp_sparse,
                "query {q_idx}: sparse BM25 branch top-10 diverged from exact branch-stats reference"
            );
        }

        let mut ref_hybrid_dense_map: HashMap<TableKey, f32> =
            reference_main_candidates(leg_k, &shadowed_keys, |requested| {
                engine
                    .search_dense_for_hybrid_with_counts(
                        &snap,
                        DenseHybridQuery {
                            table_id: tid,
                            vidx: &schema.vector_indexes[0],
                            query: &q_vec,
                            top_k: requested,
                            nprobe: Some(nprobe),
                            oversample: 4,
                            bitset: None,
                        },
                    )
                    .unwrap()
            })
            .into_iter()
            .collect();
        for k in &changed_ids {
            if let Some(id) = key_to_id(k)
                && let Some(item) = branch_truth.get(&id)
                && let Some(AttributeValue::V(v)) = item.get("emb")
            {
                ref_hybrid_dense_map.insert(k.clone(), DistanceMetric::L2.distance(&q_vec, v));
            }
        }
        let mut ref_hybrid_dense: Vec<(TableKey, f32)> = ref_hybrid_dense_map.into_iter().collect();
        ref_hybrid_dense
            .sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| cmp_table_key(&a.0, &b.0)));
        ref_hybrid_dense.truncate(leg_k);
        let ref_hybrid = fuse_reference_rrf(&ref_hybrid_dense, bf_branch_sparse_leg, 60, top_k);
        let ref_hybrid_keys: Vec<TableKey> = ref_hybrid.into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            branch_hybrid_keys, ref_hybrid_keys,
            "query {q_idx}: hybrid branch top-10 diverged from three-set reference"
        );

        for (key, _) in &bf_branch_hybrid {
            if changed_ids.contains(key) {
                assert!(
                    branch_hybrid_keys.contains(key),
                    "query {q_idx}: hybrid branch search missed changed row {key:?} in brute-force top-10"
                );
            }
        }
        let bf_bh_set: HashSet<TableKey> =
            bf_branch_hybrid.iter().map(|(k, _)| k.clone()).collect();
        let bf_mh_set: HashSet<TableKey> = bf_main_hybrid.iter().map(|(k, _)| k.clone()).collect();
        hybrid_branch_hits += branch_hybrid_keys
            .iter()
            .filter(|k| bf_bh_set.contains(*k))
            .count();
        hybrid_main_hits += main_hybrid_keys
            .iter()
            .filter(|k| bf_mh_set.contains(*k))
            .count();

        // --- 3. Multi-vector query ---
        let mvreq = MultiVectorQueryReq {
            table_id: tid,
            index_name: "mv_idx".into(),
            query_vectors: q_mv.clone(),
            payload_filter: None,
            top_k,
            consistent_read: false,
            include_item: false,
            explain: false,
        };
        let main_mv = engine.multi_vector_query(&mvreq).unwrap();
        let branch_mv = engine
            .multi_vector_query_selector(&mvreq, Some(&feat_sel))
            .unwrap();
        let bf_branch_mv = brute_force_multivec_topk(&branch_truth, &q_mv, top_k);
        let bf_main_mv = brute_force_multivec_topk(&main_current, &q_mv, top_k);

        let branch_mv_keys: Vec<TableKey> = branch_mv.items.iter().map(|h| h.key.clone()).collect();
        let main_mv_keys: Vec<TableKey> = main_mv.items.iter().map(|h| h.key.clone()).collect();
        let bf_branch_mv_keys: Vec<TableKey> =
            bf_branch_mv.iter().map(|(k, _)| k.clone()).collect();

        assert_eq!(
            branch_mv_keys, bf_branch_mv_keys,
            "query {q_idx}: multi-vector branch top-10 diverged from exact reference"
        );
        for (bf_k, _) in &bf_branch_mv {
            if changed_ids.contains(bf_k) {
                assert!(branch_mv_keys.contains(bf_k));
            }
        }

        let bf_bmv_set: HashSet<TableKey> = bf_branch_mv.iter().map(|(k, _)| k.clone()).collect();
        let bf_mmv_set: HashSet<TableKey> = bf_main_mv.iter().map(|(k, _)| k.clone()).collect();
        mv_branch_hits += branch_mv_keys
            .iter()
            .filter(|k| bf_bmv_set.contains(*k))
            .count();
        mv_main_hits += main_mv_keys
            .iter()
            .filter(|k| bf_mmv_set.contains(*k))
            .count();
    }

    let denom = (num_queries * top_k) as f64;
    let dense_branch_recall = dense_branch_hits as f64 / denom;
    let dense_main_recall = dense_main_hits as f64 / denom;
    let hybrid_branch_recall = hybrid_branch_hits as f64 / denom;
    let hybrid_main_recall = hybrid_main_hits as f64 / denom;
    let mv_branch_recall = mv_branch_hits as f64 / denom;
    let mv_main_recall = mv_main_hits as f64 / denom;

    assert!(
        dense_branch_recall >= dense_main_recall - 0.01,
        "dense recall regression: branch={dense_branch_recall:.4}, main={dense_main_recall:.4}"
    );
    assert!(
        hybrid_branch_recall >= hybrid_main_recall - 0.01,
        "hybrid recall regression: branch={hybrid_branch_recall:.4}, main={hybrid_main_recall:.4}"
    );
    assert!(
        mv_branch_recall >= mv_main_recall - 0.01,
        "multivec recall regression: branch={mv_branch_recall:.4}, main={mv_main_recall:.4}"
    );
}

#[test]
fn branch_search_three_set_property_dense_hybrid_multivec() {
    run_three_set_property_suite(600, 120, 200);
}

#[test]
#[ignore = "1M-row scale acceptance test; run with the optimized CI profile and --ignored"]
fn branch_search_1m_scale_property_200_queries() {
    run_three_set_property_suite(1_000_000, 1_000, 200);
}

#[test]
fn branch_dense_filter_keeps_overlay_hit_behind_rejected_main_candidates() {
    let (_dir, store, engine) = setup_engine("branch-dense-filter.img", 64 << 20);
    let tid = TableId(511);
    let schema = make_schema(tid, 2, 2, 1);
    engine.create_table(&schema).unwrap();
    let main: Vec<_> = (0..16)
        .map(|id| {
            make_item(
                id,
                vec![0.0, 0.0],
                "rust".into(),
                "cold",
                vec![vec![1.0, 0.0]],
            )
        })
        .collect();
    put_main_batch(&engine, tid, &main);
    create_branch_meta(&store, "feat", None, &schema.name, None, 1_000);
    put_branch(
        &engine,
        tid,
        "feat",
        make_item(
            16,
            vec![1.0, 0.0],
            "rust".into(),
            "hot",
            vec![vec![1.0, 0.0]],
        ),
    );
    let req = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        vector: vec![0.0, 0.0],
        top_k: 1,
        nprobe: Some(1),
        oversample: None,
        partition_key: None,
        filter: Some(FilterExpr {
            expression: "tag = :wanted".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":wanted".into(), AttributeValue::S("hot".into()))]),
        }),
        consistent_read: false,
        include_item: false,
        include_vector: false,
    };
    let hits = engine
        .vector_query_selector(&req, Some(&branch_selector("feat")))
        .unwrap()
        .hits;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].key, doc_key(16));
}

#[test]
fn sparse_document_projection_matches_refresh_and_recount() {
    use crate::engine::hybrid::{
        cache::resolve_doc_id_from_snap, codec::SparseDocRecord, proj::extract_sparse_terms,
    };
    use SparseTokenizerMode::{PreTokenizedSparse, UnicodeWordCjk2Gram};

    for (mode, body) in [
        (
            UnicodeWordCjk2Gram,
            AttributeValue::S("echo echo 東京大学".into()),
        ),
        (UnicodeWordCjk2Gram, AttributeValue::S(String::new())),
        (
            PreTokenizedSparse,
            AttributeValue::SparseVector(vec![(3, 2.5), (7, 1.0)]),
        ),
        (PreTokenizedSparse, AttributeValue::SparseVector(vec![])),
    ] {
        let (_dir, store, engine) = setup_engine("sparse-parity", 32 << 20);
        let tid = TableId(512);
        let mut schema = make_schema(tid, 2, 2, 1);
        let spec = &mut schema.sparse_indexes[0];
        spec.tokenizer = mode;
        let spec = &schema.sparse_indexes[0];
        engine.create_table(&schema).unwrap();
        let mut row = make_item(
            0,
            vec![1.0, 0.0],
            String::new(),
            "hot",
            vec![vec![1.0, 0.0]],
        );
        row.insert(spec.attribute.clone(), body);
        let (len, terms) = extract_sparse_terms(spec, Some(&row)).unwrap().unwrap();
        put_main_batch(&engine, tid, std::slice::from_ref(&row));
        create_branch_meta(&store, "feat", None, &schema.name, None, 1_000);
        let start = crate::keys::row_prefix(tid).unwrap();
        let end = crate::keys::prefix_end(&start);
        let collect = |snap: &volume::Snapshot| {
            let view = View::open(snap, &branch_selector("feat")).unwrap();
            engine
                .vector_registry
                .branch_deltas()
                .get_or_collect(DeltaCollectReq {
                    snap,
                    slab: engine.slab_port().as_ref(),
                    view: &view,
                    table_id: tid,
                    prefix: DeltaScanPrefix {
                        start: &start,
                        end: end.as_deref(),
                    },
                    budget: BranchSearchBudget::default(),
                    store: &store,
                })
                .unwrap()
        };
        {
            let snap = store.snapshot().unwrap();
            let id = resolve_doc_id_from_snap(&snap, tid, &doc_key(0))
                .unwrap()
                .unwrap();
            let key = crate::keys::sparse_doc_key(
                tid,
                crate::keys::deterministic_index_id(&spec.name),
                id,
            )
            .unwrap();
            let record = snap
                .get_with(&key, SparseDocRecord::decode)
                .unwrap()
                .unwrap();
            assert_eq!(record.doc_len, len);
            assert_eq!(
                record.term_ids,
                terms.iter().map(|&(id, _)| id).collect::<Vec<_>>()
            );
            collect(&snap)
                .sparse_delta(&snap, tid, spec, &HashSet::new())
                .unwrap();
        }
        // Main loses the attribute. The branch must restore the original document from history.
        row.remove(&spec.attribute);
        put_main_batch(&engine, tid, &[row]);
        let snap = store.snapshot().unwrap();
        let refreshed = collect(&snap);
        // A cold rebuild would leave this lazy cache empty.
        let warm = refreshed.sparse_deltas.read()[&spec.name].clone();
        engine.vector_registry.purge_table(tid);
        let cold = collect(&snap);
        let ids = cold.shadowed_doc_ids(&snap, tid).unwrap();
        let recount = cold.sparse_delta(&snap, tid, spec, &ids).unwrap();
        for delta in [warm, recount] {
            assert_eq!(delta.doc_count_delta, 1);
            assert_eq!(delta.total_doc_len_delta, i64::from(len));
            assert_eq!(delta.live_doc_lens, [len]);
            assert_eq!(delta.postings.len(), terms.len());
            assert_eq!(delta.df_deltas.len(), terms.len());
            for &(id, weight) in &terms {
                assert_eq!(delta.postings[&id], [(0, weight)]);
                assert_eq!(delta.df_deltas[&id], 1);
            }
        }
    }
}

#[test]
fn sparse_document_extraction_validates_types_and_lengths() {
    use crate::engine::hybrid::proj::extract_sparse_terms;
    let mut schema = make_schema(TableId(512), 2, 2, 1);
    let spec = &mut schema.sparse_indexes[0];
    let text = Item::from([(
        spec.attribute.clone(),
        AttributeValue::S("echo echo".into()),
    )]);
    let sparse = Item::from([(
        spec.attribute.clone(),
        AttributeValue::SparseVector(vec![(3, 1.0), (3, 2.0)]),
    )]);
    assert_eq!(extract_sparse_terms(spec, None).unwrap(), None);
    assert_eq!(
        extract_sparse_terms(spec, Some(&Item::new())).unwrap(),
        None
    );
    assert_eq!(
        extract_sparse_terms(spec, Some(&text)).unwrap().unwrap().0,
        2
    );
    assert!(matches!(
        extract_sparse_terms(spec, Some(&sparse)),
        Err(Error::InvalidArgument(_))
    ));
    spec.tokenizer = SparseTokenizerMode::PreTokenizedSparse;
    assert!(matches!(
        extract_sparse_terms(spec, Some(&text)),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        extract_sparse_terms(spec, Some(&sparse)).unwrap(),
        Some((1, vec![(3, 3.0)]))
    );
    let empty = Item::from([(spec.attribute.clone(), AttributeValue::SparseVector(vec![]))]);
    assert_eq!(
        extract_sparse_terms(spec, Some(&empty)).unwrap(),
        Some((1, vec![]))
    );
}

#[test]
fn branch_sparse_subtracts_shadowed_overflow_record_from_captured_snapshot() {
    let (_dir, store, engine) = setup_engine("branch-sparse-overflow.img", 64 << 20);
    let tid = TableId(512);
    let schema = make_schema(tid, 2, 2, 1);
    engine.create_table(&schema).unwrap();
    let long_body = (0..80)
        .map(|i| format!("token{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let main = make_item(0, vec![1.0, 0.0], long_body, "hot", vec![vec![1.0, 0.0]]);
    put_main_batch(&engine, tid, &[main]);
    create_branch_meta(&store, "feat", None, &schema.name, None, 1_000);
    let overlay = make_item(
        0,
        vec![1.0, 0.0],
        "replacement".into(),
        "hot",
        vec![vec![1.0, 0.0]],
    );
    put_branch(&engine, tid, "feat", overlay.clone());
    store.checkpoint().unwrap();
    let snap = store.snapshot().unwrap();
    let doc_id = crate::engine::hybrid::cache::resolve_doc_id_from_snap(&snap, tid, &doc_key(0))
        .unwrap()
        .unwrap();
    let sidx_id = crate::keys::deterministic_index_id("bm25_idx");
    let key = crate::keys::sparse_doc_key(tid, sidx_id, doc_id).unwrap();
    assert!(snap.visit_inline_sorted(&[&key], |_, _| Ok(())).is_err());

    let (cached_payload, ()) = engine
        .with_payload_index(&snap, &schema, |_| Ok(()))
        .unwrap();
    assert!(cached_payload.state.read().doc_to_key.contains_key(&doc_id));
    engine
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: doc_key(0),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    assert!(!cached_payload.state.read().doc_to_key.contains_key(&doc_id));

    let view = View::open(&snap, &branch_selector("feat")).unwrap();
    let terms = [
        vector::sparse::term_id("token0"),
        vector::sparse::term_id("replacement"),
    ];
    let stats = compute_branch_bm25_stats_for_terms(
        &engine,
        &snap,
        tid,
        &schema.sparse_indexes[0],
        &view,
        BranchSearchBudget::default(),
        &terms,
    )
    .unwrap();
    assert_eq!(
        stats,
        recount_bm25_from_items(&HashMap::from([(0, overlay)]), &terms)
    );
}

#[test]
fn branch_sparse_and_multivec_break_main_cutoff_ties_by_table_key() {
    let (_dir, store, engine) = setup_engine("branch-cutoff-ties.img", 64 << 20);
    let tid = TableId(513);
    let schema = make_schema(tid, 2, 2, 1);
    engine.create_table(&schema).unwrap();
    for id in (0..65).rev() {
        let item = make_item(
            id,
            vec![1.0, 0.0],
            "rust".into(),
            "hot",
            vec![vec![1.0, 0.0]],
        );
        put_main_batch(&engine, tid, &[item]);
    }
    create_branch_meta(&store, "feat", None, &schema.name, None, 1_000);
    let selector = branch_selector("feat");
    let sparse = HybridQueryReq {
        table_id: tid,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("rust".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 1,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: false,
    };
    let hits = engine
        .hybrid_query_selector(&sparse, Some(&selector))
        .unwrap()
        .items;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].key, doc_key(0));

    let multivec = MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0]],
        payload_filter: None,
        top_k: 1,
        consistent_read: false,
        include_item: false,
        explain: false,
    };
    for selector in [None, Some(&selector)] {
        let hits = engine
            .multi_vector_query_selector(&multivec, selector)
            .unwrap()
            .items;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key, doc_key(0));
    }
}

#[test]
fn branch_multivec_scores_captured_version_after_main_update() {
    use crate::engine::hybrid_search::{
        fusion::FilterStage,
        legs::{LegExecCtx, MultivecLegInput, run_multivec_leg},
        with_hybrid_scratch,
    };

    let (_dir, store, engine) = setup_engine("branch-multivec-snapshot.img", 64 << 20);
    let tid = TableId(514);
    let schema = make_schema(tid, 2, 2, 1);
    engine.create_table(&schema).unwrap();
    let make_doc = |token| make_item(0, vec![1.0, 0.0], "rust".into(), "hot", vec![token]);
    put_main_batch(&engine, tid, &[make_doc(vec![1.0, 0.0])]);
    create_branch_meta(&store, "feat", None, &schema.name, None, 1_000);
    let snap = store.snapshot().unwrap();
    let spec = &schema.multi_vector_indexes[0];
    engine
        .with_multivec_index(&snap, tid, spec, |_| Ok(()))
        .unwrap();
    let mv_id = crate::keys::deterministic_index_id(&spec.name);
    let cached = Arc::clone(&engine.vector_registry.multivec_indexes().load()[&(tid, mv_id)]);
    let captured_version = cached.state.read().version;

    put_main_batch(&engine, tid, &[make_doc(vec![5.0, 0.0])]);
    assert!(cached.state.read().version > captured_version);
    assert!(cached.read_at(captured_version).is_none());

    let query = [vec![1.0, 0.0]];
    let shadowed = HashSet::new();
    let score = |snapshot| {
        with_hybrid_scratch(|scratch| {
            run_multivec_leg(
                &LegExecCtx {
                    engine: &engine,
                    snap: snapshot,
                    table_id: tid,
                },
                MultivecLegInput {
                    spec,
                    query_vectors: &query,
                    top_k: 1,
                    shadowed: Some(&shadowed),
                },
                &FilterStage::Unfiltered,
                scratch,
            )
            .map(|(hits, _)| hits)
        })
        .unwrap()
    };
    assert_eq!(score(&snap), vec![(doc_key(0), 1.0)]);
    assert_eq!(score(&store.snapshot().unwrap()), vec![(doc_key(0), 5.0)]);
}

#[test]
fn branch_bm25_stats_match_from_scratch_recount() {
    let (_dir, store, engine) = setup_engine("branch-bm25-recount.img", 32 << 20);
    let tid = TableId(502);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();

    let mut base_items: HashMap<i64, Item> = HashMap::new();
    let docs = [
        (1, "rust storage raft consensus"),
        (2, "rust branch overlay snapshot"),
        (3, "unique_tombstone_term rust wal"),
        (4, "drift_update_before sparse bm25"),
        (5, "drift_delete_alive colbert maxsim"),
        (6, "both_overlay_and_drift quorum epoch"),
        (7, "both_tombstone_and_drift fence merge"),
        (8, "untouched spfresh rabitq ledger"),
    ];
    for (id, text) in docs {
        let item = make_item(
            id,
            vec![1.0, 0.0, 0.0, 0.0],
            text.into(),
            "sys",
            vec![vec![1.0, 0.0, 0.0, 0.0]],
        );
        base_items.insert(id, item.clone());
        engine
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    create_branch_meta(&store, "stats-br", None, &schema.name, None, 1_000);
    let mut branch_truth = base_items;

    let ins = make_item(
        9,
        vec![0.0, 1.0, 0.0, 0.0],
        "brand_new_branch_only_term rust storage".into(),
        "sys",
        vec![vec![0.0, 1.0, 0.0, 0.0]],
    );
    put_branch(&engine, tid, "stats-br", ins.clone());
    branch_truth.insert(9, ins);

    let upd = make_item(
        2,
        vec![0.0, 1.0, 0.0, 0.0],
        "rust consensus consensus consensus".into(),
        "sys",
        vec![vec![0.0, 1.0, 0.0, 0.0]],
    );
    put_branch(&engine, tid, "stats-br", upd.clone());
    branch_truth.insert(2, upd);

    delete_branch(&engine, tid, "stats-br", 3);
    branch_truth.remove(&3);

    // Key 6: in BOTH overlay (updated) AND main drift (updated) -> overlay wins, zero double count.
    let ov6 = make_item(
        6,
        vec![0.0, 0.0, 1.0, 0.0],
        "overlay_wins_over_drift rust".into(),
        "sys",
        vec![vec![0.0, 0.0, 1.0, 0.0]],
    );
    put_branch(&engine, tid, "stats-br", ov6.clone());
    branch_truth.insert(6, ov6);

    // Key 7: in BOTH overlay (tombstoned) AND main drift (updated) -> tombstone wins.
    delete_branch(&engine, tid, "stats-br", 7);
    branch_truth.remove(&7);

    // Main drift AFTER branch creation:
    engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                4,
                vec![0.0, 0.0, 0.0, 1.0],
                "drift_update_after_main_only extra extra".into(),
                "sys",
                vec![vec![0.0, 0.0, 0.0, 1.0]],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    engine
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: doc_key(5),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                10,
                vec![0.0, 0.0, 0.0, 1.0],
                "main_after_fork_leak_check rust".into(),
                "sys",
                vec![vec![0.0, 0.0, 0.0, 1.0]],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    for id in [6, 7] {
        engine
            .put_item(&PutItemReq {
                table_id: tid,
                item: make_item(
                    id,
                    vec![0.0, 0.0, 0.0, 1.0],
                    "main_mutated_overlap rust wal".into(),
                    "sys",
                    vec![vec![0.0, 0.0, 0.0, 1.0]],
                ),
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    let probe_words = [
        "rust",
        "storage",
        "raft",
        "consensus",
        "unique_tombstone_term",
        "brand_new_branch_only_term",
        "drift_update_before",
        "drift_update_after_main_only",
        "drift_delete_alive",
        "main_after_fork_leak_check",
        "overlay_wins_over_drift",
        "main_mutated_overlap",
        "fence",
        "merge",
        "quorum",
        "wal",
        "spfresh",
    ];
    let probe_terms: Vec<u32> = probe_words
        .iter()
        .flat_map(|w| vector::tokenize_unicode_cjk(w).into_iter().map(|(t, _)| t))
        .collect();

    let snap = store.snapshot().unwrap();
    let sel = branch_selector("stats-br");
    let view = View::open(&snap, &sel).unwrap();
    let got = compute_branch_bm25_stats_for_terms(
        &engine,
        &snap,
        tid,
        &schema.sparse_indexes[0],
        &view,
        BranchSearchBudget::default(),
        &probe_terms,
    )
    .unwrap();
    let expected = recount_bm25_from_items(&branch_truth, &probe_terms);

    assert_eq!(got.doc_count, expected.doc_count);
    assert_eq!(got.total_doc_len, expected.total_doc_len);
    assert_eq!(got.avg_dl.to_bits(), expected.avg_dl.to_bits());
    for tid_term in &probe_terms {
        assert_eq!(
            got.df(*tid_term),
            expected.df(*tid_term),
            "df mismatch for term {tid_term}"
        );
    }

    // Verify WeightedLinear fusion executes cleanly under branch stats.
    let hreq = HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![0.0, 1.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("brand_new_branch_only_term rust".into()),
        fusion: FusionStrategy::WeightedLinear {
            dense_weight: 0.5,
            sparse_weight: 0.5,
        },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    };
    let resp = engine.hybrid_query_selector(&hreq, Some(&sel)).unwrap();
    assert_eq!(resp.items[0].key, doc_key(9));
    assert!(resp.plan.is_some());
}

#[test]
fn branch_search_main_drift_never_leaks() {
    let (_dir, store, engine) = setup_engine("branch-drift-isolation.img", 32 << 20);
    let tid = TableId(503);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();

    let base1 = make_item(
        1,
        vec![1.0, 0.0, 0.0, 0.0],
        "alpha original vector".into(),
        "v1",
        vec![vec![1.0, 0.0, 0.0, 0.0]],
    );
    let base2 = make_item(
        2,
        vec![0.0, 1.0, 0.0, 0.0],
        "beta original vector".into(),
        "v1",
        vec![vec![0.0, 1.0, 0.0, 0.0]],
    );
    put_main_batch(&engine, tid, &[base1, base2]);
    SpfreshMaintainer::new(&engine)
        .maintain_once(tid, "dense_idx")
        .unwrap();

    engine.record_branch_timestamp(1_000).unwrap();
    create_branch_meta(&store, "iso-br", None, &schema.name, None, 1_000);
    let sel = branch_selector("iso-br");

    // Mutate main AFTER branch creation:
    engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                1,
                vec![0.0, 0.0, 0.0, 1.0],
                "leaked_update_term".into(),
                "v2",
                vec![vec![0.0, 0.0, 0.0, 1.0]],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    engine
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: doc_key(2),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                3,
                vec![1.0, 0.0, 0.0, 0.0],
                "leaked_insert_term alpha".into(),
                "v1",
                vec![vec![1.0, 0.0, 0.0, 0.0]],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    SpfreshMaintainer::new(&engine)
        .maintain_once(tid, "dense_idx")
        .unwrap();

    let d1 = engine
        .vector_query_selector(
            &VectorQueryReq {
                table_id: tid,
                index_name: "dense_idx".into(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
                top_k: 5,
                nprobe: None,
                oversample: None,
                partition_key: None,
                filter: None,
                consistent_read: false,
                include_item: true,
                include_vector: true,
            },
            Some(&sel),
        )
        .unwrap();
    assert_eq!(d1.hits.len(), 2);
    assert_eq!(d1.hits[0].key, doc_key(1));
    assert!(d1.hits.iter().all(|h| h.key != doc_key(3)));

    let d2 = engine
        .vector_query_selector(
            &VectorQueryReq {
                table_id: tid,
                index_name: "dense_idx".into(),
                vector: vec![0.0, 1.0, 0.0, 0.0],
                top_k: 5,
                nprobe: None,
                oversample: None,
                partition_key: None,
                filter: None,
                consistent_read: false,
                include_item: false,
                include_vector: false,
            },
            Some(&sel),
        )
        .unwrap();
    assert_eq!(d2.hits[0].key, doc_key(2));

    let h_leak = engine
        .hybrid_query_selector(
            &HybridQueryReq {
                table_id: tid,
                dense_index: None,
                dense_vector: None,
                sparse_index: Some("bm25_idx".into()),
                sparse_vector: None,
                text_query: Some("leaked_insert_term leaked_update_term".into()),
                fusion: FusionStrategy::Rrf { k: 60 },
                payload_filter: None,
                top_k: 5,
                nprobe: None,
                ef_search: None,
                consistent_read: false,
                include_item: false,
                explain: false,
            },
            Some(&sel),
        )
        .unwrap();
    assert!(h_leak.items.is_empty());

    let h_beta = engine
        .hybrid_query_selector(
            &HybridQueryReq {
                table_id: tid,
                dense_index: Some("dense_idx".into()),
                dense_vector: Some(vec![0.0, 1.0, 0.0, 0.0]),
                sparse_index: Some("bm25_idx".into()),
                sparse_vector: None,
                text_query: Some("beta".into()),
                fusion: FusionStrategy::Rrf { k: 60 },
                payload_filter: Some(PayloadPredicate::Eq {
                    attribute: "tag".into(),
                    value: PayloadValue::Keyword("v1".into()),
                }),
                top_k: 5,
                nprobe: None,
                ef_search: None,
                consistent_read: false,
                include_item: false,
                explain: false,
            },
            Some(&sel),
        )
        .unwrap();
    assert_eq!(h_beta.items[0].key, doc_key(2));
    assert!(h_beta.items.iter().all(|h| h.key != doc_key(3)));

    let mv1 = engine
        .multi_vector_query_selector(
            &MultiVectorQueryReq {
                table_id: tid,
                index_name: "mv_idx".into(),
                query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                payload_filter: None,
                top_k: 5,
                consistent_read: false,
                include_item: false,
                explain: false,
            },
            Some(&sel),
        )
        .unwrap();
    assert_eq!(mv1.items.len(), 2);
    assert_eq!(mv1.items[0].key, doc_key(1));
    assert!(mv1.items.iter().all(|h| h.key != doc_key(3)));

    let as_of_sel = as_of_ms_selector(1_000);
    let d_asof = engine
        .vector_query_selector(
            &VectorQueryReq {
                table_id: tid,
                index_name: "dense_idx".into(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
                top_k: 5,
                nprobe: None,
                oversample: None,
                partition_key: None,
                filter: None,
                consistent_read: false,
                include_item: false,
                include_vector: false,
            },
            Some(&as_of_sel),
        )
        .unwrap();
    assert_eq!(d_asof.hits.len(), 2);
    assert_eq!(d_asof.hits[0].key, doc_key(1));
    assert!(d_asof.hits.iter().all(|h| h.key != doc_key(3)));
}

#[test]
fn branch_search_budget_fails_closed_with_remedy() {
    assert_eq!(BranchSearchBudget::default().max_exact_rows, 100_000);
    assert_eq!(DEFAULT_MAX_EXACT_ROWS, 100_000);

    let (_dir, store, engine) = setup_engine("branch-budget-fail-closed.img", 32 << 20);
    let tid = TableId(504);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();

    let seed: Vec<Item> = (0..10)
        .map(|i| {
            make_item(
                i,
                vec![1.0, 0.0, 0.0, 0.0],
                "rust storage".into(),
                "sys",
                vec![vec![1.0, 0.0, 0.0, 0.0]],
            )
        })
        .collect();
    put_main_batch(&engine, tid, &seed);
    create_branch_meta(&store, "budget-br", None, &schema.name, None, 1_000);
    let sel = branch_selector("budget-br");

    // 3 overlay changes + 2 main drift changes = 5 exact rows total.
    for i in 10..13 {
        put_branch(
            &engine,
            tid,
            "budget-br",
            make_item(
                i,
                vec![0.0, 1.0, 0.0, 0.0],
                "overlay row".into(),
                "sys",
                vec![vec![0.0, 1.0, 0.0, 0.0]],
            ),
        );
    }
    for i in 0..2 {
        engine
            .put_item(&PutItemReq {
                table_id: tid,
                item: make_item(
                    i,
                    vec![0.0, 0.0, 1.0, 0.0],
                    "drift row".into(),
                    "sys",
                    vec![vec![0.0, 0.0, 1.0, 0.0]],
                ),
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    let vreq = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 5,
        nprobe: None,
        oversample: None,
        partition_key: None,
        filter: None,
        consistent_read: false,
        include_item: false,
        include_vector: false,
    };
    let hreq = HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("rust".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: false,
    };
    let mvreq = MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
        payload_filter: None,
        top_k: 5,
        consistent_read: false,
        include_item: false,
        explain: false,
    };

    // Exact boundary (5 == 5): all three succeed.
    let exact_ok = BranchSearchBudget { max_exact_rows: 5 };
    engine
        .vector_query_selector_with_budget(&vreq, Some(&sel), exact_ok)
        .unwrap();
    engine
        .hybrid_query_selector_with_budget(&hreq, Some(&sel), exact_ok)
        .unwrap();
    engine
        .multi_vector_query_selector_with_budget(&mvreq, Some(&sel), exact_ok)
        .unwrap();

    // Past budget (5 > 4): all three fail closed with BranchSearchTooLarge naming `gamja branch` merge/rebase.
    let too_small = BranchSearchBudget { max_exact_rows: 4 };
    for err in [
        engine
            .vector_query_selector_with_budget(&vreq, Some(&sel), too_small)
            .unwrap_err(),
        engine
            .hybrid_query_selector_with_budget(&hreq, Some(&sel), too_small)
            .unwrap_err(),
        engine
            .multi_vector_query_selector_with_budget(&mvreq, Some(&sel), too_small)
            .unwrap_err(),
    ] {
        match err {
            Error::ResourceExhausted(msg) => {
                assert!(
                    msg.contains("BranchSearchTooLarge"),
                    "missing BranchSearchTooLarge in: {msg}"
                );
                assert!(
                    msg.contains("gamja branch") && msg.contains("merge") && msg.contains("rebase"),
                    "missing gamja branch merge/rebase remedy in: {msg}"
                );
            }
            other => panic!("expected Error::ResourceExhausted, got {other:?}"),
        }
    }
}

#[test]
fn bounded_dense_expansion_1m_scale_invariant() {
    let shadowed = (0..1_000i64).map(|i| (doc_key(i), None)).collect();
    let mut requested_ks = Vec::new();
    let (cands, probed) = run_bounded_dense_expansion(10, &shadowed, |request_k| {
        requested_ks.push(request_k);
        let candidates: Vec<(f32, TableKey)> = (0..request_k)
            .map(|r| (r as f32 * 0.001, doc_key(r as i64)))
            .collect();
        Ok(MainDenseCandidates {
            candidates,
            probed_lists: 8,
            delta_returned: 0,
            spfresh_returned: request_k,
        })
    })
    .unwrap();

    assert_eq!(probed, 8);
    assert_eq!(requested_ks.len(), MAX_MAIN_REQUERIES + 1);
    assert_eq!(requested_ks, vec![10, 20, 30, 40, 50]);
    assert!(cands.is_empty());

    let sparse_shadowed = (0..7i64).map(|i| (doc_key(i), None)).collect();
    let mut sparse_ks = Vec::new();
    let (sparse_cands, _) = run_bounded_dense_expansion(10, &sparse_shadowed, |request_k| {
        sparse_ks.push(request_k);
        let candidates: Vec<(f32, TableKey)> = (0..request_k)
            .map(|r| (r as f32 * 0.001, doc_key(r as i64)))
            .collect();
        Ok(MainDenseCandidates {
            candidates,
            probed_lists: 8,
            delta_returned: 0,
            spfresh_returned: request_k,
        })
    })
    .unwrap();
    assert_eq!(sparse_ks, vec![10, 17]);
    assert_eq!(sparse_cands.len(), 10);
    assert_eq!(sparse_cands[0].1, doc_key(7));
    assert_eq!(sparse_cands[9].1, doc_key(16));
}

#[test]
fn branch_search_nested_child_respects_overlay_cutoffs() {
    let (_dir, store, engine) = setup_engine("branch-nested-cutoffs.img", 32 << 20);
    let tid = TableId(505);
    use contracts::table::{AttributeType, KeyAttribute, LocalSecondaryIndex, Projection};
    let mut schema = make_schema(tid, 4, 4, 4);
    schema.lsis.push(LocalSecondaryIndex {
        name: "by-tag".into(),
        sort_key: KeyAttribute {
            name: "tag".into(),
            kind: AttributeType::String,
        },
        projection: Projection::All,
    });
    engine.create_table(&schema).unwrap();

    put_main_batch(
        &engine,
        tid,
        &[make_item(
            1,
            vec![0.0, 0.0, 0.0, 1.0],
            "base".into(),
            "sys",
            vec![vec![0.0, 0.0, 0.0, 1.0]],
        )],
    );

    let parent_id = create_branch_meta(&store, "parent", None, &schema.name, None, 1_000);
    // An unrelated malformed catalog entry makes any metadata walk fail.
    let unrelated = branch::keys::branch_meta_key(&BranchId::parse("unrelated").unwrap());
    store
        .transaction(|tx| tx.put(&unrelated, b"unreadable"))
        .unwrap();
    let item = |id| {
        make_item(
            id,
            vec![1.0; 4],
            "revived".into(),
            "extra",
            vec![vec![1.0; 4]],
        )
    };
    put_branch(&engine, tid, "parent", item(4));
    delete_branch(&engine, tid, "parent", 4);
    put_branch(
        &engine,
        tid,
        "parent",
        make_item(
            2,
            vec![1.0, 0.0, 0.0, 0.0],
            "parent_before_child".into(),
            "sys",
            vec![vec![1.0, 0.0, 0.0, 0.0]],
        ),
    );

    let snap = store.snapshot().unwrap();
    assert!(
        snap.scan_prefix(branch::keys::OHIST, None, 1)
            .unwrap()
            .entries
            .is_empty()
    );
    let parent = branch::get_branch_from_snapshot(&snap, &parent_id).unwrap();
    drop(snap);
    store.transaction(|tx| tx.delete(&unrelated)).unwrap();
    let child_id = create_branch_meta(
        &store,
        "child",
        Some("parent"),
        &schema.name,
        Some(parent.base_generation),
        2_000,
    );
    let prefix = crate::keys::lsi_pk_prefix(
        tid,
        crate::keys::deterministic_index_id("by-tag"),
        &doc_key(2).pk,
    )
    .unwrap();
    let view = branch::OverlayView::open(store.clone(), &child_id, None).unwrap();
    let before = view.scan_merged(&prefix, None, 16).unwrap();
    assert_eq!(before.len(), 2);
    put_branch(&engine, tid, "parent", item(4));
    put_branch(
        &engine,
        tid,
        "parent",
        make_item(
            3,
            vec![1.0, 0.0, 0.0, 0.0],
            "parent_after_child".into(),
            "sys",
            vec![vec![1.0, 0.0, 0.0, 0.0]],
        ),
    );
    put_branch(
        &engine,
        tid,
        "parent",
        make_item(
            2,
            vec![0.0, 1.0, 0.0, 0.0],
            "parent_mutated_after_child".into(),
            "changed",
            vec![vec![0.0, 1.0, 0.0, 0.0]],
        ),
    );

    delete_branch(&engine, tid, "parent", 2);
    assert_eq!(view.scan_merged(&prefix, None, 16).unwrap(), before);
    for (id, present) in [(2, true), (3, false), (4, false)] {
        assert_eq!(
            view.get(&crate::keys::row_key(tid, &doc_key(id)).unwrap())
                .unwrap()
                .is_some(),
            present
        );
    }
    let child_sel = branch_selector("child");
    let resp = engine
        .vector_query_selector(
            &VectorQueryReq {
                table_id: tid,
                index_name: "dense_idx".into(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
                top_k: 5,
                nprobe: None,
                oversample: None,
                partition_key: None,
                filter: None,
                consistent_read: false,
                include_item: true,
                include_vector: false,
            },
            Some(&child_sel),
        )
        .unwrap();
    assert_eq!(resp.hits.len(), 2);
    assert_eq!(resp.hits[0].key, doc_key(2));
    assert_eq!(
        resp.hits[0].item.as_ref().unwrap().get("body"),
        Some(&AttributeValue::S("parent_before_child".into()))
    );
    assert!(resp.hits.iter().all(|h| h.key != doc_key(3)));
}

#[test]
fn branch_drift_discovery_is_o_changed_under_large_retained_history() {
    let (_dir, store, engine) = setup_engine("o-changed-history", 64 << 20);
    let tid = TableId(910);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();

    // Seed initial rows on main.
    let seed_rows: Vec<Item> = (0..64i64)
        .map(|i| {
            make_item(
                i,
                vec![1.0, (i as f32) * 0.01, 0.0, 0.0],
                format!("seed_{i} common_token"),
                "seed",
                vec![vec![1.0, 0.0, 0.0, 0.0]],
            )
        })
        .collect();
    put_main_batch(&engine, tid, &seed_rows);

    // Pin an older branch so subsequent main mutations retain a large history log.
    create_branch_meta(&store, "old-pin", None, &schema.name, None, 1_000);
    let old_pin_gen = store.generation().unwrap();

    // Perform 300 distinct main mutations (12 batches x 25 rows) retained by `old-pin`.
    for round in 0..12i64 {
        let batch: Vec<Item> = (0..25i64)
            .map(|offset| {
                let step = round * 25 + offset;
                let doc_id = step % 64;
                make_item(
                    doc_id,
                    vec![0.0, 1.0, (step as f32) * 0.001, 0.0],
                    format!("retained_step_{step} common_token"),
                    "retained",
                    vec![vec![0.0, 1.0, 0.0, 0.0]],
                )
            })
            .collect();
        put_main_batch(&engine, tid, &batch);
    }

    // Create a newer branch after all 300 retained mutations: it has zero drift.
    create_branch_meta(&store, "fresh", None, &schema.name, None, 2_000);
    let fresh_sel = branch_selector("fresh");
    let row_pfx = crate::keys::row_prefix(tid).unwrap();
    let row_end = crate::keys::prefix_end(&row_pfx);

    let snap0 = store.snapshot().unwrap();
    // Confirm a large retained change-index log exists above `old-pin`.
    let (_, retained_stats) = branch::changed_since_counted(
        &snap0,
        Some(&row_pfx),
        old_pin_gen,
        None,
        branch::MAX_CHANGE_SCAN_LIMIT,
    )
    .unwrap();
    assert!(
        retained_stats.index_keys_read >= 300,
        "expected >= 300 retained change-index keys above old-pin, got {}",
        retained_stats.index_keys_read
    );

    let view0 = View::open(&snap0, &fresh_sel).unwrap();
    let delta0 = engine
        .vector_registry
        .branch_deltas()
        .get_or_collect(DeltaCollectReq {
            snap: &snap0,
            slab: engine.slab_port().as_ref(),
            view: &view0,
            table_id: tid,
            prefix: DeltaScanPrefix {
                start: &row_pfx,
                end: row_end.as_deref(),
            },
            budget: BranchSearchBudget::default(),
            store: &store,
        })
        .unwrap();
    assert_eq!(delta0.exact_rows, 0);
    assert_eq!(
        delta0.drift_scan_stats.index_keys_read, 0,
        "zero-drift branch must not scan retained history from older pinned branches"
    );
    assert_eq!(delta0.drift_preimage_lookups, 0);
    drop(delta0);
    drop(snap0);

    // Now mutate exactly K = 3 distinct rows on main after `fresh` forked.
    let changed_ids = [2i64, 17, 45];
    for &doc_id in &changed_ids {
        engine
            .put_item(&PutItemReq {
                table_id: tid,
                item: make_item(
                    doc_id,
                    vec![0.0, 0.0, 0.0, 1.0],
                    format!("post_fresh_{doc_id}"),
                    "post",
                    vec![vec![0.0, 0.0, 0.0, 1.0]],
                ),
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    // Incremental refresh on the cached zero-drift delta visits only post-fresh change-index keys
    // and performs exactly K = 3 point pre-image lookups (never scanning retained history).
    let snap1 = store.snapshot().unwrap();
    let view1 = View::open(&snap1, &fresh_sel).unwrap();
    let delta_inc = engine
        .vector_registry
        .branch_deltas()
        .get_or_collect(DeltaCollectReq {
            snap: &snap1,
            slab: engine.slab_port().as_ref(),
            view: &view1,
            table_id: tid,
            prefix: DeltaScanPrefix {
                start: &row_pfx,
                end: row_end.as_deref(),
            },
            budget: BranchSearchBudget::default(),
            store: &store,
        })
        .unwrap();
    assert_eq!(delta_inc.exact_rows, changed_ids.len());
    assert_eq!(delta_inc.drift_preimage_lookups, changed_ids.len() as u64);
    let inc_keys_read = delta_inc.drift_scan_stats.index_keys_read;
    assert!(
        inc_keys_read < retained_stats.index_keys_read / 10,
        "expected O(changed) index scan ({inc_keys_read}) << retained history ({})",
        retained_stats.index_keys_read
    );
    drop(delta_inc);

    // Cold collection (empty cache) visits the exact same O(changed) post-fresh entries.
    engine.vector_registry.purge_table(tid);
    let delta_cold = engine
        .vector_registry
        .branch_deltas()
        .get_or_collect(DeltaCollectReq {
            snap: &snap1,
            slab: engine.slab_port().as_ref(),
            view: &view1,
            table_id: tid,
            prefix: DeltaScanPrefix {
                start: &row_pfx,
                end: row_end.as_deref(),
            },
            budget: BranchSearchBudget::default(),
            store: &store,
        })
        .unwrap();
    assert_eq!(delta_cold.exact_rows, changed_ids.len());
    assert_eq!(delta_cold.drift_scan_stats.index_keys_read, inc_keys_read);
    assert_eq!(delta_cold.drift_preimage_lookups, changed_ids.len() as u64);
    for &doc_id in &changed_ids {
        assert!(delta_cold.shadowed.contains_key(&doc_key(doc_id)));
    }
}

#[test]
fn branch_delta_rejects_watermark_when_staged_change_commits_after_snapshot() {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
    };

    struct CaptureOnCommit {
        store: Arc<volume::Store>,
        armed: AtomicBool,
        captured: mpsc::Sender<volume::Snapshot>,
        resume: parking_lot::Mutex<mpsc::Receiver<()>>,
    }

    impl crate::engine::KvDurabilityPort for CaptureOnCommit {
        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> model::Result<bool> {
            if self.armed.swap(false, Ordering::AcqRel) {
                // The outer write holds the per-store history mutex through this callback.
                // Advance only the physical generation without re-entering table history.
                self.store.commit_kv_ops(
                    &[volume::KvOp::Put(b"watermark_tick", b"tick")],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )?;
                // WAL publication alone can retain the base generation.
                self.store.flush_delta_overlay()?;
                self.captured.send(self.store.snapshot()?).unwrap();
                self.resume.lock().recv().unwrap();
            }
            Ok(false)
        }
    }

    let (_dir, store) = temp_store("late-drift-watermark", 64 << 20).unwrap();
    let (capture_tx, capture_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let bridge = Arc::new(CaptureOnCommit {
        store: Arc::clone(&store),
        armed: AtomicBool::new(false),
        captured: capture_tx,
        resume: parking_lot::Mutex::new(resume_rx),
    });
    let engine = Arc::new(TableEngine::with_bridge_for_test(
        Arc::clone(&store),
        bridge.clone(),
    ));
    let tid = TableId(913);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();
    let original = make_item(
        1,
        vec![1.0, 0.0, 0.0, 0.0],
        "branch base".into(),
        "original",
        vec![vec![1.0, 0.0, 0.0, 0.0]],
    );
    crate::test_support::put(&engine, tid, original.clone()).unwrap();
    create_branch_meta(&store, "dev", None, &schema.name, None, 1_000);
    let sel = branch_selector("dev");
    let query = VectorQueryReq {
        include_vector: true,
        ..crate::test_support::vec_req(tid, "dense_idx", vec![1.0, 0.0, 0.0, 0.0], 1)
    };
    let initial = engine.vector_query_selector(&query, Some(&sel)).unwrap();
    let base_gen = store.generation().unwrap();
    assert_eq!(initial.hits[0].item.as_ref(), Some(&original));

    // The bridge runs after staging the change at G. The unrelated write advances the
    // store to G and the query captures that snapshot while the guard is still held.
    bridge.armed.store(true, Ordering::Release);
    let replacement = make_item(
        1,
        vec![0.0, 1.0, 0.0, 0.0],
        "updated main".into(),
        "replacement",
        vec![vec![0.0, 1.0, 0.0, 0.0]],
    );
    let writer_engine = Arc::clone(&engine);
    let writer = thread::spawn(move || crate::test_support::put(&writer_engine, tid, replacement));
    let captured = capture_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    let capture_gen = captured.generation();
    let pending_writer = Arc::new(parking_lot::Mutex::new(Some((resume_tx, writer))));
    let finish_write = move || {
        if let Some((resume, writer)) = pending_writer.lock().take() {
            resume.send(()).unwrap();
            writer.join().unwrap().unwrap();
        }
    };

    let cache = engine.vector_registry.branch_deltas();
    // A generation-first check sees G and commits the writer before reading the counter.
    // A counter-first check sees the in-flight writer and skips the generation read.
    *cache.after_generation_read.lock() = Some(Box::new({
        let finish_write = finish_write.clone();
        move |generation| {
            finish_write();
            assert_eq!(generation, capture_gen);
        }
    }));
    let row_pfx = crate::keys::row_prefix(tid).unwrap();
    let row_end = crate::keys::prefix_end(&row_pfx);
    let at_capture = cache.get_or_collect(DeltaCollectReq {
        snap: &captured,
        slab: engine.slab_port().as_ref(),
        view: &View::open(&captured, &sel).unwrap(),
        table_id: tid,
        prefix: DeltaScanPrefix {
            start: &row_pfx,
            end: row_end.as_deref(),
        },
        budget: BranchSearchBudget::default(),
        store: &store,
    });
    cache.after_generation_read.lock().take();
    finish_write();
    let at_capture = at_capture.unwrap();
    assert_eq!(at_capture.exact_rows, 0);
    drop(at_capture);

    store.flush_delta_overlay().unwrap();
    let committed = store.snapshot().unwrap();
    assert_eq!(capture_gen, base_gen + 1);
    assert_eq!(committed.generation(), capture_gen + 1);
    let changes = branch::changed_since(&committed, Some(&row_pfx), base_gen, None, 2).unwrap();
    assert_eq!(changes.keys.len(), 1);
    assert_eq!(changes.keys[0].generation, capture_gen);

    let warmed = engine.vector_query_selector(&query, Some(&sel)).unwrap();
    engine.vector_registry.purge_table(tid);
    let cold = engine.vector_query_selector(&query, Some(&sel)).unwrap();
    assert_eq!(warmed.hits, cold.hits);
    assert_eq!(warmed.hits, initial.hits);
}

#[test]
fn branch_shadow_index_distinguishes_main_masked_and_tail_rows() {
    use super::delta::{ShadowedRows, record_shadowed_row};
    let mut index = ShadowedRows::new();
    let mut rows = Vec::new();
    let masked = doc_key(0);
    record_shadowed_row(&mut index, &mut rows, masked.clone(), None);
    for id in 1..=4096 {
        record_shadowed_row(&mut index, &mut rows, doc_key(id), Some(Item::new()));
    }
    assert_eq!(index.get(&masked), Some(&None));
    for id in 4097..=5120 {
        assert_eq!(index.get(&doc_key(id)), None);
    }
    for id in [1, 4096] {
        let key = doc_key(id);
        let ordinal = index[&key].unwrap();
        assert_eq!(ordinal, id as usize - 1);
        assert_eq!(rows[ordinal].key, key);
    }
}

#[test]
fn branch_hybrid_hydrates_indexed_rows_after_incremental_refresh() {
    let (_dir, store, engine) = setup_engine("hybrid-hydration", 64 << 20);
    let tid = TableId(912);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();
    let vector = vec![1.0, 0.0, 0.0, 0.0];
    let row =
        |id, text: &str| make_item(id, vector.clone(), text.into(), "tag", vec![vector.clone()]);
    let main = row(0, "common untouched");
    let overlay = row(1, "common overlay");
    let historical = row(3, "common historical");
    put_main_batch(
        &engine,
        tid,
        &[
            main.clone(),
            row(1, "common base"),
            row(2, "common deleted"),
            historical.clone(),
        ],
    );
    create_branch_meta(&store, "dev", None, &schema.name, None, 1_000);
    let sel = branch_selector("dev");
    put_branch(&engine, tid, "dev", overlay.clone());
    delete_branch(&engine, tid, "dev", 2);
    let mut req = HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vector.clone()),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("common".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 8,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: false,
    };
    let query = |req: &HybridQueryReq| engine.hybrid_query_selector(req, Some(&sel)).unwrap().items;
    assert_eq!(query(&req).len(), 3);
    put_main_batch(
        &engine,
        tid,
        &[
            row(1, "common replaced"),
            row(3, "common changed"),
            row(4, "common new"),
        ],
    );

    let expected = HashMap::from([
        (doc_key(0), main),
        (doc_key(1), overlay),
        (doc_key(3), historical),
    ]);
    for (dense, sparse) in [(true, true), (true, false), (false, true)] {
        req.dense_index = dense.then(|| "dense_idx".into());
        req.dense_vector = dense.then(|| vector.clone());
        req.sparse_index = sparse.then(|| "bm25_idx".into());
        req.text_query = sparse.then(|| "common".into());
        for include in [true, false] {
            req.include_item = include;
            let perf = engine.cold_runtime.perf();
            let before = perf.item_hydration_reads();
            let hits = query(&req);
            assert_eq!(perf.item_hydration_reads() - before, u64::from(include));
            assert_eq!(hits.len(), expected.len());
            for (key, item) in &expected {
                let hit = hits.iter().find(|h| h.key == *key).unwrap();
                assert_eq!(hit.item.as_ref(), include.then_some(item));
                assert_eq!(hit.dense_rank.is_some(), dense);
                assert_eq!(hit.sparse_rank.is_some(), sparse);
            }
        }
    }

    // All winners miss the delta index and must hydrate from main only on demand.
    req.text_query = Some("untouched".into());
    for include in [true, false] {
        req.include_item = include;
        let hits = query(&req);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key, doc_key(0));
        assert_eq!(
            hits[0].item.as_ref(),
            include.then(|| &expected[&doc_key(0)])
        );
    }
}

#[test]
fn branch_delta_incremental_refresh_matches_fresh_collect_across_modalities() {
    let (_dir, store, engine) = setup_engine("inc-refresh-modalities", 64 << 20);
    let tid = TableId(911);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();

    // Create a second unrelated table to generate cross-table snapshot advances.
    let other_schema = simple_schema(TableId(tid.0 + 1), "unrelated_tbl", "pk", true);
    engine.create_table(&other_schema).unwrap();

    let seed_rows: Vec<Item> = (0..24i64)
        .map(|i| {
            make_item(
                i,
                vec![(i as f32 + 1.0).cos(), (i as f32 + 1.0).sin(), 0.25, 0.0],
                format!("alpha doc_{i} shared_term"),
                if i % 2 == 0 { "even" } else { "odd" },
                vec![vec![
                    (i as f32 + 1.0).cos(),
                    (i as f32 + 1.0).sin(),
                    0.25,
                    0.0,
                ]],
            )
        })
        .collect();
    put_main_batch(&engine, tid, &seed_rows);

    create_branch_meta(&store, "dev", None, &schema.name, None, 1_000);
    // Overlay write on doc 1 and tombstone on doc 2.
    put_branch(
        &engine,
        tid,
        "dev",
        make_item(
            1,
            vec![1.0, 0.0, 0.0, 0.0],
            "alpha overlay_one rare_term".into(),
            "even",
            vec![vec![1.0, 0.0, 0.0, 0.0]],
        ),
    );
    delete_branch(&engine, tid, "dev", 2);

    let dev_sel = branch_selector("dev");
    let dense_req = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 10,
        nprobe: None,
        oversample: None,
        partition_key: None,
        filter: None,
        consistent_read: false,
        include_item: true,
        include_vector: false,
    };
    let hybrid_req = HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("alpha shared_term rare_term".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "tag".into(),
            value: PayloadValue::Keyword("even".into()),
        }),
        top_k: 10,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: false,
    };
    let mv_req = MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
        payload_filter: None,
        top_k: 10,
        consistent_read: false,
        include_item: true,
        explain: false,
    };

    // Warm all lazy sub-caches (dense_matrices, shadowed_doc_ids, sparse_deltas, multivec_views, payload_attrs).
    let _ = engine
        .vector_query_selector(&dense_req, Some(&dev_sel))
        .unwrap();
    let _ = engine
        .hybrid_query_selector(&hybrid_req, Some(&dev_sel))
        .unwrap();
    let _ = engine
        .multi_vector_query_selector(&mv_req, Some(&dev_sel))
        .unwrap();

    // Step 1: Unrelated table write advances store.generation() with zero drift on `tid`.
    let mut other_item: Item = BTreeMap::new();
    other_item.insert("pk".into(), AttributeValue::S("u".into()));
    other_item.insert("sk".into(), AttributeValue::N("1".into()));
    engine
        .put_item(&PutItemReq {
            table_id: other_schema.id,
            item: other_item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();

    let dense_zero = engine
        .vector_query_selector(&dense_req, Some(&dev_sel))
        .unwrap();
    let hybrid_zero = engine
        .hybrid_query_selector(&hybrid_req, Some(&dev_sel))
        .unwrap();
    let mv_zero = engine
        .multi_vector_query_selector(&mv_req, Some(&dev_sel))
        .unwrap();

    // Step 2: Main mutates overlay-shadowed doc 1, unshadowed doc 3, deletes doc 4, inserts new doc 99.
    for item in [
        make_item(
            1,
            vec![0.0, 0.0, 0.0, 1.0],
            "main_overwrote_doc1".into(),
            "odd",
            vec![vec![0.0, 0.0, 0.0, 1.0]],
        ),
        make_item(
            3,
            vec![0.0, 0.0, 1.0, 0.0],
            "main_drifted_doc3".into(),
            "odd",
            vec![vec![0.0, 0.0, 1.0, 0.0]],
        ),
        make_item(
            99,
            vec![1.0, 0.0, 0.0, 0.0],
            "alpha rare_term main_only_new".into(),
            "even",
            vec![vec![1.0, 0.0, 0.0, 0.0]],
        ),
    ] {
        engine
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }
    engine
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: doc_key(4),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();

    // Run queries via incremental cache refresh.
    let dense_inc = engine
        .vector_query_selector(&dense_req, Some(&dev_sel))
        .unwrap();
    let hybrid_inc = engine
        .hybrid_query_selector(&hybrid_req, Some(&dev_sel))
        .unwrap();
    let mv_inc = engine
        .multi_vector_query_selector(&mv_req, Some(&dev_sel))
        .unwrap();

    // Compare against cold collection after purging table caches.
    engine.vector_registry.purge_table(tid);
    let dense_cold = engine
        .vector_query_selector(&dense_req, Some(&dev_sel))
        .unwrap();
    let hybrid_cold = engine
        .hybrid_query_selector(&hybrid_req, Some(&dev_sel))
        .unwrap();
    let mv_cold = engine
        .multi_vector_query_selector(&mv_req, Some(&dev_sel))
        .unwrap();

    let hit_sig = |hits: &[contracts::table::VectorSearchHit]| -> Vec<(TableKey, u32)> {
        hits.iter()
            .map(|h| (h.key.clone(), h.score.to_bits()))
            .collect()
    };
    let hybrid_sig = |items: &[contracts::table::HybridScoredItem]| -> Vec<(TableKey, u32)> {
        items
            .iter()
            .map(|h| (h.key.clone(), h.score.to_bits()))
            .collect()
    };
    assert_eq!(hit_sig(&dense_inc.hits), hit_sig(&dense_cold.hits));
    assert_eq!(
        hybrid_sig(&hybrid_inc.items),
        hybrid_sig(&hybrid_cold.items)
    );
    assert_eq!(hit_sig(&mv_inc.items), hit_sig(&mv_cold.items));
    assert_eq!(hit_sig(&dense_zero.hits), hit_sig(&dense_cold.hits));
    assert_eq!(
        hybrid_sig(&hybrid_zero.items),
        hybrid_sig(&hybrid_cold.items)
    );
    assert_eq!(hit_sig(&mv_zero.items), hit_sig(&mv_cold.items));
    // Brand-new main doc 99 must stay invisible on `dev`.
    assert!(dense_inc.hits.iter().all(|h| h.key != doc_key(99)));
    assert!(hybrid_inc.items.iter().all(|h| h.key != doc_key(99)));
    assert!(mv_inc.items.iter().all(|h| h.key != doc_key(99)));
}

#[test]
fn branch_multivec_borrows_tokens_and_clones_only_final_delta_hits() {
    use super::multivec::DELTA_ITEM_CLONES;

    let (_dir, store, engine) = setup_engine("branch-maxsim-borrow", 64 << 20);
    let tid = TableId(912);
    let schema = make_schema(tid, 4, 4, 4);
    engine.create_table(&schema).unwrap();
    let doc = |id, score| {
        make_item(
            id,
            vec![1.0, 0.0, 0.0, 0.0],
            format!("doc {id}"),
            "keep",
            vec![vec![score, 0.0, 0.0, 0.0]; 64],
        )
    };
    put_main_batch(&engine, tid, &[doc(10, 10.0), doc(9, 9.0)]);
    create_branch_meta(&store, "dev", None, &schema.name, None, 1_000);
    let sel = branch_selector("dev");
    for id in 1..=8 {
        put_branch(&engine, tid, "dev", doc(id, id as f32));
    }
    let mut missing = doc(0, 100.0);
    missing.remove("mv");
    put_branch(&engine, tid, "dev", missing);

    let req = MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
        payload_filter: None,
        top_k: 3,
        consistent_read: false,
        include_item: true,
        explain: false,
    };
    let run = |query: &MultiVectorQueryReq, expected_clones| {
        DELTA_ITEM_CLONES.set(0);
        let hits = engine
            .multi_vector_query_selector(query, Some(&sel))
            .unwrap()
            .items;
        assert_eq!(DELTA_ITEM_CLONES.get(), expected_clones);
        hits
    };
    let check_view = |count| {
        let snap = store.snapshot().unwrap();
        let start = crate::keys::row_prefix(tid).unwrap();
        let delta = engine
            .vector_registry
            .branch_deltas()
            .get_or_collect(DeltaCollectReq {
                snap: &snap,
                slab: engine.slab_port().as_ref(),
                view: &View::open(&snap, &sel).unwrap(),
                table_id: tid,
                prefix: DeltaScanPrefix {
                    start: &start,
                    end: crate::keys::prefix_end(&start).as_deref(),
                },
                budget: BranchSearchBudget::default(),
                store: &store,
            })
            .unwrap();
        let view = delta.multivec_view(&schema.multi_vector_indexes[0]);
        assert_eq!(view.live_indices.len(), count);
        for &idx in &view.live_indices {
            let item = &delta.live_rows[idx].item;
            let AttributeValue::MultiVector(tokens) = &item["mv"] else {
                panic!("missing tokens")
            };
            assert!(std::ptr::eq(view.tokens(item).unwrap(), tokens.as_slice()));
        }
    };

    let cold = run(&req, 1);
    for (hit, id) in cold.iter().zip([10, 9, 8]) {
        assert_eq!(hit.key, doc_key(id));
        assert_eq!(hit.score, id as f32);
        assert_eq!(hit.item, Some(doc(id, id as f32)));
    }
    assert_eq!(cold.len(), 3);
    assert_eq!(run(&req, 1), cold);
    check_view(8);

    // After drift the winning row comes from its preimage, not the current main row.
    put_main_batch(&engine, tid, &[doc(10, -1.0)]);
    assert_eq!(run(&req, 2), cold);
    check_view(9);
    let mut one = MultiVectorQueryReq { top_k: 1, ..req };
    assert_eq!(run(&one, 1), cold[..1]);
    one.include_item = false;
    let hits = run(&one, 0);
    assert_eq!(hits[0].key, doc_key(10));
    assert!(hits[0].item.is_none());
    one.query_vectors[0].pop();
    assert!(matches!(
        engine.multi_vector_query_selector(&one, Some(&sel)),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(DELTA_ITEM_CLONES.get(), 0);
}

#[test]
fn numeric_payload_filters_agree_across_main_overlay_and_history() {
    let (_dir, store, engine) = setup_engine("numeric-filter.img", 64 << 20);
    let tid = TableId(1648);
    let mut schema = make_schema(tid, 2, 2, 1);
    let field = "quartz_offset";
    schema.payload_indexes.push(PayloadIndexSpec {
        name: "offset_lookup".into(),
        attribute: field.into(),
        field_type: PayloadFieldType::Numeric,
    });
    engine.create_table(&schema).unwrap();
    let row = |id, number: Option<&str>| {
        let mut item = make_item(
            id,
            vec![1., 0.],
            "quartz".into(),
            "sample",
            vec![vec![1., 0.]],
        );
        if let Some(n) = number {
            item.insert(field.into(), AttributeValue::N(n.into()));
        }
        item
    };
    let numbers = [
        Some("1"),
        Some("1.0000000000000002"),
        Some("-0"),
        Some("9007199254740992"),
        None,
    ];
    let mut rows = Vec::new();
    for (i, n) in numbers.into_iter().enumerate() {
        for offset in 0..3 {
            rows.push(row(i as i64 * 3 + offset, n));
        }
    }
    put_main_batch(&engine, tid, &rows);
    let check = |selector: Option<&BranchSelector>| {
        for (value, expected) in [
            (PayloadValue::Int(1), vec![0, 1, 2]),
            (PayloadValue::Float(1.0_f64.next_up()), vec![3, 4, 5]),
            (PayloadValue::Float(0.), vec![6, 7, 8]),
            (PayloadValue::Float(-0.), vec![6, 7, 8]),
            (PayloadValue::Int(9_007_199_254_740_993), vec![9, 10, 11]),
            (PayloadValue::Float(1.0_f64.next_down()), vec![]),
        ] {
            for pred in [
                PayloadPredicate::Eq {
                    attribute: field.into(),
                    value: value.clone(),
                },
                PayloadPredicate::In {
                    attribute: field.into(),
                    values: vec![PayloadValue::Int(-42), value],
                },
            ] {
                let hybrid = HybridQueryReq {
                    table_id: tid,
                    dense_index: Some("dense_idx".into()),
                    dense_vector: Some(vec![1., 0.]),
                    sparse_index: Some("bm25_idx".into()),
                    sparse_vector: None,
                    text_query: Some("quartz".into()),
                    fusion: FusionStrategy::Rrf { k: 60 },
                    payload_filter: Some(pred.clone()),
                    top_k: 20,
                    nprobe: None,
                    ef_search: None,
                    consistent_read: false,
                    include_item: false,
                    explain: false,
                };
                let maxsim = MultiVectorQueryReq {
                    table_id: tid,
                    index_name: "mv_idx".into(),
                    query_vectors: vec![vec![1., 0.]],
                    payload_filter: Some(pred.clone()),
                    top_k: 20,
                    consistent_read: false,
                    include_item: false,
                    explain: false,
                };
                let hits = engine
                    .hybrid_query_selector(&hybrid, selector)
                    .unwrap()
                    .items;
                let mut ids: Vec<_> = hits.iter().map(|h| key_to_id(&h.key).unwrap()).collect();
                ids.sort_unstable();
                assert_eq!(ids, expected, "hybrid {selector:?} {pred:?}");
                let hits = engine
                    .multi_vector_query_selector(&maxsim, selector)
                    .unwrap()
                    .items;
                let mut ids: Vec<_> = hits.iter().map(|h| key_to_id(&h.key).unwrap()).collect();
                ids.sort_unstable();
                assert_eq!(ids, expected, "MaxSim {selector:?} {pred:?}");
            }
        }
    };
    check(None);
    create_branch_meta(&store, "prism", None, &schema.name, None, 1_000);
    // Keep one indexed row per triplet, overlay the second and force a pre-image for the third.
    for (i, triplet) in rows.as_chunks::<3>().0.iter().enumerate() {
        put_branch(&engine, tid, "prism", triplet[1].clone());
        put_main_batch(&engine, tid, &[row(i as i64 * 3 + 2, Some("77"))]);
    }
    check(Some(&branch_selector("prism")));
}
