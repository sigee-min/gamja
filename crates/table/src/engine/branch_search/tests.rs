use super::{
    BranchBm25Stats, BranchSearchBudget, DEFAULT_MAX_EXACT_ROWS, DELTA_ITEM_CLONES, cmp_table_key,
    delta::{BranchDelta, DeltaCollectReq, DeltaScanPrefix},
};
use crate::{
    engine::{
        TableEngine,
        vector_search::{DenseCandidateQuery, MainDenseCandidates},
    },
    test_support::{branch_ctx, create_branch_meta, simple_schema, temp_store, tkey},
    workers::SpfreshMaintainer,
};
use branch::View;
use contracts::{
    branch::{BranchId, BranchSelector},
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, DeleteItemReq,
        DistanceMetric, FilterExpr, FusionStrategy, HybridQueryReq, Item, KeyScalar,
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
use volume::{Limits, Snapshot, Store, device::Group};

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

    fn normalize(mut v: Vec<f32>) -> Vec<f32> {
        let inv = 1.0 / v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
        v.iter_mut().for_each(|x| *x *= inv);
        v
    }

    fn next_unit_vec(&mut self, dim: usize) -> Vec<f32> {
        Self::normalize((0..dim).map(|_| self.next_f32() * 2.0 - 1.0).collect())
    }

    fn clustered_vec(&mut self, center: &[f32], noise: f32) -> Vec<f32> {
        Self::normalize(
            center
                .iter()
                .map(|&c| c + (self.next_f32() * 2.0 - 1.0) * noise)
                .collect(),
        )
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

fn simple_item(id: i64, v: Vec<f32>, body: &str, tag: &str) -> Item {
    make_item(id, v.clone(), body.into(), tag, vec![v])
}

fn gen_body(rng: &mut TestRng, words: usize) -> String {
    (0..words)
        .map(|_| VOCAB[(rng.next_u64() as usize) % VOCAB.len()])
        .collect::<Vec<_>>()
        .join(" ")
}

fn dense_req(tid: TableId, vector: Vec<f32>, top_k: usize) -> VectorQueryReq {
    VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        vector,
        top_k,
        nprobe: None,
        oversample: None,
        partition_key: None,
        filter: None,
        consistent_read: false,
        include_item: false,
        include_vector: false,
    }
}

fn hybrid_req(
    tid: TableId,
    dense_vector: Option<Vec<f32>>,
    text_query: Option<&str>,
    top_k: usize,
) -> HybridQueryReq {
    HybridQueryReq {
        table_id: tid,
        dense_index: dense_vector.is_some().then(|| "dense_idx".into()),
        dense_vector,
        sparse_index: text_query.is_some().then(|| "bm25_idx".into()),
        sparse_vector: None,
        text_query: text_query.map(str::to_owned),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: false,
    }
}

fn mv_req(tid: TableId, query_vectors: Vec<Vec<f32>>, top_k: usize) -> MultiVectorQueryReq {
    MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors,
        payload_filter: None,
        top_k,
        consistent_read: false,
        include_item: false,
        explain: false,
    }
}

struct TestHarness {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    engine: Arc<TableEngine>,
    tid: TableId,
    schema: TableSchema,
}

impl TestHarness {
    fn new(name: &str, size_bytes: u64, tid: TableId, dim: u16, mv_dim: u16, nlist: u16) -> Self {
        Self::with_schema(name, size_bytes, make_schema(tid, dim, mv_dim, nlist))
    }

    fn with_schema(name: &str, size_bytes: u64, schema: TableSchema) -> Self {
        let (_dir, store) = temp_store(name, size_bytes).expect("temp_store");
        let engine = Arc::new(TableEngine::new_for_test(Arc::clone(&store)));
        engine.create_table(&schema).unwrap();
        let tid = schema.id;
        Self {
            _dir,
            store,
            engine,
            tid,
            schema,
        }
    }

    fn put_main(&self, item: Item) {
        self.engine
            .put_item(&PutItemReq {
                table_id: self.tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    fn delete_main(&self, id: i64) {
        self.engine
            .delete_item(&DeleteItemReq {
                table_id: self.tid,
                key: doc_key(id),
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    fn put_main_batch(&self, items: &[Item]) {
        put_main_batch(&self.engine, self.tid, items);
    }

    fn fork(&self, name: &str) -> BranchSelector {
        create_branch_meta(&self.store, name, None, &self.schema.name, None, 1_000);
        branch_selector(name)
    }

    fn put_branch(&self, branch: &str, item: Item) {
        put_branch(&self.engine, self.tid, branch, item);
    }

    fn delete_branch(&self, branch: &str, id: i64) {
        delete_branch(&self.engine, self.tid, branch, id);
    }

    fn collect_delta(&self, snap: &Snapshot, sel: &BranchSelector) -> Arc<BranchDelta> {
        let start = crate::keys::row_prefix(self.tid).unwrap();
        let end = crate::keys::prefix_end(&start);
        let view = View::open(snap, sel).unwrap();
        self.engine
            .vector_registry
            .branch_deltas()
            .get_or_collect(DeltaCollectReq {
                snap,
                slab: self.engine.slab_port().as_ref(),
                view: &view,
                table_id: self.tid,
                prefix: DeltaScanPrefix {
                    start: &start,
                    end: end.as_deref(),
                },
                budget: BranchSearchBudget::default(),
                store: &self.store,
            })
            .unwrap()
    }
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
        assert!(resp.unprocessed.is_empty());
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
    q_terms
        .iter()
        .filter_map(|&(tid, qw)| {
            let (_, tf) = tf_pairs.iter().find(|(term, _)| *term == tid)?;
            let df = stats.df(tid);
            (df > 0).then(|| {
                qw * bm25_idf(df, stats.doc_count) * bm25_tf(*tf as f32, dl, stats.avg_dl, params)
            })
        })
        .sum()
}

fn reference_top_k(
    mut scored: Vec<(i64, f32)>,
    top_k: usize,
    score_order: impl Fn(&f32, &f32) -> std::cmp::Ordering,
) -> Vec<(TableKey, f32)> {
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
    let scored = rows
        .iter()
        .filter_map(|(&id, item)| match item.get("emb")? {
            AttributeValue::V(v) => Some((id, DistanceMetric::L2.distance(query, v))),
            _ => None,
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
    let scored = rows
        .iter()
        .filter_map(|(&id, item)| match item.get("mv")? {
            AttributeValue::MultiVector(toks) => {
                let d_refs: Vec<&[f32]> = toks.iter().map(Vec::as_slice).collect();
                Some((
                    id,
                    vector::max_sim_metric_exact(&q_refs, &d_refs, DistanceMetric::Dot).ok()?,
                ))
            }
            _ => None,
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
    let scored = rows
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

fn merge_reference_dense(
    main: Vec<(TableKey, f32)>,
    changed_ids: &HashSet<TableKey>,
    branch_truth: &HashMap<i64, Item>,
    q_vec: &[f32],
    cap: usize,
) -> Vec<(TableKey, f32)> {
    let mut map: HashMap<TableKey, f32> = main.into_iter().collect();
    for k in changed_ids {
        if let Some(id) = key_to_id(k)
            && let Some(item) = branch_truth.get(&id)
            && let Some(AttributeValue::V(v)) = item.get("emb")
        {
            map.insert(k.clone(), DistanceMetric::L2.distance(q_vec, v));
        }
    }
    let mut out: Vec<(TableKey, f32)> = map.into_iter().collect();
    out.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| cmp_table_key(&a.0, &b.0)));
    out.truncate(cap);
    out
}

fn run_three_set_property_suite(main_rows: usize, changed_rows: usize, num_queries: usize) {
    let at_scale = main_rows > 10_000;
    let (_dir, store, engine) = if at_scale {
        let dir = tempfile::tempdir().unwrap();
        let group =
            Group::create_image(dir.path().join("branch-three-set-prop.img"), 128_u64 << 30)
                .unwrap();
        let limits = Limits {
            max_write_operations: 1 << 20,
            max_write_bytes: 128 << 20,
            max_transfer_bytes: 32 << 20,
            ..Limits::for_memory_budget(4 << 30).unwrap()
        };
        let store = Arc::new(Store::new(group, limits).unwrap());
        let slab = replication::slab::SlabFabric::open_embedded_container(
            store.block_container(),
            Some(Arc::clone(&store)),
        )
        .unwrap();
        let engine = Arc::new(TableEngine::new(Arc::clone(&store), Arc::new(slab)));
        (dir, store, engine)
    } else {
        let (dir, store) = temp_store("branch-three-set-prop.img", 64 << 20).unwrap();
        let engine = Arc::new(TableEngine::new_for_test(Arc::clone(&store)));
        (dir, store, engine)
    };
    let tid = TableId(501);
    let (dim, mv_dim, num_clusters) = (16usize, 8usize, 16usize);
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
        let body = if at_scale {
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
        let item = make_item(
            i as i64,
            rng.clustered_vec(&centers[cid], 0.25),
            body,
            if i % 4 == 0 { "hot" } else { "cold" },
            vec![
                rng.clustered_vec(&mv_centers[cid], 0.2),
                rng.clustered_vec(&mv_centers[(cid + 1) % num_clusters], 0.2),
            ],
        );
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
    assert_eq!(
        maintainer
            .maintain_once(tid, "dense_idx")
            .unwrap()
            .compacted_vectors,
        main_rows as u64
    );

    create_branch_meta(&store, "feat", None, &schema.name, None, 1_000);
    let feat_sel = branch_selector("feat");
    let mut branch_truth = main_at_base.clone();
    let mut shadowed_keys: HashSet<TableKey> = HashSet::new();
    let mut changed_ids: HashSet<TableKey> = HashSet::new();

    let (n_ov_ins, n_ov_upd, n_ov_del) = (changed_rows / 4, changed_rows / 4, changed_rows / 5);
    let n_drift = changed_rows - n_ov_ins - n_ov_upd - n_ov_del;

    for (k, id, cid, words) in (0..n_ov_ins)
        .map(|k| (k, (main_rows + k) as i64, k % num_clusters, 10))
        .chain((0..n_ov_upd).map(|k| (k, k as i64, (k + 3) % num_clusters, 9)))
    {
        let item = make_item(
            id,
            rng.clustered_vec(&centers[cid], 0.12),
            gen_body(&mut rng, words),
            "hot",
            vec![
                rng.clustered_vec(&mv_centers[cid], 0.12),
                rng.clustered_vec(
                    &mv_centers[(cid + 2 + (words == 9) as usize) % num_clusters],
                    0.12,
                ),
            ],
        );
        let _ = k;
        put_branch(&engine, tid, "feat", item.clone());
        branch_truth.insert(id, item);
        shadowed_keys.insert(doc_key(id));
        changed_ids.insert(doc_key(id));
    }
    for k in 0..n_ov_del {
        let id = (n_ov_upd + k) as i64;
        delete_branch(&engine, tid, "feat", id);
        branch_truth.remove(&id);
        shadowed_keys.insert(doc_key(id));
    }

    let drift_start = n_ov_upd + n_ov_del;
    let mut main_current = main_at_base;
    for k in 0..n_drift {
        match k % 3 {
            0 | 1 => {
                let is_insert = k % 3 == 0;
                let id = if is_insert {
                    (main_rows + n_ov_ins + k) as i64
                } else {
                    (drift_start + k) as i64
                };
                let cid = (k + if is_insert { 0 } else { 7 }) % num_clusters;
                let item = make_item(
                    id,
                    rng.clustered_vec(&centers[cid], 0.05),
                    if is_insert {
                        "drift_only_secret rust storage raft"
                    } else {
                        "drift_updated_main wal shard"
                    }
                    .into(),
                    if is_insert { "hot" } else { "cold" },
                    vec![
                        rng.clustered_vec(&mv_centers[cid], 0.05),
                        rng.clustered_vec(&mv_centers[(cid + 1) % num_clusters], 0.05),
                    ],
                );
                engine
                    .put_item(&PutItemReq {
                        table_id: tid,
                        item: item.clone(),
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .unwrap();
                main_current.insert(id, item);
                shadowed_keys.insert(doc_key(id));
                if !is_insert {
                    changed_ids.insert(doc_key(id));
                }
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
                main_current.remove(&id);
                shadowed_keys.insert(doc_key(id));
                changed_ids.insert(doc_key(id));
            }
        }
    }
    maintainer.maintain_once(tid, "dense_idx").unwrap();

    let all_vocab_terms: Vec<u32> = VOCAB
        .iter()
        .flat_map(|w| vector::tokenize_unicode_cjk(w).into_iter().map(|(t, _)| t))
        .collect();
    let expected_branch_stats = recount_bm25_from_items(&branch_truth, &all_vocab_terms);
    let expected_main_stats = recount_bm25_from_items(&main_current, &all_vocab_terms);

    let (top_k, nprobe) = (10usize, 8usize);
    let leg_k = top_k.saturating_mul(4).clamp(64, 1024);
    let (mut db, mut dm, mut hb, mut hm, mut mb, mut mm) = (0usize, 0, 0, 0, 0, 0);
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

        // 1. Dense
        let mut vreq = dense_req(tid, q_vec.clone(), top_k);
        vreq.nprobe = Some(nprobe);
        vreq.oversample = Some(4);
        let main_dense_keys: Vec<_> = engine
            .vector_query(&vreq)
            .unwrap()
            .hits
            .into_iter()
            .map(|h| h.key)
            .collect();
        let branch_dense_keys: Vec<_> = engine
            .vector_query_selector(&vreq, Some(&feat_sel))
            .unwrap()
            .hits
            .into_iter()
            .map(|h| h.key)
            .collect();
        let bf_branch_dense_leg = brute_force_dense_topk(&branch_truth, &q_vec, leg_k);
        let bf_main_dense_leg = brute_force_dense_topk(&main_current, &q_vec, leg_k);
        for (bf_k, _) in &bf_branch_dense_leg[..top_k] {
            if changed_ids.contains(bf_k) {
                assert!(
                    branch_dense_keys.contains(bf_k),
                    "q={q_idx} dense missed {bf_k:?}"
                );
            }
        }
        let snap = store.snapshot().unwrap();
        let ref_dense_keys: Vec<_> = merge_reference_dense(
            reference_main_candidates(top_k, &shadowed_keys, |requested| {
                engine
                    .collect_dense_candidates(
                        &snap,
                        DenseCandidateQuery {
                            table_id: tid,
                            vidx: &schema.vector_indexes[0],
                            query: &vreq.vector,
                            top_k: requested,
                            nprobe: vreq.nprobe,
                            oversample: vreq.oversample.unwrap_or(4).max(1),
                            filter_multiplier: 1,
                            target_pk: None,
                            bitset: None,
                        },
                    )
                    .unwrap()
            }),
            &changed_ids,
            &branch_truth,
            &q_vec,
            top_k,
        )
        .into_iter()
        .map(|(k, _)| k)
        .collect();
        assert_eq!(branch_dense_keys, ref_dense_keys, "q={q_idx} dense parity");
        let bf_b: HashSet<_> = bf_branch_dense_leg[..top_k]
            .iter()
            .map(|(k, _)| k)
            .collect();
        let bf_m: HashSet<_> = bf_main_dense_leg[..top_k].iter().map(|(k, _)| k).collect();
        db += branch_dense_keys
            .iter()
            .filter(|k| bf_b.contains(k))
            .count();
        dm += main_dense_keys.iter().filter(|k| bf_m.contains(k)).count();

        // 2. Hybrid (Dense + Sparse BM25 RRF)
        let mut hreq = hybrid_req(tid, Some(q_vec.clone()), Some(&q_text), top_k);
        hreq.nprobe = Some(nprobe);
        let main_hybrid_keys: Vec<_> = engine
            .hybrid_query(&hreq)
            .unwrap()
            .items
            .into_iter()
            .map(|h| h.key)
            .collect();
        let branch_hybrid_keys: Vec<_> = engine
            .hybrid_query_selector(&hreq, Some(&feat_sel))
            .unwrap()
            .items
            .into_iter()
            .map(|h| h.key)
            .collect();
        let (bf_branch_sparse_leg, bf_main_sparse_leg) =
            sparse_references.entry(q_text).or_insert_with_key(|text| {
                (
                    brute_force_sparse_topk(&branch_truth, text, &expected_branch_stats, leg_k),
                    brute_force_sparse_topk(&main_current, text, &expected_main_stats, leg_k),
                )
            });
        if q_idx < 40 {
            let sreq = HybridQueryReq {
                dense_index: None,
                dense_vector: None,
                ..hreq.clone()
            };
            let got_sparse: Vec<_> = engine
                .hybrid_query_selector(&sreq, Some(&feat_sel))
                .unwrap()
                .items
                .into_iter()
                .map(|h| h.key)
                .collect();
            let exp_sparse: Vec<_> = bf_branch_sparse_leg
                .iter()
                .take(top_k)
                .map(|(k, _)| k.clone())
                .collect();
            assert_eq!(got_sparse, exp_sparse, "q={q_idx} sparse parity");
        }
        let ref_hybrid_dense = merge_reference_dense(
            reference_main_candidates(leg_k, &shadowed_keys, |requested| {
                engine
                    .collect_dense_candidates(
                        &snap,
                        DenseCandidateQuery {
                            table_id: tid,
                            vidx: &schema.vector_indexes[0],
                            query: &q_vec,
                            top_k: requested,
                            nprobe: Some(nprobe),
                            oversample: 4,
                            filter_multiplier: 1,
                            target_pk: None,
                            bitset: None,
                        },
                    )
                    .unwrap()
            }),
            &changed_ids,
            &branch_truth,
            &q_vec,
            leg_k,
        );
        let ref_hybrid_keys: Vec<_> =
            fuse_reference_rrf(&ref_hybrid_dense, bf_branch_sparse_leg, 60, top_k)
                .into_iter()
                .map(|(k, _)| k)
                .collect();
        assert_eq!(
            branch_hybrid_keys, ref_hybrid_keys,
            "q={q_idx} hybrid parity"
        );
        let bf_bh = fuse_reference_rrf(&bf_branch_dense_leg, bf_branch_sparse_leg, 60, top_k);
        let bf_mh = fuse_reference_rrf(&bf_main_dense_leg, bf_main_sparse_leg, 60, top_k);
        for (key, _) in &bf_bh {
            if changed_ids.contains(key) {
                assert!(
                    branch_hybrid_keys.contains(key),
                    "q={q_idx} hybrid missed {key:?}"
                );
            }
        }
        let bf_bh_set: HashSet<_> = bf_bh.iter().map(|(k, _)| k).collect();
        let bf_mh_set: HashSet<_> = bf_mh.iter().map(|(k, _)| k).collect();
        hb += branch_hybrid_keys
            .iter()
            .filter(|k| bf_bh_set.contains(k))
            .count();
        hm += main_hybrid_keys
            .iter()
            .filter(|k| bf_mh_set.contains(k))
            .count();

        // 3. Multi-vector
        let mreq = mv_req(tid, q_mv.clone(), top_k);
        let main_mv_keys: Vec<_> = engine
            .multi_vector_query(&mreq)
            .unwrap()
            .items
            .into_iter()
            .map(|h| h.key)
            .collect();
        let branch_mv_keys: Vec<_> = engine
            .multi_vector_query_selector(&mreq, Some(&feat_sel))
            .unwrap()
            .items
            .into_iter()
            .map(|h| h.key)
            .collect();
        let bf_branch_mv = brute_force_multivec_topk(&branch_truth, &q_mv, top_k);
        let bf_main_mv = brute_force_multivec_topk(&main_current, &q_mv, top_k);
        let bf_branch_mv_keys: Vec<_> = bf_branch_mv.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(
            branch_mv_keys, bf_branch_mv_keys,
            "q={q_idx} multivec parity"
        );
        let bf_bmv: HashSet<_> = bf_branch_mv.iter().map(|(k, _)| k).collect();
        let bf_mmv: HashSet<_> = bf_main_mv.iter().map(|(k, _)| k).collect();
        mb += branch_mv_keys.iter().filter(|k| bf_bmv.contains(k)).count();
        mm += main_mv_keys.iter().filter(|k| bf_mmv.contains(k)).count();
    }

    let denom = (num_queries * top_k) as f64;
    for (label, b, m) in [("dense", db, dm), ("hybrid", hb, hm), ("multivec", mb, mm)] {
        let (br, mr) = (b as f64 / denom, m as f64 / denom);
        assert!(
            br >= mr - 0.01,
            "{label} recall regression: branch={br:.4}, main={mr:.4}"
        );
    }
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
    let h = TestHarness::new("branch-dense-filter.img", 64 << 20, TableId(511), 2, 2, 1);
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
    h.put_main_batch(&main);
    let sel = h.fork("feat");
    h.put_branch("feat", simple_item(16, vec![1.0, 0.0], "rust", "hot"));

    let mut req = dense_req(h.tid, vec![0.0, 0.0], 1);
    req.nprobe = Some(1);
    req.filter = Some(FilterExpr {
        expression: "tag = :wanted".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":wanted".into(), AttributeValue::S("hot".into()))]),
    });
    let hits = h
        .engine
        .vector_query_selector(&req, Some(&sel))
        .unwrap()
        .hits;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].key, doc_key(16));
}

#[test]
fn branch_sparse_and_multivec_break_main_cutoff_ties_by_table_key() {
    let h = TestHarness::new("branch-cutoff-ties.img", 64 << 20, TableId(513), 2, 2, 1);
    for id in (0..65).rev() {
        h.put_main_batch(&[simple_item(id, vec![1.0, 0.0], "rust", "hot")]);
    }
    let sel = h.fork("feat");
    let hits = h
        .engine
        .hybrid_query_selector(&hybrid_req(h.tid, None, Some("rust"), 1), Some(&sel))
        .unwrap()
        .items;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].key, doc_key(0));

    let mreq = mv_req(h.tid, vec![vec![1.0, 0.0]], 1);
    for selector in [None, Some(&sel)] {
        let hits = h
            .engine
            .multi_vector_query_selector(&mreq, selector)
            .unwrap()
            .items;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key, doc_key(0));
    }
}

#[test]
fn branch_search_budget_fails_closed_with_remedy() {
    assert_eq!(BranchSearchBudget::default().max_exact_rows, 100_000);
    assert_eq!(DEFAULT_MAX_EXACT_ROWS, 100_000);

    let h = TestHarness::new(
        "branch-budget-fail-closed.img",
        32 << 20,
        TableId(504),
        4,
        4,
        4,
    );
    let seed: Vec<_> = (0..10)
        .map(|i| simple_item(i, vec![1.0, 0.0, 0.0, 0.0], "rust storage", "sys"))
        .collect();
    h.put_main_batch(&seed);
    let sel = h.fork("budget-br");

    // 3 overlay changes + 2 main drift changes = 5 exact rows total.
    for i in 10..13 {
        h.put_branch(
            "budget-br",
            simple_item(i, vec![0.0, 1.0, 0.0, 0.0], "overlay row", "sys"),
        );
    }
    for i in 0..2 {
        h.put_main(simple_item(i, vec![0.0, 0.0, 1.0, 0.0], "drift row", "sys"));
    }

    let vreq = dense_req(h.tid, vec![1.0, 0.0, 0.0, 0.0], 5);
    let hreq = hybrid_req(h.tid, Some(vec![1.0, 0.0, 0.0, 0.0]), Some("rust"), 5);
    let mreq = mv_req(h.tid, vec![vec![1.0, 0.0, 0.0, 0.0]], 5);

    let exact_ok = BranchSearchBudget { max_exact_rows: 5 };
    h.engine
        .vector_query_selector_with_budget(&vreq, Some(&sel), exact_ok)
        .unwrap();
    h.engine
        .hybrid_query_selector_with_budget(&hreq, Some(&sel), exact_ok)
        .unwrap();
    h.engine
        .multi_vector_query_selector_with_budget(&mreq, Some(&sel), exact_ok)
        .unwrap();

    let too_small = BranchSearchBudget { max_exact_rows: 4 };
    for err in [
        h.engine
            .vector_query_selector_with_budget(&vreq, Some(&sel), too_small)
            .unwrap_err(),
        h.engine
            .hybrid_query_selector_with_budget(&hreq, Some(&sel), too_small)
            .unwrap_err(),
        h.engine
            .multi_vector_query_selector_with_budget(&mreq, Some(&sel), too_small)
            .unwrap_err(),
    ] {
        match err {
            Error::ResourceExhausted(msg) => {
                assert!(msg.contains("BranchSearchTooLarge"), "{msg}");
                assert!(
                    msg.contains("gamja branch") && msg.contains("merge") && msg.contains("rebase"),
                    "{msg}"
                );
            }
            other => panic!("expected Error::ResourceExhausted, got {other:?}"),
        }
    }
}

#[test]
fn branch_search_nested_child_respects_overlay_cutoffs() {
    use contracts::table::{AttributeType, KeyAttribute, LocalSecondaryIndex, Projection};
    let tid = TableId(505);
    let mut schema = make_schema(tid, 4, 4, 4);
    schema.lsis.push(LocalSecondaryIndex {
        name: "by-tag".into(),
        sort_key: KeyAttribute {
            name: "tag".into(),
            kind: AttributeType::String,
        },
        projection: Projection::All,
    });
    let h = TestHarness::with_schema("branch-nested-cutoffs.img", 32 << 20, schema);
    h.put_main_batch(&[simple_item(1, vec![0.0, 0.0, 0.0, 1.0], "base", "sys")]);

    let parent_id = create_branch_meta(&h.store, "parent", None, &h.schema.name, None, 1_000);
    let unrelated = branch::keys::branch_meta_key(&BranchId::parse("unrelated").unwrap());
    h.store
        .transaction(|tx| tx.put(&unrelated, b"unreadable"))
        .unwrap();
    let item = |id| simple_item(id, vec![1.0; 4], "revived", "extra");
    h.put_branch("parent", item(4));
    h.delete_branch("parent", 4);
    h.put_branch(
        "parent",
        simple_item(2, vec![1.0, 0.0, 0.0, 0.0], "parent_before_child", "sys"),
    );

    let snap = h.store.snapshot().unwrap();
    assert!(
        snap.scan_prefix(branch::keys::OHIST, None, 1)
            .unwrap()
            .entries
            .is_empty()
    );
    let parent = branch::get_branch_from_snapshot(&snap, &parent_id).unwrap();
    drop(snap);
    h.store.transaction(|tx| tx.delete(&unrelated)).unwrap();
    let child_id = create_branch_meta(
        &h.store,
        "child",
        Some("parent"),
        &h.schema.name,
        Some(parent.base_generation),
        2_000,
    );
    let prefix = crate::keys::lsi_pk_prefix(
        tid,
        crate::keys::deterministic_index_id("by-tag"),
        &doc_key(2).pk,
    )
    .unwrap();
    let view = branch::OverlayView::open(h.store.clone(), &child_id, None).unwrap();
    let before = view.scan_merged(&prefix, None, 16).unwrap();
    assert_eq!(before.len(), 2);

    h.put_branch("parent", item(4));
    h.put_branch(
        "parent",
        simple_item(3, vec![1.0, 0.0, 0.0, 0.0], "parent_after_child", "sys"),
    );
    h.put_branch(
        "parent",
        simple_item(
            2,
            vec![0.0, 1.0, 0.0, 0.0],
            "parent_mutated_after_child",
            "changed",
        ),
    );
    h.delete_branch("parent", 2);
    assert_eq!(view.scan_merged(&prefix, None, 16).unwrap(), before);
    for (id, present) in [(2, true), (3, false), (4, false)] {
        assert_eq!(
            view.get(&crate::keys::row_key(tid, &doc_key(id)).unwrap())
                .unwrap()
                .is_some(),
            present
        );
    }

    let mut req = dense_req(tid, vec![1.0, 0.0, 0.0, 0.0], 5);
    req.include_item = true;
    let resp = h
        .engine
        .vector_query_selector(&req, Some(&branch_selector("child")))
        .unwrap();
    assert_eq!(resp.hits.len(), 2);
    assert_eq!(resp.hits[0].key, doc_key(2));
    assert_eq!(
        resp.hits[0].item.as_ref().unwrap().get("body"),
        Some(&AttributeValue::S("parent_before_child".into()))
    );
    assert!(resp.hits.iter().all(|hit| hit.key != doc_key(3)));
}

#[test]
fn branch_drift_discovery_is_o_changed_under_large_retained_history() {
    let h = TestHarness::new("o-changed-history", 64 << 20, TableId(910), 4, 4, 4);
    let seed_rows: Vec<_> = (0..64i64)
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
    h.put_main_batch(&seed_rows);

    let _ = h.fork("old-pin");
    let old_pin_gen = h.store.generation().unwrap();
    for round in 0..12i64 {
        let batch: Vec<_> = (0..25i64)
            .map(|offset| {
                let step = round * 25 + offset;
                make_item(
                    step % 64,
                    vec![0.0, 1.0, (step as f32) * 0.001, 0.0],
                    format!("retained_step_{step} common_token"),
                    "retained",
                    vec![vec![0.0, 1.0, 0.0, 0.0]],
                )
            })
            .collect();
        h.put_main_batch(&batch);
    }

    create_branch_meta(&h.store, "fresh", None, &h.schema.name, None, 2_000);
    let fresh_sel = branch_selector("fresh");
    let row_pfx = crate::keys::row_prefix(h.tid).unwrap();
    let snap0 = h.store.snapshot().unwrap();
    let (_, retained_stats) = branch::changed_since_counted(
        &snap0,
        Some(&row_pfx),
        old_pin_gen,
        None,
        branch::MAX_CHANGE_SCAN_LIMIT,
    )
    .unwrap();
    assert!(retained_stats.index_keys_read >= 300);

    let delta0 = h.collect_delta(&snap0, &fresh_sel);
    assert_eq!(
        (
            delta0.exact_rows,
            delta0.drift_scan_stats.index_keys_read,
            delta0.drift_preimage_lookups
        ),
        (0, 0, 0)
    );
    drop((delta0, snap0));

    let changed_ids = [2i64, 17, 45];
    for &doc_id in &changed_ids {
        h.put_main(simple_item(
            doc_id,
            vec![0.0, 0.0, 0.0, 1.0],
            &format!("post_fresh_{doc_id}"),
            "post",
        ));
    }

    let snap1 = h.store.snapshot().unwrap();
    let delta_inc = h.collect_delta(&snap1, &fresh_sel);
    assert_eq!(delta_inc.exact_rows, changed_ids.len());
    assert_eq!(delta_inc.drift_preimage_lookups, changed_ids.len() as u64);
    let inc_keys_read = delta_inc.drift_scan_stats.index_keys_read;
    assert!(inc_keys_read < retained_stats.index_keys_read / 10);
    drop(delta_inc);

    h.engine.vector_registry.purge_table(h.tid);
    let delta_cold = h.collect_delta(&snap1, &fresh_sel);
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
                self.store.commit_kv_ops(
                    &[volume::KvOp::Put(b"watermark_tick", b"tick")],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )?;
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
    let original = simple_item(1, vec![1.0, 0.0, 0.0, 0.0], "branch base", "original");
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

    bridge.armed.store(true, Ordering::Release);
    let replacement = simple_item(1, vec![0.0, 1.0, 0.0, 0.0], "updated main", "replacement");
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
    assert_eq!(at_capture.unwrap().exact_rows, 0);

    store.flush_delta_overlay().unwrap();
    let committed = store.snapshot().unwrap();
    assert_eq!(
        (capture_gen, committed.generation()),
        (base_gen + 1, capture_gen + 1)
    );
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
fn branch_hybrid_hydrates_indexed_rows_after_incremental_refresh() {
    let h = TestHarness::new("hybrid-hydration", 64 << 20, TableId(912), 4, 4, 4);
    let vector = vec![1.0, 0.0, 0.0, 0.0];
    let row = |id, text: &str| simple_item(id, vector.clone(), text, "tag");
    let (main, overlay, historical) = (
        row(0, "common untouched"),
        row(1, "common overlay"),
        row(3, "common historical"),
    );
    h.put_main_batch(&[
        main.clone(),
        row(1, "common base"),
        row(2, "common deleted"),
        historical.clone(),
    ]);
    let sel = h.fork("dev");
    h.put_branch("dev", overlay.clone());
    h.delete_branch("dev", 2);

    let mut req = hybrid_req(h.tid, Some(vector.clone()), Some("common"), 8);
    req.include_item = true;
    let query = |req: &HybridQueryReq| {
        h.engine
            .hybrid_query_selector(req, Some(&sel))
            .unwrap()
            .items
    };
    assert_eq!(query(&req).len(), 3);
    h.put_main_batch(&[
        row(1, "common replaced"),
        row(3, "common changed"),
        row(4, "common new"),
    ]);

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
            let perf = h.engine.cold_runtime.perf();
            let before = perf.item_hydration_reads();
            let hits = query(&req);
            assert_eq!(perf.item_hydration_reads() - before, u64::from(include));
            assert_eq!(hits.len(), expected.len());
            for (key, item) in &expected {
                let hit = hits.iter().find(|h| h.key == *key).unwrap();
                assert_eq!(hit.item.as_ref(), include.then_some(item));
                assert_eq!(
                    (hit.dense_rank.is_some(), hit.sparse_rank.is_some()),
                    (dense, sparse)
                );
            }
        }
    }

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
    let h = TestHarness::new("inc-refresh-modalities", 64 << 20, TableId(911), 4, 4, 4);
    let other_schema = simple_schema(TableId(h.tid.0 + 1), "unrelated_tbl", "pk", true);
    h.engine.create_table(&other_schema).unwrap();

    let seed_rows: Vec<_> = (0..24i64)
        .map(|i| {
            let v = vec![(i as f32 + 1.0).cos(), (i as f32 + 1.0).sin(), 0.25, 0.0];
            simple_item(
                i,
                v,
                &format!("alpha doc_{i} shared_term"),
                if i % 2 == 0 { "even" } else { "odd" },
            )
        })
        .collect();
    h.put_main_batch(&seed_rows);
    SpfreshMaintainer::new(&h.engine)
        .maintain_once(h.tid, "dense_idx")
        .unwrap();
    h.engine.record_branch_timestamp(1_000).unwrap();

    let dev_sel = h.fork("dev");
    h.put_branch(
        "dev",
        simple_item(
            1,
            vec![1.0, 0.0, 0.0, 0.0],
            "alpha overlay_one rare_term",
            "even",
        ),
    );
    h.delete_branch("dev", 2);

    let mut d_req = dense_req(h.tid, vec![1.0, 0.0, 0.0, 0.0], 10);
    d_req.include_item = true;
    let mut h_req = hybrid_req(
        h.tid,
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        Some("alpha shared_term rare_term"),
        10,
    );
    h_req.payload_filter = Some(PayloadPredicate::Eq {
        attribute: "tag".into(),
        value: PayloadValue::Keyword("even".into()),
    });
    h_req.include_item = true;
    let mut m_req = mv_req(h.tid, vec![vec![1.0, 0.0, 0.0, 0.0]], 10);
    m_req.include_item = true;

    let run_all = |sel: &BranchSelector| {
        (
            h.engine
                .vector_query_selector(&d_req, Some(sel))
                .unwrap()
                .hits,
            h.engine
                .hybrid_query_selector(&h_req, Some(sel))
                .unwrap()
                .items,
            h.engine
                .multi_vector_query_selector(&m_req, Some(sel))
                .unwrap()
                .items,
        )
    };
    let _ = run_all(&dev_sel);

    // Step 1: Unrelated table write advances store.generation() with zero drift on `tid`.
    h.engine
        .put_item(&PutItemReq {
            table_id: other_schema.id,
            item: BTreeMap::from([
                ("pk".into(), AttributeValue::S("u".into())),
                ("sk".into(), AttributeValue::N("1".into())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    let (dense_zero, hybrid_zero, mv_zero) = run_all(&dev_sel);

    // Step 2: Main mutates overlay-shadowed doc 1, unshadowed doc 3, deletes doc 4, inserts doc 99.
    for item in [
        simple_item(1, vec![0.0, 0.0, 0.0, 1.0], "main_overwrote_doc1", "odd"),
        simple_item(3, vec![0.0, 0.0, 1.0, 0.0], "drifted_update_xyz", "odd"),
        simple_item(
            99,
            vec![1.0, 0.0, 0.0, 0.0],
            "alpha rare_term leaked_insert_xyz",
            "even",
        ),
    ] {
        h.put_main(item);
    }
    h.delete_main(4);
    SpfreshMaintainer::new(&h.engine)
        .maintain_once(h.tid, "dense_idx")
        .unwrap();

    let (dense_inc, hybrid_inc, mv_inc) = run_all(&dev_sel);
    h.engine.vector_registry.purge_table(h.tid);
    let (dense_cold, hybrid_cold, mv_cold) = run_all(&dev_sel);

    let hit_sig = |hits: &[contracts::table::VectorSearchHit]| -> Vec<_> {
        hits.iter()
            .map(|hit| (hit.key.clone(), hit.score.to_bits()))
            .collect()
    };
    let hybrid_sig = |items: &[contracts::table::HybridScoredItem]| -> Vec<_> {
        items
            .iter()
            .map(|hit| (hit.key.clone(), hit.score.to_bits()))
            .collect()
    };
    assert_eq!(hit_sig(&dense_inc), hit_sig(&dense_cold));
    assert_eq!(hybrid_sig(&hybrid_inc), hybrid_sig(&hybrid_cold));
    assert_eq!(hit_sig(&mv_inc), hit_sig(&mv_cold));
    assert_eq!(hit_sig(&dense_zero), hit_sig(&dense_cold));
    assert_eq!(hybrid_sig(&hybrid_zero), hybrid_sig(&hybrid_cold));
    assert_eq!(hit_sig(&mv_zero), hit_sig(&mv_cold));

    // Main drift must never leak into the branch or an `as_of_ms` selector.
    assert!(dense_inc.iter().all(|hit| hit.key != doc_key(99)));
    assert!(hybrid_inc.iter().all(|hit| hit.key != doc_key(99)));
    assert!(mv_inc.iter().all(|hit| hit.key != doc_key(99)));
    assert!(
        h.engine
            .hybrid_query_selector(
                &hybrid_req(h.tid, None, Some("leaked_insert_xyz drifted_update_xyz"), 5),
                Some(&dev_sel),
            )
            .unwrap()
            .items
            .is_empty()
    );
    let as_of_hits = h
        .engine
        .vector_query_selector(
            &dense_req(h.tid, vec![1.0, 0.0, 0.0, 0.0], 25),
            Some(&as_of_ms_selector(1_000)),
        )
        .unwrap()
        .hits;
    assert!(as_of_hits.iter().all(|hit| hit.key != doc_key(99)));
    assert!(as_of_hits.iter().any(|hit| hit.key == doc_key(4)));

    // WeightedLinear fusion + explain plan under branch stats.
    let mut wl = hybrid_req(
        h.tid,
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        Some("overlay_one rare_term"),
        5,
    );
    wl.fusion = FusionStrategy::WeightedLinear {
        dense_weight: 0.5,
        sparse_weight: 0.5,
    };
    wl.explain = true;
    let wl_resp = h.engine.hybrid_query_selector(&wl, Some(&dev_sel)).unwrap();
    assert_eq!(wl_resp.items[0].key, doc_key(1));
    assert!(wl_resp.plan.is_some());
}

#[test]
fn branch_multivec_borrows_tokens_and_clones_only_final_delta_hits() {
    let h = TestHarness::new("branch-maxsim-borrow", 64 << 20, TableId(912), 4, 4, 4);
    let doc = |id, score| {
        make_item(
            id,
            vec![1.0, 0.0, 0.0, 0.0],
            format!("doc {id}"),
            "keep",
            vec![vec![score, 0.0, 0.0, 0.0]; 64],
        )
    };
    h.put_main_batch(&[doc(10, 10.0), doc(9, 9.0)]);
    let sel = h.fork("dev");
    for id in 1..=8 {
        h.put_branch("dev", doc(id, id as f32));
    }
    let mut missing = doc(0, 100.0);
    missing.remove("mv");
    h.put_branch("dev", missing);

    let mut req = mv_req(h.tid, vec![vec![1.0, 0.0, 0.0, 0.0]], 3);
    req.include_item = true;
    let run = |query: &MultiVectorQueryReq, expected_clones| {
        DELTA_ITEM_CLONES.set(0);
        let hits = h
            .engine
            .multi_vector_query_selector(query, Some(&sel))
            .unwrap()
            .items;
        assert_eq!(DELTA_ITEM_CLONES.get(), expected_clones);
        hits
    };
    let check_view = |count| {
        let snap = h.store.snapshot().unwrap();
        let delta = h.collect_delta(&snap, &sel);
        let view = delta.multivec_view(&h.schema.multi_vector_indexes[0]);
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
        assert_eq!(
            (&hit.key, hit.score, &hit.item),
            (&doc_key(id), id as f32, &Some(doc(id, id as f32)))
        );
    }
    assert_eq!(cold.len(), 3);
    assert_eq!(run(&req, 1), cold);
    check_view(8);

    h.put_main_batch(&[doc(10, -1.0)]);
    assert_eq!(run(&req, 2), cold);
    check_view(9);
    let mut one = MultiVectorQueryReq { top_k: 1, ..req };
    assert_eq!(run(&one, 1), cold[..1]);
    one.include_item = false;
    let hits = run(&one, 0);
    assert_eq!((&hits[0].key, &hits[0].item), (&doc_key(10), &None));
    one.query_vectors[0].pop();
    assert!(matches!(
        h.engine.multi_vector_query_selector(&one, Some(&sel)),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(DELTA_ITEM_CLONES.get(), 0);
}

#[test]
fn numeric_payload_filters_agree_across_main_overlay_and_history() {
    let tid = TableId(1648);
    let mut schema = make_schema(tid, 2, 2, 1);
    let field = "quartz_offset";
    schema.payload_indexes.push(PayloadIndexSpec {
        name: "offset_lookup".into(),
        attribute: field.into(),
        field_type: PayloadFieldType::Numeric,
    });
    let h = TestHarness::with_schema("numeric-filter.img", 64 << 20, schema);
    let row = |id, number: Option<&str>| {
        let mut item = simple_item(id, vec![1., 0.], "quartz", "sample");
        if let Some(n) = number {
            item.insert(field.into(), AttributeValue::N(n.into()));
        }
        item
    };
    let rows: Vec<_> = [
        Some("1"),
        Some("1.0000000000000002"),
        Some("-0"),
        Some("9007199254740992"),
        None,
    ]
    .into_iter()
    .enumerate()
    .flat_map(|(i, n)| (0..3).map(move |off| row(i as i64 * 3 + off, n)))
    .collect();
    h.put_main_batch(&rows);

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
                let mut hreq = hybrid_req(tid, Some(vec![1., 0.]), Some("quartz"), 20);
                hreq.payload_filter = Some(pred.clone());
                let mut mreq = mv_req(tid, vec![vec![1., 0.]], 20);
                mreq.payload_filter = Some(pred.clone());

                let mut h_ids: Vec<_> = h
                    .engine
                    .hybrid_query_selector(&hreq, selector)
                    .unwrap()
                    .items
                    .iter()
                    .map(|hit| key_to_id(&hit.key).unwrap())
                    .collect();
                h_ids.sort_unstable();
                assert_eq!(h_ids, expected, "hybrid {selector:?} {pred:?}");

                let mut m_ids: Vec<_> = h
                    .engine
                    .multi_vector_query_selector(&mreq, selector)
                    .unwrap()
                    .items
                    .iter()
                    .map(|hit| key_to_id(&hit.key).unwrap())
                    .collect();
                m_ids.sort_unstable();
                assert_eq!(m_ids, expected, "MaxSim {selector:?} {pred:?}");
            }
        }
    };
    check(None);
    let sel = h.fork("prism");
    for (i, triplet) in rows.as_chunks::<3>().0.iter().enumerate() {
        h.put_branch("prism", triplet[1].clone());
        h.put_main_batch(&[row(i as i64 * 3 + 2, Some("77"))]);
    }
    check(Some(&sel));
}
