use crate::{Result, metrics::Series};
use contracts::table::{
    AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, DistanceMetric,
    FusionStrategy, HybridQueryReq, Item, KeyScalar, MAX_BATCH_WRITE_ITEMS, MultiVectorIndexSpec,
    PayloadFieldType, PayloadIndexSpec, QuantizationKind, SparseIndexSpec, SparseMetric,
    SparseTokenizerMode, TableId, TableKey, TablePort, TableSchema, VectorIndexSpec,
    VectorQueryReq,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashSet},
    time::Instant,
};
use table::{engine::TableEngine, workers::SpfreshMaintainer};
use vector::{
    DistanceMetric as VecMetric, PayloadFieldType as VecPayloadType, PayloadIndex,
    PayloadValue as VecPayloadVal, QuantizerKind as VecQuantKind, RawEncoding,
    sparse::{BlockMaxWandIndex, tokenize_for_bm25},
    spfresh::{
        CentroidDirectory, InMemoryPostingStorage, SpfreshConfig, VectorUpsert, apply_mutations,
    },
};

pub const DIM_DENSE: usize = 128;
pub const DIM_MV: usize = 64;
pub const MV_TOKENS_PER_DOC: usize = 40;
pub const MV_QUERY_TOKENS: usize = 4;
pub const NUM_CLUSTERS: usize = 16;
pub const NUM_DENSE_DOCS: usize = 2048;
pub const NUM_NEEDLE_DOCS: usize = 16;
pub const NUM_MV_DOCS: usize = 256;
pub const TOP_K: usize = 10;
pub const NPROBE: usize = 8;
pub const OVERSAMPLE: usize = 4;

#[derive(Serialize)]
pub struct LatencySummary {
    pub count: u64,
    pub errors: u64,
    pub min_ns: u64,
    pub mean_ns: u64,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
    pub max_ns: u64,
    pub qps: f64,
}

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next_u64(&mut self) -> u64 {
        let out = model::hash::splitmix64(self.0);
        self.0 = self.0.wrapping_add(model::hash::SPLITMIX_GAMMA);
        out
    }

    pub fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        buf
    }

    pub fn next_normal(&mut self) -> f32 {
        let mut sum = 0.0f32;
        for _ in 0..12 {
            sum += ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
        }
        sum - 6.0
    }

    pub fn next_unit_vec(&mut self, dim: usize) -> Vec<f32> {
        let mut v = Vec::with_capacity(dim);
        let mut norm_sq = 0.0f32;
        for _ in 0..dim {
            let x = self.next_normal();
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

pub struct DenseCorpus {
    pub vectors: Vec<f32>,
    pub bodies: Vec<String>,
    pub is_needle: Vec<bool>,
    pub queries: Vec<Vec<f32>>,
    pub query_texts: Vec<String>,
}

pub fn fill_bytes(seed: u64, len: usize) -> Vec<u8> {
    Rng::new(seed).fill_bytes(len)
}

pub fn nanos(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

pub fn summarize_series(series: Series, elapsed_ns: u64) -> LatencySummary {
    let summary = series.summarize();
    let secs = (elapsed_ns as f64) / 1e9;
    let qps = if secs > 0.0 {
        (summary.count as f64) / secs
    } else {
        0.0
    };
    LatencySummary {
        count: summary.count,
        errors: summary.errors,
        min_ns: summary.min_ns.unwrap_or(0),
        mean_ns: summary.mean_ns.unwrap_or(0),
        p50_ns: summary.p50_ns.unwrap_or(0),
        p95_ns: summary.p95_ns.unwrap_or(0),
        p99_ns: summary.p99_ns.unwrap_or(0),
        max_ns: summary.max_ns.unwrap_or(0),
        qps,
    }
}

pub fn doc_id_from_key(sk: Option<&KeyScalar>) -> Option<usize> {
    match sk {
        Some(KeyScalar::Number(s)) => s.parse::<usize>().ok().or_else(|| {
            s.parse::<f64>()
                .ok()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .map(|f| f.round() as usize)
        }),
        _ => None,
    }
}

pub fn recall_overlap(predicted: &[usize], truth: &HashSet<usize>) -> usize {
    predicted.iter().filter(|id| truth.contains(id)).count()
}

pub fn recall_at_k(matched: usize, queries: usize) -> f64 {
    (matched as f64) / ((queries * TOP_K) as f64)
}

pub fn keys_to_doc_ids<'a>(keys: impl Iterator<Item = &'a TableKey>) -> Vec<usize> {
    keys.filter_map(|k| doc_id_from_key(k.sk.as_ref()))
        .collect()
}

pub fn dense_query_req(table_id: TableId, vector: Vec<f32>) -> VectorQueryReq {
    VectorQueryReq {
        table_id,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector,
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        oversample: Some(OVERSAMPLE),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    }
}

pub fn hybrid_query_req(
    table_id: TableId,
    dense_vector: Vec<f32>,
    text_query: Option<String>,
    explain: bool,
) -> HybridQueryReq {
    HybridQueryReq {
        table_id,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(dense_vector),
        sparse_index: text_query.as_ref().map(|_| "bm25_idx".into()),
        sparse_vector: None,
        text_query,
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain,
    }
}

pub fn measure_recall_queries<R, E>(
    truth: &[HashSet<usize>],
    mut exec: impl FnMut(usize) -> std::result::Result<R, E>,
    mut on_ok: impl FnMut(R) -> Vec<usize>,
) -> (LatencySummary, usize) {
    let mut series = Series::new(truth.len());
    let mut matched = 0usize;
    let wall = Instant::now();
    for (q_idx, truth_set) in truth.iter().enumerate() {
        let t0 = Instant::now();
        let res = exec(q_idx);
        let dt = nanos(t0);
        match res {
            Ok(resp) => {
                series.push(dt, 0, true);
                matched += recall_overlap(&on_ok(resp), truth_set);
            }
            Err(_) => series.push(dt, 0, false),
        }
    }
    (summarize_series(series, nanos(wall)), matched)
}

pub fn batch_write_items(engine: &TableEngine, table_id: TableId, items: &[Item]) -> Result<()> {
    for chunk in items.chunks(MAX_BATCH_WRITE_ITEMS) {
        let ops = chunk.iter().cloned().map(BatchWriteOp::Put).collect();
        let result = engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id, ops }],
        })?;
        if !result.unprocessed.is_empty() {
            return Err("benchmark batch write had unprocessed items".into());
        }
    }
    Ok(())
}

pub fn topic_word(cluster: usize) -> &'static str {
    const TOPICS: [&str; NUM_CLUSTERS] = [
        "aurora", "boreal", "cinder", "delta", "ember", "fjord", "glacier", "harbor", "indigo",
        "jasper", "kestrel", "lumen", "monolith", "nebula", "obsidian", "prairie",
    ];
    TOPICS[cluster % TOPICS.len()]
}

pub fn build_hybrid_schema(id: TableId) -> TableSchema {
    TableSchema {
        vector_indexes: vec![VectorIndexSpec {
            embedding: None,
            name: "dense_idx".into(),
            vector_attr: "emb".into(),
            dimension: DIM_DENSE as u16,
            metric: DistanceMetric::L2,
            quantization: QuantizationKind::RaBitQ4,
            nlist: NUM_CLUSTERS as u16,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25_idx".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![
            PayloadIndexSpec {
                name: "p_tier".into(),
                attribute: "tier".into(),
                field_type: PayloadFieldType::Keyword,
            },
            PayloadIndexSpec {
                name: "p_score".into(),
                attribute: "score".into(),
                field_type: PayloadFieldType::Numeric,
            },
        ],
        ..bench::build_kv_schema(id, "ann_hybrid")
    }
}

pub fn build_multivec_schema(id: TableId) -> TableSchema {
    TableSchema {
        multi_vector_indexes: vec![
            MultiVectorIndexSpec {
                embedding: None,
                name: "mv_f32".into(),
                attribute: "mv_exact".into(),
                dimensions: DIM_MV as u16,
                metric: DistanceMetric::Dot,
                compression: QuantizationKind::Float32,
            },
            MultiVectorIndexSpec {
                embedding: None,
                name: "mv_rq4".into(),
                attribute: "mv_quant".into(),
                dimensions: DIM_MV as u16,
                metric: DistanceMetric::Dot,
                compression: QuantizationKind::RaBitQ4,
            },
        ],
        ..bench::build_kv_schema(id, "ann_multivec")
    }
}

pub fn generate_dense_corpus(seed: u64, num_queries: usize) -> DenseCorpus {
    let mut rng = Rng::new(seed);
    let mut centers = Vec::with_capacity(NUM_CLUSTERS * DIM_DENSE);
    for _ in 0..(NUM_CLUSTERS * DIM_DENSE) {
        centers.push(rng.next_normal() * 1.5);
    }

    let mut vectors = Vec::with_capacity(NUM_DENSE_DOCS * DIM_DENSE);
    let mut bodies = Vec::with_capacity(NUM_DENSE_DOCS);
    let mut is_needle = Vec::with_capacity(NUM_DENSE_DOCS);
    let needle_stride = NUM_DENSE_DOCS / NUM_NEEDLE_DOCS;
    for i in 0..NUM_DENSE_DOCS {
        let cluster = i % NUM_CLUSTERS;
        let center = &centers[cluster * DIM_DENSE..(cluster + 1) * DIM_DENSE];
        for &c in center {
            vectors.push(c + rng.next_normal() * 0.25);
        }
        let needle = i % needle_stride == 0;
        is_needle.push(needle);
        let tag = if needle {
            "needle signal"
        } else {
            "bulk corpus"
        };
        bodies.push(format!(
            "shared rust storage {} {} doc_{}",
            topic_word(cluster),
            tag,
            i % 64
        ));
    }

    let mut queries = Vec::with_capacity(num_queries);
    let mut query_texts = Vec::with_capacity(num_queries);
    for q in 0..num_queries {
        let cluster = q % NUM_CLUSTERS;
        let center = &centers[cluster * DIM_DENSE..(cluster + 1) * DIM_DENSE];
        let qv: Vec<f32> = center
            .iter()
            .map(|&c| c + rng.next_normal() * 0.25)
            .collect();
        queries.push(qv);
        query_texts.push(format!("rust {} doc_{}", topic_word(cluster), q % 64));
    }

    DenseCorpus {
        vectors,
        bodies,
        is_needle,
        queries,
        query_texts,
    }
}

pub fn populate_dense_table(
    engine: &TableEngine,
    tid: TableId,
    corpus: &DenseCorpus,
) -> Result<(
    BlockMaxWandIndex,
    PayloadIndex,
    CentroidDirectory,
    InMemoryPostingStorage,
)> {
    let mut wand = BlockMaxWandIndex::with_default_bm25();
    let mut payload_idx = PayloadIndex::new();
    payload_idx.define_field("tier", VecPayloadType::Keyword)?;
    payload_idx.define_field("score", VecPayloadType::Numeric)?;

    for batch_start in (0..NUM_DENSE_DOCS).step_by(25) {
        let end = (batch_start + 25).min(NUM_DENSE_DOCS);
        let mut ops = Vec::with_capacity(end - batch_start);
        for i in batch_start..end {
            let vec_slice = &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE];
            let tier = if corpus.is_needle[i] {
                "needle"
            } else {
                "haystack"
            };
            let mut item: Item = BTreeMap::new();
            item.insert("pk".into(), AttributeValue::S("doc".into()));
            item.insert("sk".into(), AttributeValue::N(i.to_string()));
            item.insert("emb".into(), AttributeValue::V(vec_slice.to_vec()));
            item.insert("body".into(), AttributeValue::S(corpus.bodies[i].clone()));
            item.insert("tier".into(), AttributeValue::S(tier.into()));
            item.insert("score".into(), AttributeValue::N(i.to_string()));
            ops.push(BatchWriteOp::Put(item));

            let (tfs, dl) = tokenize_for_bm25(&corpus.bodies[i]);
            wand.upsert_bm25_doc(i as u64, &tfs, dl)?;
            payload_idx.upsert_doc(
                i as u32,
                &[
                    ("tier", VecPayloadVal::Keyword(tier.into())),
                    ("score", VecPayloadVal::Float(i as f64)),
                ],
            )?;
        }
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }

    SpfreshMaintainer::new(engine).maintain_once(tid, "dense_idx")?;

    let mut cfg = SpfreshConfig::new(DIM_DENSE, VecMetric::L2, VecQuantKind::RaBitQ4);
    cfg.raw_encoding = RawEncoding::Float32;
    let dir = CentroidDirectory::new(cfg)?;
    let mut storage = InMemoryPostingStorage::new();
    let upserts: Vec<VectorUpsert<'_>> = (0..NUM_DENSE_DOCS)
        .map(|i| VectorUpsert {
            id: i as u64,
            version: 1,
            pk_hash: (i % 7) as u64,
            old_list_id: None,
            vector: &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE],
        })
        .collect();
    let outcome = apply_mutations(&dir, &mut storage, &upserts, &[])?;
    storage.apply(&outcome);
    Ok((wand, payload_idx, outcome.directory, storage))
}

pub struct MultiVecCorpus {
    pub docs: Vec<Vec<Vec<f32>>>,
    pub queries: Vec<Vec<Vec<f32>>>,
}

pub fn populate_multivec_table(
    engine: &TableEngine,
    tid: TableId,
    seed: u64,
    num_queries: usize,
) -> Result<MultiVecCorpus> {
    let mut rng = Rng::new(seed ^ 0xC01B_E471);
    let mut cluster_tokens: Vec<Vec<Vec<f32>>> = Vec::with_capacity(NUM_CLUSTERS);
    for _ in 0..NUM_CLUSTERS {
        let toks = (0..MV_QUERY_TOKENS)
            .map(|_| rng.next_unit_vec(DIM_MV))
            .collect();
        cluster_tokens.push(toks);
    }

    let mut docs_tokens: Vec<Vec<Vec<f32>>> = Vec::with_capacity(NUM_MV_DOCS);
    for batch_start in (0..NUM_MV_DOCS).step_by(25) {
        let end = (batch_start + 25).min(NUM_MV_DOCS);
        let mut ops = Vec::with_capacity(end - batch_start);
        for doc_id in batch_start..end {
            let cluster = doc_id % NUM_CLUSTERS;
            let mut toks: Vec<Vec<f32>> = (0..MV_TOKENS_PER_DOC)
                .map(|_| rng.next_unit_vec(DIM_MV))
                .collect();
            let boost_count = if doc_id < NUM_CLUSTERS * 10 {
                MV_QUERY_TOKENS
            } else {
                2
            };
            for (t_idx, q_tok) in cluster_tokens[cluster].iter().take(boost_count).enumerate() {
                toks[t_idx * 9] = q_tok.clone();
            }
            let mut item: Item = BTreeMap::new();
            item.insert("pk".into(), AttributeValue::S("mv".into()));
            item.insert("sk".into(), AttributeValue::N(doc_id.to_string()));
            item.insert("mv_exact".into(), AttributeValue::MultiVector(toks.clone()));
            item.insert("mv_quant".into(), AttributeValue::MultiVector(toks.clone()));
            ops.push(BatchWriteOp::Put(item));
            docs_tokens.push(toks);
        }
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }

    let mut queries = Vec::with_capacity(num_queries);
    for q_idx in 0..num_queries {
        let base = &cluster_tokens[q_idx % NUM_CLUSTERS];
        let q_vecs: Vec<Vec<f32>> = base
            .iter()
            .map(|tok| {
                let mut perturbed: Vec<f32> =
                    tok.iter().map(|&x| x + rng.next_normal() * 0.05).collect();
                let norm = perturbed
                    .iter()
                    .map(|x| x * x)
                    .sum::<f32>()
                    .sqrt()
                    .max(1e-6);
                for x in &mut perturbed {
                    *x /= norm;
                }
                perturbed
            })
            .collect();
        queries.push(q_vecs);
    }

    Ok(MultiVecCorpus {
        docs: docs_tokens,
        queries,
    })
}
