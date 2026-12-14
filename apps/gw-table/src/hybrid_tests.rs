//! Tests for `"SV"`/`"MV"` codec, Sparse/Payload/MultiVector DDL, scatter-gather RRF/MaxSim merge,
//! non-hydrated pushdown + top-K BatchGet hydration, and HybridSearch/MultiVectorSearch HTTP + RBAC.
#![allow(clippy::disallowed_types)]

use crate::{
    dynamo::{
        decode_attr_value, decode_create_table, decode_item, encode_item, encode_table_description,
    },
    test_support::{
        MapCluster, TestTablePort, http_post_json, impl_table_port, make_schema, split_dir,
        start_gateway,
    },
    vector::{http::DensePlan, hybrid::HybridPlan, pipeline::VectorSearchPipeline},
};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems, CompactVectorsReq,
    CompactVectorsResp, DistanceMetric, ExecutionPath, FusionStrategy, HybridQueryReq,
    HybridQueryResp, HybridScoredItem, KeyScalar, MultiVectorQueryReq, MultiVectorQueryResp,
    PartitionId, PayloadFieldType, QuantizationKind, QueryPlanInfo, ScoredTableItem, SparseMetric,
    SparseTokenizerMode, TableKey, VectorQueryReq, VectorQueryResp, VectorSearchHit,
    VectorSearchPort,
    merge::{merge_hybrid_responses, merge_multivec_responses},
};
use model::Result;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

struct MockHybrid {
    vec_r: Mutex<VectorQueryResp>,
    hyb_r: HybridQueryResp,
    mv_r: MultiVectorQueryResp,
    items: BTreeMap<String, contracts::table::Item>,
    vec_no_it: AtomicUsize,
    hyb_calls: AtomicUsize,
    hyb_no_it: AtomicUsize,
    bg_keys: Arc<AtomicUsize>,
}
impl MockHybrid {
    fn new(hyb_r: HybridQueryResp, mv_r: MultiVectorQueryResp) -> Self {
        let items = hyb_r
            .items
            .iter()
            .filter_map(|h| match (&h.key.pk, &h.item) {
                (KeyScalar::String(pk), Some(it)) => Some((pk.clone(), it.clone())),
                _ => None,
            })
            .collect();
        Self {
            vec_r: Mutex::new(VectorQueryResp {
                hits: vec![],
                probed_lists: 0,
            }),
            hyb_r,
            mv_r,
            items,
            vec_no_it: AtomicUsize::new(0),
            hyb_calls: AtomicUsize::new(0),
            hyb_no_it: AtomicUsize::new(0),
            bg_keys: Arc::new(AtomicUsize::new(0)),
        }
    }
}
impl TestTablePort for MockHybrid {
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let tables = req
            .tables
            .iter()
            .map(|e| {
                self.bg_keys.fetch_add(e.keys.len(), Ordering::Relaxed);
                let items = e
                    .keys
                    .iter()
                    .filter_map(|k| match &k.pk {
                        KeyScalar::String(pk) => self.items.get(pk).cloned(),
                        _ => None,
                    })
                    .collect();
                BatchGetTableItems {
                    table_id: e.table_id,
                    items,
                    unprocessed_keys: vec![],
                }
            })
            .collect();
        Ok(BatchGetResp { tables })
    }
    fn with_schema_fences(
        &self,
        _fences: &[(contracts::table::TableId, u64)],
    ) -> Option<Arc<dyn contracts::table::TablePort>> {
        Some(Arc::new(Self {
            vec_r: Mutex::new(VectorQueryResp {
                hits: vec![],
                probed_lists: 0,
            }),
            hyb_r: self.hyb_r.clone(),
            mv_r: self.mv_r.clone(),
            items: self.items.clone(),
            vec_no_it: AtomicUsize::new(0),
            hyb_calls: AtomicUsize::new(0),
            hyb_no_it: AtomicUsize::new(0),
            bg_keys: Arc::clone(&self.bg_keys),
        }))
    }
}
impl_table_port!(MockHybrid, scan);

impl VectorSearchPort for MockHybrid {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        if !req.include_item {
            self.vec_no_it.fetch_add(1, Ordering::Relaxed);
        }
        let mut r = self.vec_r.lock().unwrap().clone();
        if !req.include_item {
            r.hits.iter_mut().for_each(|h| h.item = None);
        }
        Ok(r)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        req.validate()?;
        self.hyb_calls.fetch_add(1, Ordering::Relaxed);
        if !req.include_item {
            self.hyb_no_it.fetch_add(1, Ordering::Relaxed);
        }
        let mut r = self.hyb_r.clone();
        if !req.include_item {
            r.items.iter_mut().for_each(|h| h.item = None);
        }
        Ok(r)
    }
    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        req.validate()?;
        let mut r = self.mv_r.clone();
        if !req.include_item {
            r.items.iter_mut().for_each(|h| h.item = None);
        }
        Ok(r)
    }
}

fn hhit(pk: &str, score: f32, dr: Option<u32>, sr: Option<u32>) -> HybridScoredItem {
    HybridScoredItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: Some(BTreeMap::from([(
            "pk".into(),
            AttributeValue::S(pk.into()),
        )])),
        score,
        dense_rank: dr,
        sparse_rank: sr,
    }
}
fn mvhit(pk: &str, score: f32) -> ScoredTableItem {
    ScoredTableItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: None,
        score,
    }
}
fn plan(
    execution_path: ExecutionPath,
    estimated_candidates: u64,
    selectivity_bps: u16,
) -> Option<QueryPlanInfo> {
    Some(QueryPlanInfo {
        execution_path,
        estimated_candidates,
        selectivity_bps,
    })
}

#[test]
fn sv_mv_codec_ddl_and_scatter_gather_merge() {
    let raw = json!({"pk":{"S":"doc-1"},"sp":{"SV":[[10,0.5],[42,1.25]]},"so":{"SV":{"42":1.25,"10":0.5}},"mv":{"MV":[[1.0,0.0],[0.0,1.0]]}});
    let item = decode_item(&raw).unwrap();
    assert_eq!(
        item.get("sp"),
        Some(&AttributeValue::SparseVector(vec![(10, 0.5), (42, 1.25)]))
    );
    assert_eq!(item.get("so"), item.get("sp"));
    assert_eq!(
        item.get("mv"),
        Some(&AttributeValue::MultiVector(vec![
            vec![1.0, 0.0],
            vec![0.0, 1.0]
        ]))
    );
    let enc = Value::Object(encode_item(&item).unwrap());
    assert_eq!(decode_item(&enc).unwrap(), item);
    for bad in [
        json!({"SV":[[42,1.0],[10,0.5]]}),
        json!({"SV":[[10,-1.0]]}),
        json!({"MV":[[1.0,0.0],[1.0]]}),
    ] {
        assert!(decode_attr_value(&bad).is_err());
    }

    let create = json!({
        "TableName":"rag_docs","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],
        "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],
        "VectorIndexes":[{"IndexName":"dense_idx","VectorAttribute":"emb","Dimension":4,"DistanceMetric":"COSINE","Quantization":"RABITQ4","Nlist":8}],
        "SparseIndexes":[{"IndexName":"bm25_idx","Attribute":"body","Metric":"BM25","K1Millis":1500,"BMillis":800,"Tokenizer":"UNICODE_WORD_CJK_2GRAM"},{"IndexName":"splade_idx","Attribute":"sv","Metric":"DOT_PRODUCT","Tokenizer":"PRE_TOKENIZED_SPARSE"}],
        "PayloadIndexes":[{"IndexName":"cat_idx","Attribute":"category","FieldType":"KEYWORD"},{"IndexName":"price_idx","Attribute":"price","FieldType":"NUMERIC"},{"IndexName":"active_idx","Attribute":"active","FieldType":"BOOL"},{"IndexName":"tags_idx","Attribute":"tags","FieldType":"TAG_SET"}],
        "MultiVectorIndexes":[{"IndexName":"colbert_idx","Attribute":"tokens","Dimensions":128,"DistanceMetric":"DOT","Compression":"FLOAT16"}]
    });
    let (spec, _) = decode_create_table(&create, 1_700_000_000_000).unwrap();
    let schema = spec.into_schema(contracts::table::TableId(1));
    assert_eq!(
        schema.sparse_indexes[0].metric,
        SparseMetric::Bm25 {
            k1_millis: 1500,
            b_millis: 800
        }
    );
    assert_eq!(
        (
            schema.sparse_indexes[1].metric,
            schema.sparse_indexes[1].tokenizer
        ),
        (
            SparseMetric::DotProduct,
            SparseTokenizerMode::PreTokenizedSparse
        )
    );
    assert_eq!(
        (
            schema.payload_indexes.len(),
            schema.payload_indexes[3].field_type
        ),
        (4, PayloadFieldType::TagSet)
    );
    assert_eq!(
        (
            schema.multi_vector_indexes[0].dimensions,
            schema.multi_vector_indexes[0].metric,
            schema.multi_vector_indexes[0].compression
        ),
        (128, DistanceMetric::Dot, QuantizationKind::Float16)
    );
    let desc = encode_table_description(&schema, 2, "ACTIVE", "us-east-1");
    assert_eq!(
        (
            &desc["SparseIndexes"][0]["Metric"],
            &desc["PayloadIndexes"][3]["FieldType"],
            &desc["MultiVectorIndexes"][0]["Dimensions"]
        ),
        (&json!("BM25"), &json!("TAG_SET"), &json!(128))
    );

    let p1 = HybridQueryResp {
        items: vec![
            hhit("alpha", 0.5, Some(1), Some(2)),
            hhit("beta", 0.2, Some(2), None),
        ],
        plan: plan(ExecutionPath::HybridRrf, 900, 100),
    };
    let p2 = HybridQueryResp {
        items: vec![
            hhit("zeta", 0.9, Some(1), Some(1)),
            hhit("alpha", 0.4, Some(3), Some(1)),
        ],
        plan: plan(ExecutionPath::HybridRrf, 100, 1100),
    };
    let rrf = merge_hybrid_responses(
        vec![p1.clone(), p2.clone()],
        FusionStrategy::Rrf { k: 60 },
        2,
    );
    assert_eq!(
        (rrf.items.len(), &rrf.items[0].key.pk, &rrf.items[1].key.pk),
        (
            2,
            &KeyScalar::String("zeta".into()),
            &KeyScalar::String("alpha".into())
        )
    );
    assert_eq!(
        (rrf.items[0].dense_rank, rrf.items[1].sparse_rank),
        (Some(1), Some(2))
    );
    let rp = rrf.plan.unwrap();
    assert_eq!(
        (
            rp.execution_path,
            rp.estimated_candidates,
            rp.selectivity_bps
        ),
        (ExecutionPath::HybridRrf, 1000, 200)
    );

    let lin = merge_hybrid_responses(
        vec![p1, p2],
        FusionStrategy::WeightedLinear {
            dense_weight: 0.7,
            sparse_weight: 0.3,
        },
        3,
    );
    assert_eq!(
        (lin.items.len(), &lin.items[0].key.pk, &lin.items[2].key.pk),
        (
            3,
            &KeyScalar::String("zeta".into()),
            &KeyScalar::String("beta".into())
        )
    );
    assert!((lin.items[1].score - 0.5).abs() < 1e-6);

    let mv = merge_multivec_responses(
        vec![
            MultiVectorQueryResp {
                items: vec![mvhit("alpha", 1.8), mvhit("beta", 0.9)],
                plan: plan(ExecutionPath::MultiVectorMaxSim, 40, 500),
            },
            MultiVectorQueryResp {
                items: vec![mvhit("zeta", 2.4), mvhit("alpha", 2.1)],
                plan: plan(ExecutionPath::PayloadPreFilterExact, 60, 100),
            },
        ],
        2,
    );
    assert_eq!(
        (mv.items.len(), &mv.items[0].key.pk, &mv.items[1].key.pk),
        (
            2,
            &KeyScalar::String("zeta".into()),
            &KeyScalar::String("alpha".into())
        )
    );
    assert!(
        (mv.items[1].score - 2.1).abs() < 1e-6
            && mv.plan.unwrap().execution_path == ExecutionPath::PayloadPreFilterExact
    );
}

#[tokio::test]
async fn http_hybrid_multivec_rbac_and_non_hydrated_pushdown() {
    let p1 = Arc::new(MockHybrid::new(
        HybridQueryResp {
            items: vec![
                hhit("alpha", 0.5, Some(1), Some(2)),
                hhit("beta", 0.2, Some(2), None),
            ],
            plan: plan(ExecutionPath::HybridRrf, 50, 400),
        },
        MultiVectorQueryResp {
            items: vec![mvhit("alpha", 1.5)],
            plan: plan(ExecutionPath::MultiVectorMaxSim, 20, 500),
        },
    ));
    let p2 = Arc::new(MockHybrid::new(
        HybridQueryResp {
            items: vec![
                hhit("zeta", 0.9, Some(1), Some(1)),
                hhit("omega", 0.8, Some(2), Some(2)),
            ],
            plan: plan(ExecutionPath::HybridRrf, 150, 200),
        },
        MultiVectorQueryResp {
            items: vec![mvhit("zeta", 2.7)],
            plan: plan(ExecutionPath::MultiVectorMaxSim, 30, 500),
        },
    ));
    let schema = make_schema(55, "rag_tbl", false, 0, 0);
    let cluster = MapCluster::with_ports(
        Some(schema.clone()),
        Some(split_dir(schema.id, 1, &["m"])),
        BTreeMap::from([(PartitionId(1), p1.clone()), (PartitionId(2), p2.clone())]),
    );

    // 1. Pushdown transfers non-hydrated hits and hydrates only global top-K via BatchGet.
    let hreq = HybridQueryReq {
        table_id: schema.id,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0]),
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::WeightedLinear {
            dense_weight: 0.7,
            sparse_weight: 0.3,
        },
        payload_filter: None,
        top_k: 2,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    };
    let (hresp, hs) = VectorSearchPipeline::<HybridPlan>::execute_with_stats(
        &hreq,
        None,
        &schema,
        cluster.as_ref(),
        cluster.as_ref(),
    )
    .unwrap();
    assert_eq!(
        (
            hs.pushdown_partitions,
            hs.local_topk_merged,
            hs.hydrated_items
        ),
        (2, 4, 2)
    );
    assert_eq!(
        (
            p1.hyb_no_it.load(Ordering::Relaxed),
            p2.hyb_no_it.load(Ordering::Relaxed),
            p1.bg_keys.load(Ordering::Relaxed),
            p2.bg_keys.load(Ordering::Relaxed)
        ),
        (1, 1, 0, 2)
    );
    assert!(hresp.items.iter().all(|h| h.item.is_some()));

    let (_, fs) = VectorSearchPipeline::<HybridPlan>::execute_with_stats(
        &hreq,
        Some(&AttributeValue::S("alpha".into())),
        &schema,
        cluster.as_ref(),
        cluster.as_ref(),
    )
    .unwrap();
    assert_eq!(
        (
            fs.pushdown_partitions,
            p1.bg_keys.load(Ordering::Relaxed),
            p1.hyb_no_it.load(Ordering::Relaxed)
        ),
        (1, 0, 1)
    );

    let vhit = |p: &MockHybrid, pk: &str, score| VectorSearchHit {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: Some(p.items[pk].clone()),
        score,
    };
    *p1.vec_r.lock().unwrap() = VectorQueryResp {
        hits: vec![vhit(&p1, "alpha", 0.05), vhit(&p1, "beta", 0.9)],
        probed_lists: 2,
    };
    *p2.vec_r.lock().unwrap() = VectorQueryResp {
        hits: vec![vhit(&p2, "zeta", 0.10), vhit(&p2, "omega", 0.8)],
        probed_lists: 2,
    };
    let vreq = VectorQueryReq {
        table_id: schema.id,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0],
        top_k: 2,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    };
    let (vr, vs) = VectorSearchPipeline::<DensePlan>::execute_with_stats(
        &vreq,
        vreq.partition_key.as_ref(),
        &schema,
        cluster.as_ref(),
        cluster.as_ref(),
    )
    .unwrap();
    assert_eq!(
        (
            vs.pushdown_partitions,
            vs.local_topk_merged,
            vs.hydrated_items,
            p1.vec_no_it.load(Ordering::Relaxed),
            p2.vec_no_it.load(Ordering::Relaxed)
        ),
        (2, 4, 2, 1, 1)
    );
    assert_eq!(
        (&vr.hits[0].key.pk, &vr.hits[1].key.pk),
        (
            &KeyScalar::String("alpha".into()),
            &KeyScalar::String("zeta".into())
        )
    );

    // 2. HTTP targets, REST aliases, PartitionKey routing, and RBAC deny.
    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"},{"Effect":"Deny","Action":"gamjavector:MultiVectorSearch","Resource":"arn:aws:dynamodb:*:*:table/denied_*"}]}"#;
    let (addr, tx, srv) = start_gateway(cluster, true, Some(pol)).await;
    let hyb_j = json!({"TableName":"rag_tbl","DenseIndex":"dense_idx","DenseVector":[1.0,0.0],"SparseIndex":"bm25_idx","SparseVector":[[1,0.8],[5,0.4]],"TextQuery":"storage","Fusion":{"Rrf":{"k":60}},"PayloadFilter":{"And":[{"Eq":{"attribute":"category","value":"docs"}},{"Range":{"attribute":"price","min":1.0,"max":99.0}}]},"TopK":2,"Explain":true});
    let (st, r) = http_post_json(
        addr,
        "/",
        Some("GamjaVector_20260101.HybridSearch"),
        Some("gamjavector"),
        &hyb_j,
    )
    .await;
    assert_eq!(
        (
            st,
            r["Items"][0]["Key"]["pk"]["S"].as_str(),
            &r["Plan"]["EstimatedCandidates"]
        ),
        (200, Some("zeta"), &json!(200))
    );

    let p1_before = p1.hyb_calls.load(Ordering::Relaxed);
    let (st, r) = http_post_json(addr, "/", Some("GamjaVector_20250101.HybridSearch"), Some("gamjavector"), &json!({"TableName":"rag_tbl","DenseIndex":"dense_idx","DenseVector":[1.0,0.0],"PartitionKey":"zeta","TopK":1})).await;
    assert_eq!(
        (
            st,
            r["Items"][0]["Key"]["pk"]["S"].as_str(),
            p1.hyb_calls.load(Ordering::Relaxed)
        ),
        (200, Some("zeta"), p1_before)
    );

    // Purged legacy REST hybrid path must be rejected (HTTP 400 ResourceNotFoundException).
    let (st_legacy_hyb, err_legacy_hyb) =
        http_post_json(addr, "/v1/vector/hybrid", None, Some("gamjavector"), &hyb_j).await;
    assert_eq!(st_legacy_hyb, 400);
    assert!(
        err_legacy_hyb["__type"]
            .as_str()
            .unwrap_or_default()
            .contains("ResourceNotFoundException")
    );

    let mv_j = json!({"TableName":"rag_tbl","IndexName":"colbert_idx","QueryVectors":[[1.0,0.0],[0.0,1.0]],"TopK":2,"Explain":true});
    let (st, r) = http_post_json(
        addr,
        "/",
        Some("GamjaVector_20260101.MultiVectorSearch"),
        Some("gamjavector"),
        &mv_j,
    )
    .await;
    assert_eq!(
        (
            st,
            r["Items"][0]["Key"]["pk"]["S"].as_str(),
            &r["Plan"]["EstimatedCandidates"]
        ),
        (200, Some("zeta"), &json!(50))
    );
    let (st_legacy_mv, err_legacy_mv) = http_post_json(
        addr,
        "/v1/vector/multivec",
        None,
        Some("gamjavector"),
        &mv_j,
    )
    .await;
    assert_eq!(st_legacy_mv, 400);
    assert!(
        err_legacy_mv["__type"]
            .as_str()
            .unwrap_or_default()
            .contains("ResourceNotFoundException")
    );

    let (st, err) = http_post_json(
        addr,
        "/",
        Some("GamjaVector_20260101.MultiVectorSearch"),
        Some("gamjavector"),
        &json!({"TableName":"denied_tbl","IndexName":"colbert_idx","QueryVectors":[[1.0,0.0]],"TopK":1}),
    )
    .await;
    assert!(
        st == 400
            && err["__type"]
                .as_str()
                .unwrap()
                .ends_with("AccessDeniedException")
    );

    let _ = tx.send(true);
    srv.await.unwrap();
}
