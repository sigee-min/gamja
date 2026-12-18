//! JSON response encoders for Dense, Hybrid, and Multi-Vector search.

use crate::table::{
    dynamo::{encode_item, encode_key},
    error::DynamoError,
    vector::pushdown::PushdownStats,
};
use contracts::table::{
    ExecutionPath, HybridQueryResp, Item, MultiVectorQueryResp, QueryPlanInfo, TableKey,
    TableSchema, VectorQueryResp,
};
use serde_json::{Map, Value};

pub(in crate::table::vector) fn encode_vector_query_resp(
    resp: &VectorQueryResp,
    schema: &TableSchema,
) -> Result<Value, DynamoError> {
    let hits: Vec<Value> = resp
        .hits
        .iter()
        .map(|h| encode_hit_map(&h.key, h.item.as_ref(), h.score, schema).map(Value::Object))
        .collect::<Result<_, _>>()?;
    Ok(serde_json::json!({
        "Hits": hits,
        "ProbedLists": resp.probed_lists,
    }))
}

pub(in crate::table::vector) fn encode_hybrid_resp(
    resp: &HybridQueryResp,
    schema: &TableSchema,
    pushdown: &PushdownStats,
) -> Result<Value, DynamoError> {
    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|h| {
            let mut m = encode_hit_map(&h.key, h.item.as_ref(), h.score, schema)?;
            if let Some(dr) = h.dense_rank {
                m.insert("DenseRank".into(), serde_json::json!(dr));
            }
            if let Some(sr) = h.sparse_rank {
                m.insert("SparseRank".into(), serde_json::json!(sr));
            }
            Ok(Value::Object(m))
        })
        .collect::<Result<_, DynamoError>>()?;
    Ok(finish_search_resp(items, resp.plan.as_ref(), pushdown))
}

pub(in crate::table::vector) fn encode_multivec_resp(
    resp: &MultiVectorQueryResp,
    schema: &TableSchema,
    pushdown: &PushdownStats,
) -> Result<Value, DynamoError> {
    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|h| encode_hit_map(&h.key, h.item.as_ref(), h.score, schema).map(Value::Object))
        .collect::<Result<_, _>>()?;
    Ok(finish_search_resp(items, resp.plan.as_ref(), pushdown))
}

fn encode_hit_map(
    key: &TableKey,
    item: Option<&Item>,
    score: f32,
    schema: &TableSchema,
) -> Result<Map<String, Value>, DynamoError> {
    let mut m = Map::new();
    m.insert(
        "Key".into(),
        Value::Object(encode_key(key, &schema.key_schema)),
    );
    if let Some(it) = item {
        m.insert("Item".into(), Value::Object(encode_item(it)?));
    }
    m.insert("Score".into(), serde_json::json!(score));
    Ok(m)
}

fn finish_search_resp(
    items: Vec<Value>,
    plan: Option<&QueryPlanInfo>,
    pushdown: &PushdownStats,
) -> Value {
    let mut out = Map::new();
    out.insert("Items".into(), Value::Array(items));
    if let Some(plan) = plan {
        out.insert("Plan".into(), encode_query_plan(plan, pushdown));
    }
    Value::Object(out)
}

fn encode_query_plan(plan: &QueryPlanInfo, pushdown: &PushdownStats) -> Value {
    let path_str = match plan.execution_path {
        ExecutionPath::DenseOnly => "DenseOnly",
        ExecutionPath::SparseWand => "SparseWand",
        ExecutionPath::HybridRrf => "HybridRrf",
        ExecutionPath::HybridLinear => "HybridLinear",
        ExecutionPath::PayloadPreFilterExact => "PayloadPreFilterExact",
        ExecutionPath::PostFilterIvfBitmap => "PostFilterIvfBitmap",
        ExecutionPath::MultiVectorMaxSim => "MultiVectorMaxSim",
    };
    serde_json::json!({
        "ExecutionPath": path_str,
        "EstimatedCandidates": plan.estimated_candidates,
        "SelectivityBps": plan.selectivity_bps,
        "PushdownPartitions": pushdown.pushdown_partitions,
        "LocalTopkMerged": pushdown.local_topk_merged,
        "HydratedItems": pushdown.hydrated_items,
    })
}
