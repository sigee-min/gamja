//! JSON response encoders for Hybrid and Multi-Vector search.

use crate::table::{
    dynamo::{encode_item, encode_key},
    error::DynamoError,
    vector::{http::encode_vector_hit, pushdown::PushdownStats},
};
use contracts::table::{
    ExecutionPath, HybridQueryResp, MultiVectorQueryResp, QueryPlanInfo, TableSchema,
};
use serde_json::{Map, Value};

pub(in crate::table::vector) fn encode_hybrid_resp_with_pushdown(
    resp: &HybridQueryResp,
    schema: &TableSchema,
    pascal_case: bool,
    pushdown: Option<&PushdownStats>,
) -> Result<Value, DynamoError> {
    let (k_key, k_item, k_score, k_dr, k_sr) = if pascal_case {
        ("Key", "Item", "Score", "DenseRank", "SparseRank")
    } else {
        ("key", "item", "score", "dense_rank", "sparse_rank")
    };
    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|h| {
            let mut m = Map::new();
            m.insert(
                k_key.into(),
                Value::Object(encode_key(&h.key, &schema.key_schema)),
            );
            if let Some(it) = &h.item {
                m.insert(k_item.into(), Value::Object(encode_item(it)?));
            }
            m.insert(k_score.into(), serde_json::json!(h.score));
            if let Some(dr) = h.dense_rank {
                m.insert(k_dr.into(), serde_json::json!(dr));
            }
            if let Some(sr) = h.sparse_rank {
                m.insert(k_sr.into(), serde_json::json!(sr));
            }
            Ok(Value::Object(m))
        })
        .collect::<Result<_, DynamoError>>()?;
    Ok(finish_search_resp(
        items,
        resp.plan.as_ref(),
        pushdown,
        pascal_case,
    ))
}

pub(in crate::table::vector) fn encode_multivec_resp_with_pushdown(
    resp: &MultiVectorQueryResp,
    schema: &TableSchema,
    pascal_case: bool,
    pushdown: Option<&PushdownStats>,
) -> Result<Value, DynamoError> {
    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|h| encode_vector_hit(h, schema, pascal_case))
        .collect::<Result<_, _>>()?;
    Ok(finish_search_resp(
        items,
        resp.plan.as_ref(),
        pushdown,
        pascal_case,
    ))
}

fn finish_search_resp(
    items: Vec<Value>,
    plan: Option<&QueryPlanInfo>,
    pushdown: Option<&PushdownStats>,
    pascal_case: bool,
) -> Value {
    let (k_items, k_plan) = if pascal_case {
        ("Items", "Plan")
    } else {
        ("items", "plan")
    };
    let mut out = Map::new();
    out.insert(k_items.into(), Value::Array(items));
    if let Some(plan) = plan {
        out.insert(
            k_plan.into(),
            encode_query_plan(plan, pushdown, pascal_case),
        );
    }
    Value::Object(out)
}

fn encode_query_plan(
    plan: &QueryPlanInfo,
    pushdown: Option<&PushdownStats>,
    pascal_case: bool,
) -> Value {
    let path_str = match plan.execution_path {
        ExecutionPath::DenseOnly => "DenseOnly",
        ExecutionPath::SparseWand => "SparseWand",
        ExecutionPath::HybridRrf => "HybridRrf",
        ExecutionPath::HybridLinear => "HybridLinear",
        ExecutionPath::PayloadPreFilterExact => "PayloadPreFilterExact",
        ExecutionPath::PostFilterIvfBitmap => "PostFilterIvfBitmap",
        ExecutionPath::MultiVectorMaxSim => "MultiVectorMaxSim",
    };
    let (k_path, k_est, k_sel, k_parts, k_merged, k_hydrated) = if pascal_case {
        (
            "ExecutionPath",
            "EstimatedCandidates",
            "SelectivityBps",
            "PushdownPartitions",
            "LocalTopkMerged",
            "HydratedItems",
        )
    } else {
        (
            "execution_path",
            "estimated_candidates",
            "selectivity_bps",
            "pushdown_partitions",
            "local_topk_merged",
            "hydrated_items",
        )
    };
    let mut m = Map::new();
    m.insert(k_path.into(), serde_json::json!(path_str));
    m.insert(k_est.into(), serde_json::json!(plan.estimated_candidates));
    m.insert(k_sel.into(), serde_json::json!(plan.selectivity_bps));
    if let Some(pd) = pushdown {
        m.insert(k_parts.into(), serde_json::json!(pd.pushdown_partitions));
        m.insert(k_merged.into(), serde_json::json!(pd.local_topk_merged));
        m.insert(k_hydrated.into(), serde_json::json!(pd.hydrated_items));
    }
    Value::Object(m)
}
