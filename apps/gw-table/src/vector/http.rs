//! Vector search and compaction HTTP adapters (`GamjaVector_20260101.*`).

use super::{
    pipeline::{QueryPlan, VectorSearchPipeline, apply_hydrated_hits},
    pushdown::PushdownStats,
};
use crate::{
    admission::TableAdmissionController,
    branch::TableBranchPort,
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_attr_value, decode_attr_values, decode_f32_vector, encode_item,
        encode_key,
    },
    error::DynamoError,
};
use contracts::table::{
    AttributeType, AttributeValue, CompactVectorsReq, CompactVectorsResp, FilterExpr, Item,
    KeyScalar, PartitionId, TableBranchContext, TableId, TableKey, TableSchema, VectorQueryReq,
    VectorQueryResp, VectorSearchHit, VectorSearchPort,
};
use serde_json::{Map, Value};
use std::{collections::HashMap, sync::Arc};

/// Port exposing vector search + optional controller-backed compaction.
pub trait VectorGatewayBackend: Send + Sync {
    fn vector_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError>;
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError>;
    fn compact_vectors_cluster(
        &self,
        req: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError>;
    fn branch_vector_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
        None
    }
}

/// Handle `X-Amz-Target: GamjaVector_20260101.QueryVectors` using a pre-parsed branch binding.
pub(crate) fn handle_target_query_vectors_with_branch(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    VectorSearchPipeline::<DensePlan>::dispatch_http(
        None,
        body,
        branch_ctx,
        executor,
        vector_backend,
        admission,
        true,
    )
}

/// Handle `X-Amz-Target: GamjaVector_20260101.QueryVectors`.
#[cfg(test)]
pub fn handle_target_query_vectors(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    handle_target_query_vectors_with_branch(
        body,
        branch_ctx.as_ref(),
        executor,
        vector_backend,
        admission,
    )
}

/// Handle `X-Amz-Target: GamjaVector_20260101.CompactVectors`.
pub fn handle_target_compact_vectors(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Value, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("CompactVectors body must be a JSON object"))?;
    let table_name = crate::mapper::require_table_name(body)?;
    let schema = executor.resolve_schema(table_name)?;
    let index_name = get_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("CompactVectors requires IndexName"))?;
    let partition_id = match obj.get("PartitionId").or_else(|| obj.get("partition_id")) {
        Some(v) => Some(PartitionId(v.as_u64().ok_or_else(|| {
            DynamoError::validation("PartitionId must be a positive integer")
        })?)),
        None => None,
    };
    let req = CompactVectorsReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        partition_id,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let resp = vector_backend.compact_vectors_cluster(&req)?;
    Ok(serde_json::json!({
        "CompactedVectors": resp.compacted_vectors,
        "SegmentBytes": resp.segment_bytes,
    }))
}

pub(crate) struct DensePlan;

impl QueryPlan for DensePlan {
    type Req = VectorQueryReq;
    type Resp = VectorQueryResp;

    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self::Req, Option<AttributeValue>), DynamoError> {
        Ok((decode_vector_query_req(body, schema)?, None))
    }

    fn pk_hint<'a>(
        req: &'a Self::Req,
        _decoded_hint: Option<&'a AttributeValue>,
    ) -> Option<&'a AttributeValue> {
        req.partition_key.as_ref()
    }

    fn top_k(req: &Self::Req) -> usize {
        req.top_k
    }

    fn consistent_read(req: &Self::Req) -> bool {
        req.consistent_read
    }

    fn include_item(req: &Self::Req) -> bool {
        req.include_item
    }

    fn strip_attr<'a>(req: &Self::Req, schema: &'a TableSchema) -> Option<&'a str> {
        if req.include_vector {
            None
        } else {
            schema
                .vector_indexes
                .iter()
                .find(|v| v.name == req.index_name)
                .map(|v| v.vector_attr.as_str())
        }
    }

    fn set_include_item(req: &mut Self::Req, include_item: bool) {
        req.include_item = include_item;
    }

    #[cfg(test)]
    fn set_table_id(req: &mut Self::Req, table_id: TableId) {
        req.table_id = table_id;
    }

    fn execute_branch(
        port: &dyn TableBranchPort,
        req: &Self::Req,
        ctx: &TableBranchContext,
    ) -> Result<Self::Resp, DynamoError> {
        port.vector_query_branch(req, ctx)
    }

    fn execute_partition(
        port: &dyn VectorSearchPort,
        req: &Self::Req,
    ) -> model::Result<Self::Resp> {
        port.vector_query(req)
    }

    fn merge(req: &Self::Req, resps: Vec<Self::Resp>) -> (Self::Resp, usize) {
        let (hits, probed_lists, local_topk_merged) = merge_partition_vector_hits(resps, req.top_k);
        (VectorQueryResp { hits, probed_lists }, local_topk_merged)
    }

    fn hit_count(resp: &Self::Resp) -> usize {
        resp.hits.len()
    }

    fn hydrated_count(resp: &Self::Resp) -> usize {
        resp.hits.iter().filter(|h| h.item.is_some()).count()
    }

    fn missing_keys(resp: &Self::Resp) -> Vec<TableKey> {
        resp.hits
            .iter()
            .filter(|h| h.item.is_none())
            .map(|h| h.key.clone())
            .collect()
    }

    fn apply_hydrated(
        resp: &mut Self::Resp,
        hydrated: &mut HashMap<Vec<u8>, Item>,
    ) -> Result<usize, DynamoError> {
        apply_hydrated_hits(&mut resp.hits, |h| &h.key, |h| &mut h.item, hydrated)
    }

    fn encode(
        resp: &Self::Resp,
        schema: &TableSchema,
        pascal_case: bool,
        _pushdown: &PushdownStats,
    ) -> Result<Value, DynamoError> {
        let hits: Vec<Value> = resp
            .hits
            .iter()
            .map(|h| encode_vector_hit(h, schema, pascal_case))
            .collect::<Result<_, _>>()?;
        Ok(if pascal_case {
            serde_json::json!({
                "Hits": hits,
                "ProbedLists": resp.probed_lists,
            })
        } else {
            serde_json::json!({
                "hits": hits,
                "probed_lists": resp.probed_lists,
            })
        })
    }
}

fn merge_partition_vector_hits(
    per_partition: Vec<VectorQueryResp>,
    top_k: usize,
) -> (Vec<VectorSearchHit>, usize, usize) {
    let mut all_hits: Vec<VectorSearchHit> = Vec::new();
    let mut total_probed = 0usize;
    for resp in per_partition {
        total_probed = total_probed.saturating_add(resp.probed_lists);
        all_hits.extend(resp.hits);
    }
    let local_topk_merged = all_hits.len();
    all_hits.sort_by(|a, b| {
        a.score
            .total_cmp(&b.score)
            .then_with(|| {
                a.key
                    .pk
                    .cmp_canonical(&b.key.pk)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| match (&a.key.sk, &b.key.sk) {
                (Some(sa), Some(sb)) => sa.cmp_canonical(sb).unwrap_or(std::cmp::Ordering::Equal),
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
            })
    });
    all_hits.truncate(top_k);
    (all_hits, total_probed, local_topk_merged)
}

pub fn decode_vector_query_req(
    body: &Value,
    schema: &TableSchema,
) -> Result<VectorQueryReq, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("vector query body must be a JSON object"))?;
    let index_name = get_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("vector query requires IndexName / index_name"))?;
    let vec_val = obj
        .get("Vector")
        .or_else(|| obj.get("vector"))
        .ok_or_else(|| DynamoError::validation("vector query requires Vector / vector"))?;
    let vector = decode_f32_vector(vec_val)?;
    let top_k = obj
        .get("TopK")
        .or_else(|| obj.get("top_k"))
        .and_then(Value::as_u64)
        .unwrap_or(10) as usize;
    let nprobe = obj
        .get("Nprobe")
        .or_else(|| obj.get("nprobe"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let oversample = obj
        .get("Oversample")
        .or_else(|| obj.get("oversample"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let consistent_read = obj
        .get("ConsistentRead")
        .or_else(|| obj.get("consistent_read"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_vector = obj
        .get("IncludeVector")
        .or_else(|| obj.get("include_vector"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_item = obj
        .get("IncludeItem")
        .or_else(|| obj.get("include_item"))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let partition_key = match obj.get("PartitionKey").or_else(|| obj.get("partition_key")) {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_partition_key_flex(
            v,
            schema.key_schema.partition_key.kind,
        )?),
    };

    let names = decode_attr_names(
        obj.get("ExpressionAttributeNames")
            .or_else(|| obj.get("expr_attr_names")),
    )?;
    let values = decode_attr_values(
        obj.get("ExpressionAttributeValues")
            .or_else(|| obj.get("expr_attr_values")),
    )?;
    let filter = get_str(obj, &["FilterExpression", "filter"]).map(|expr| FilterExpr {
        expression: expr.to_owned(),
        expr_attr_names: names,
        expr_attr_values: values,
    });

    let req = VectorQueryReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        partition_key,
        vector,
        top_k,
        nprobe,
        oversample,
        filter,
        consistent_read,
        include_vector,
        include_item,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(req)
}

pub(crate) fn decode_partition_key_flex(
    val: &Value,
    expected: AttributeType,
) -> Result<AttributeValue, DynamoError> {
    if val.is_object() {
        return decode_attr_value(val);
    }
    match (val, expected) {
        (Value::String(s), AttributeType::String) => {
            KeyScalar::String(s.clone())
                .validate()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            Ok(AttributeValue::S(s.clone()))
        }
        (Value::Number(n), AttributeType::Number) => {
            let s = n.to_string();
            KeyScalar::Number(s.clone())
                .validate()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            Ok(AttributeValue::N(s))
        }
        (Value::String(s), AttributeType::Number) => {
            KeyScalar::Number(s.clone())
                .validate()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            Ok(AttributeValue::N(s.clone()))
        }
        _ => Err(DynamoError::validation(
            "partition_key does not match table partition key type",
        )),
    }
}

pub(crate) fn encode_vector_hit(
    hit: &VectorSearchHit,
    schema: &TableSchema,
    pascal_case: bool,
) -> Result<Value, DynamoError> {
    let key_json = Value::Object(encode_key(&hit.key, &schema.key_schema));
    let item_json = hit
        .item
        .as_ref()
        .map(encode_item)
        .transpose()?
        .map(Value::Object);
    Ok(if pascal_case {
        let mut m = Map::new();
        m.insert("Key".into(), key_json);
        if let Some(item) = item_json {
            m.insert("Item".into(), item);
        }
        m.insert("Score".into(), serde_json::json!(hit.score));
        Value::Object(m)
    } else {
        let mut m = Map::new();
        m.insert("key".into(), key_json);
        if let Some(item) = item_json {
            m.insert("item".into(), item);
        }
        m.insert("score".into(), serde_json::json!(hit.score));
        Value::Object(m)
    })
}

pub(crate) fn get_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
}
