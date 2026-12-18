//! JSON request decoders for Hybrid and Multi-Vector search.

use super::decode_payload_predicate;
use crate::table::{
    dynamo::{decode_f32_vector, decode_multi_vector, decode_sparse_vector},
    error::DynamoError,
    vector::http::{decode_partition_key_flex, get_str},
};
use contracts::table::{
    AttributeValue, FusionStrategy, HybridQueryReq, MultiVectorQueryReq, TableSchema,
};
use serde_json::{Map, Value};

pub(in crate::table::vector) fn decode_hybrid_query_req(
    body: &Value,
    schema: &TableSchema,
) -> Result<(HybridQueryReq, Option<AttributeValue>), DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("hybrid query body must be a JSON object"))?;
    let dense_index = get_str(obj, &["DenseIndex", "dense_index"]).map(str::to_owned);
    let dense_vector = match obj.get("DenseVector").or_else(|| obj.get("dense_vector")) {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_f32_vector(v)?),
    };
    let sparse_index = get_str(obj, &["SparseIndex", "sparse_index"]).map(str::to_owned);
    let sparse_vector = match obj.get("SparseVector").or_else(|| obj.get("sparse_vector")) {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_sparse_vector(v)?),
    };
    let text_query = get_str(obj, &["TextQuery", "text_query"]).map(str::to_owned);
    let fusion = match obj.get("Fusion").or_else(|| obj.get("fusion")) {
        Some(Value::Null) | None => FusionStrategy::Rrf { k: 60 },
        Some(v) => decode_fusion_strategy(v)?,
    };
    let payload_filter = match obj
        .get("PayloadFilter")
        .or_else(|| obj.get("payload_filter"))
    {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_payload_predicate(v, 0)?),
    };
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
    let ef_search = obj
        .get("EfSearch")
        .or_else(|| obj.get("ef_search"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let consistent_read = bool_field(obj, &["ConsistentRead", "consistent_read"], false);
    let include_item = bool_field(obj, &["IncludeItem", "include_item"], true);
    let explain = bool_field(obj, &["Explain", "explain"], false);
    let pk_hint = decode_opt_pk_hint(obj, schema)?;

    let req = HybridQueryReq {
        table_id: schema.id,
        dense_index,
        dense_vector,
        sparse_index,
        sparse_vector,
        text_query,
        fusion,
        payload_filter,
        top_k,
        nprobe,
        ef_search,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok((req, pk_hint))
}

pub(in crate::table::vector) fn decode_multivec_query_req(
    body: &Value,
    schema: &TableSchema,
) -> Result<(MultiVectorQueryReq, Option<AttributeValue>), DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("multi-vector query body must be a JSON object"))?;
    let index_name = get_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("multi-vector query requires IndexName"))?;
    let vec_val = obj
        .get("QueryVectors")
        .or_else(|| obj.get("query_vectors"))
        .ok_or_else(|| DynamoError::validation("multi-vector query requires QueryVectors"))?;
    let query_vectors = decode_multi_vector(vec_val)?;
    let payload_filter = match obj
        .get("PayloadFilter")
        .or_else(|| obj.get("payload_filter"))
    {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_payload_predicate(v, 0)?),
    };
    let top_k = obj
        .get("TopK")
        .or_else(|| obj.get("top_k"))
        .and_then(Value::as_u64)
        .unwrap_or(10) as usize;
    let consistent_read = bool_field(obj, &["ConsistentRead", "consistent_read"], false);
    let include_item = bool_field(obj, &["IncludeItem", "include_item"], true);
    let explain = bool_field(obj, &["Explain", "explain"], false);
    let pk_hint = decode_opt_pk_hint(obj, schema)?;

    let req = MultiVectorQueryReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        query_vectors,
        payload_filter,
        top_k,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok((req, pk_hint))
}

fn decode_opt_pk_hint(
    obj: &Map<String, Value>,
    schema: &TableSchema,
) -> Result<Option<AttributeValue>, DynamoError> {
    match obj.get("PartitionKey").or_else(|| obj.get("partition_key")) {
        Some(Value::Null) | None => Ok(None),
        Some(v) => Ok(Some(decode_partition_key_flex(
            v,
            schema.key_schema.partition_key.kind,
        )?)),
    }
}

fn bool_field(obj: &Map<String, Value>, keys: &[&str], default: bool) -> bool {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
        .unwrap_or(default)
}

fn decode_fusion_strategy(val: &Value) -> Result<FusionStrategy, DynamoError> {
    if let Some(s) = val.as_str() {
        return match s.to_ascii_uppercase().as_str() {
            "RRF" => Ok(FusionStrategy::Rrf { k: 60 }),
            _ => Err(DynamoError::validation(format!(
                "unsupported FusionStrategy '{s}'"
            ))),
        };
    }
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("Fusion must be an object or string"))?;
    if let Some(inner) = obj.get("Rrf").or_else(|| obj.get("rrf")) {
        let k = inner
            .as_object()
            .and_then(|m| m.get("k").or_else(|| m.get("K")))
            .and_then(Value::as_u64)
            .unwrap_or(60);
        let k_u32 = u32::try_from(k).map_err(|_| DynamoError::validation("RRF k exceeds u32"))?;
        return Ok(FusionStrategy::Rrf { k: k_u32 });
    }
    if let Some(inner) = obj
        .get("WeightedLinear")
        .or_else(|| obj.get("weighted_linear"))
        .and_then(Value::as_object)
    {
        return parse_weighted_linear(inner);
    }
    if let Some(kind) = get_str(obj, &["type", "Type", "strategy", "Strategy"]) {
        return match kind.to_ascii_uppercase().as_str() {
            "RRF" => {
                let k = obj
                    .get("k")
                    .or_else(|| obj.get("K"))
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let k_u32 =
                    u32::try_from(k).map_err(|_| DynamoError::validation("RRF k exceeds u32"))?;
                Ok(FusionStrategy::Rrf { k: k_u32 })
            }
            "WEIGHTED_LINEAR" | "WEIGHTEDLINEAR" => parse_weighted_linear(obj),
            other => Err(DynamoError::validation(format!(
                "unsupported FusionStrategy '{other}'"
            ))),
        };
    }
    Err(DynamoError::validation("invalid Fusion specification"))
}

fn parse_weighted_linear(obj: &Map<String, Value>) -> Result<FusionStrategy, DynamoError> {
    let dense_weight = obj
        .get("dense_weight")
        .or_else(|| obj.get("DenseWeight"))
        .and_then(Value::as_f64)
        .ok_or_else(|| DynamoError::validation("WeightedLinear requires dense_weight"))?
        as f32;
    let sparse_weight = obj
        .get("sparse_weight")
        .or_else(|| obj.get("SparseWeight"))
        .and_then(Value::as_f64)
        .ok_or_else(|| DynamoError::validation("WeightedLinear requires sparse_weight"))?
        as f32;
    Ok(FusionStrategy::WeightedLinear {
        dense_weight,
        sparse_weight,
    })
}

// The engine test consumes these same typed requests, across the gateway/storage boundary.
#[test]
fn website_rag_query_requests() {
    let guide = include_str!("../../../../../website/content/docs/tables-vector-rag.mdx");
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../website/tests/rag-guide.json")).unwrap();
    let mut expected: HybridQueryReq = serde_json::from_value(fixture["query"].clone()).unwrap();
    let mut bodies = guide
        .split("-d '")
        .skip(1)
        .map(|part| serde_json::from_str::<Value>(part.split_once('\'').unwrap().0).unwrap());
    let (spec, _) = crate::table::dynamo::decode_create_table(
        &bodies.next().unwrap(),
        1_700_000_000_000,
        contracts::table::TableOwnership::user("root"),
    )
    .unwrap();
    let schema = spec.into_schema(expected.table_id);
    let mut body = bodies.next().unwrap();
    assert_eq!(body["TableName"], schema.name);
    assert_eq!(
        decode_hybrid_query_req(&body, &schema).unwrap(),
        (expected.clone(), None)
    );

    let text = body.as_object_mut().unwrap();
    text.remove("DenseIndex").unwrap();
    text.remove("DenseVector").unwrap();
    expected.dense_index = None;
    expected.dense_vector = None;
    assert_eq!(
        decode_hybrid_query_req(&body, &schema).unwrap(),
        (expected, None)
    );
}
