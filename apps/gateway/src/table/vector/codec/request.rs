//! JSON request decoders for Dense, Hybrid, and Multi-Vector search.

use super::decode_payload_predicate;
use crate::table::{
    dynamo::{
        decode_attr_names, decode_attr_value, decode_attr_values, decode_f32_vector,
        decode_multi_vector, decode_sparse_vector,
    },
    error::DynamoError,
    mapper::{opt_bool, opt_str, opt_uint},
};
use contracts::table::{
    AttributeType, AttributeValue, FilterExpr, FusionStrategy, HybridQueryReq, KeyScalar,
    MultiVectorQueryReq, PayloadPredicate, TableSchema, VectorQueryReq,
};
use serde_json::{Map, Value};

pub(in crate::table::vector) fn embedding_input(
    mode: crate::table::vector::SearchMode,
    body: &Value,
) -> Result<Option<(String, String)>, DynamoError> {
    use crate::table::vector::SearchMode::*;
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("expected search object"))?;
    let Some(text) = opt_str(obj, &["TextQuery", "text_query"])? else {
        return Ok(None);
    };
    let present = |a, b| obj.contains_key(a) || obj.contains_key(b);
    let index = match mode {
        Hybrid => {
            let supplied = |a, b| {
                obj.get(a)
                    .or_else(|| obj.get(b))
                    .is_some_and(|v| !v.is_null())
            };
            let dense = opt_str(obj, &["DenseIndex", "dense_index"])?;
            if supplied("DenseVector", "dense_vector") || dense.is_none() {
                return Ok(None);
            }
            if supplied("SparseVector", "sparse_vector") {
                return Err(DynamoError::validation(
                    "cannot combine sparse vector and lexical text",
                ));
            }
            dense
        }
        Dense | MultiVec => {
            let vector = if matches!(mode, Dense) {
                present("Vector", "vector")
            } else {
                present("QueryVectors", "query_vectors")
            };
            if vector {
                return Err(DynamoError::validation(
                    "supply exactly one of numeric input or TextQuery",
                ));
            }
            opt_str(obj, &["IndexName", "index_name"])?
        }
    };
    contracts::table::validate_query_text(&text)
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(Some((
        index.ok_or_else(|| DynamoError::validation("TextQuery requires an index"))?,
        text,
    )))
}

fn validate_dense_index(
    schema: &TableSchema,
    name: &str,
    vector: &[f32],
) -> Result<(), DynamoError> {
    if !schema
        .vector_indexes
        .iter()
        .any(|i| i.name == name && usize::from(i.dimension) == vector.len())
    {
        return Err(DynamoError::validation(
            "missing dense index or dimension mismatch",
        ));
    }
    Ok(())
}

pub(in crate::table::vector) fn decode_vector_query_req(
    body: &Value,
    schema: &TableSchema,
    generated: Option<&[f32]>,
) -> Result<VectorQueryReq, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("vector query body must be a JSON object"))?;
    let index_name = opt_str(obj, &["IndexName", "index_name"])?
        .ok_or_else(|| DynamoError::validation("vector query requires IndexName / index_name"))?;
    let vector = match generated {
        Some(v) => v.to_vec(),
        None => decode_f32_vector(
            obj.get("Vector")
                .or_else(|| obj.get("vector"))
                .ok_or_else(|| DynamoError::validation("missing Vector"))?,
        )?,
    };
    validate_dense_index(schema, &index_name, &vector)?;
    let partition_key = decode_opt_pk_hint(obj, schema)?;
    let names = decode_attr_names(
        obj.get("ExpressionAttributeNames")
            .or_else(|| obj.get("expr_attr_names")),
    )?;
    let values = decode_attr_values(
        obj.get("ExpressionAttributeValues")
            .or_else(|| obj.get("expr_attr_values")),
    )?;
    let filter = opt_str(obj, &["FilterExpression", "filter"])?.map(|expression| FilterExpr {
        expression,
        expr_attr_names: names,
        expr_attr_values: values,
    });

    let req = VectorQueryReq {
        table_id: schema.id,
        index_name,
        partition_key,
        vector,
        top_k: opt_uint(obj, &["TopK", "top_k"])?.unwrap_or(10),
        nprobe: opt_uint(obj, &["Nprobe", "nprobe"])?,
        oversample: opt_uint(obj, &["Oversample", "oversample"])?,
        filter,
        consistent_read: opt_bool(obj, &["ConsistentRead", "consistent_read"])?.unwrap_or(false),
        include_vector: opt_bool(obj, &["IncludeVector", "include_vector"])?.unwrap_or(false),
        include_item: opt_bool(obj, &["IncludeItem", "include_item"])?.unwrap_or(true),
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(req)
}

pub(in crate::table::vector) fn decode_hybrid_query_req(
    body: &Value,
    schema: &TableSchema,
    generated: Option<&[f32]>,
) -> Result<(HybridQueryReq, Option<AttributeValue>), DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("hybrid query body must be a JSON object"))?;
    let dense_index = opt_str(obj, &["DenseIndex", "dense_index"])?;
    let dense_vector = match obj.get("DenseVector").or_else(|| obj.get("dense_vector")) {
        Some(Value::Null) | None => generated.map(<[f32]>::to_vec),
        Some(v) => Some(decode_f32_vector(v)?),
    };
    let sparse_index = opt_str(obj, &["SparseIndex", "sparse_index"])?;
    let sparse_vector = match obj.get("SparseVector").or_else(|| obj.get("sparse_vector")) {
        Some(Value::Null) | None => None,
        Some(v) => Some(decode_sparse_vector(v)?),
    };
    let text_query = if generated.is_some() && sparse_index.is_none() {
        None
    } else {
        opt_str(obj, &["TextQuery", "text_query"])?
    };
    if let (Some(index), Some(vector)) = (&dense_index, &dense_vector) {
        validate_dense_index(schema, index, vector)?;
    }
    if generated.is_some()
        && sparse_index
            .as_ref()
            .is_some_and(|name| !schema.sparse_indexes.iter().any(|i| i.name == *name))
    {
        return Err(DynamoError::validation("missing sparse index"));
    }
    let fusion = match obj.get("Fusion").or_else(|| obj.get("fusion")) {
        Some(Value::Null) | None => FusionStrategy::Rrf { k: 60 },
        Some(v) => decode_fusion_strategy(v)?,
    };
    let payload_filter = decode_opt_payload_filter(obj)?;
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
        top_k: opt_uint(obj, &["TopK", "top_k"])?.unwrap_or(10),
        nprobe: opt_uint(obj, &["Nprobe", "nprobe"])?,
        ef_search: opt_uint(obj, &["EfSearch", "ef_search"])?,
        consistent_read: opt_bool(obj, &["ConsistentRead", "consistent_read"])?.unwrap_or(false),
        include_item: opt_bool(obj, &["IncludeItem", "include_item"])?.unwrap_or(true),
        explain: opt_bool(obj, &["Explain", "explain"])?.unwrap_or(false),
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok((req, pk_hint))
}

pub(in crate::table::vector) fn decode_multivec_query_req(
    body: &Value,
    schema: &TableSchema,
    generated: Option<&[f32]>,
) -> Result<(MultiVectorQueryReq, Option<AttributeValue>), DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("multi-vector query body must be a JSON object"))?;
    let index_name = opt_str(obj, &["IndexName", "index_name"])?
        .ok_or_else(|| DynamoError::validation("multi-vector query requires IndexName"))?;
    let query_vectors = match generated {
        Some(v) => vec![v.to_vec()],
        None => decode_multi_vector(
            obj.get("QueryVectors")
                .or_else(|| obj.get("query_vectors"))
                .ok_or_else(|| DynamoError::validation("missing QueryVectors"))?,
        )?,
    };
    if !schema.multi_vector_indexes.iter().any(|i| {
        i.name == index_name
            && query_vectors
                .iter()
                .all(|v| v.len() == usize::from(i.dimensions))
    }) {
        return Err(DynamoError::validation(
            "missing multi-vector index or dimension mismatch",
        ));
    }
    let payload_filter = decode_opt_payload_filter(obj)?;
    let pk_hint = decode_opt_pk_hint(obj, schema)?;

    let req = MultiVectorQueryReq {
        table_id: schema.id,
        index_name,
        query_vectors,
        payload_filter,
        top_k: opt_uint(obj, &["TopK", "top_k"])?.unwrap_or(10),
        consistent_read: opt_bool(obj, &["ConsistentRead", "consistent_read"])?.unwrap_or(false),
        include_item: opt_bool(obj, &["IncludeItem", "include_item"])?.unwrap_or(true),
        explain: opt_bool(obj, &["Explain", "explain"])?.unwrap_or(false),
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok((req, pk_hint))
}

fn decode_opt_payload_filter(
    obj: &Map<String, Value>,
) -> Result<Option<PayloadPredicate>, DynamoError> {
    match obj
        .get("PayloadFilter")
        .or_else(|| obj.get("payload_filter"))
    {
        Some(Value::Null) | None => Ok(None),
        Some(v) => Ok(Some(decode_payload_predicate(v, 0)?)),
    }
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

fn decode_partition_key_flex(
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
        let m = inner
            .as_object()
            .ok_or_else(|| DynamoError::validation("Rrf must be an object"))?;
        return Ok(FusionStrategy::Rrf {
            k: opt_uint(m, &["k", "K"])?.unwrap_or(60),
        });
    }
    if let Some(inner) = obj
        .get("WeightedLinear")
        .or_else(|| obj.get("weighted_linear"))
        .and_then(Value::as_object)
    {
        return parse_weighted_linear(inner);
    }
    if let Some(kind) = opt_str(obj, &["type", "Type", "strategy", "Strategy"])? {
        return match kind.to_ascii_uppercase().as_str() {
            "RRF" => Ok(FusionStrategy::Rrf {
                k: opt_uint(obj, &["k", "K"])?.unwrap_or(60),
            }),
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
        decode_hybrid_query_req(&body, &schema, None).unwrap(),
        (expected.clone(), None)
    );

    let text = body.as_object_mut().unwrap();
    text.remove("DenseIndex").unwrap();
    text.remove("DenseVector").unwrap();
    expected.dense_index = None;
    expected.dense_vector = None;
    assert_eq!(
        decode_hybrid_query_req(&body, &schema, None).unwrap(),
        (expected, None)
    );
}
