//! Filter, fusion, and search request builders for Console Hybrid and Multi-Vector queries.

use contracts::table::{
    FusionStrategy, HybridQueryReq, HybridQueryResp, MAX_PAYLOAD_PREDICATE_DEPTH,
    MultiVectorQueryReq, MultiVectorQueryResp, PayloadPredicate, PayloadValue, TableId,
};
use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value};

/// Console HTTP hybrid search request backed directly by [`HybridQueryReq`],
/// accepting flexible Dashboard Web `fusion` / `payload_filter` JSON shapes.
#[derive(Clone, Debug, PartialEq)]
pub struct HybridSearchReq(pub HybridQueryReq);

impl<'de> Deserialize<'de> for HybridSearchReq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut obj = Map::<String, Value>::deserialize(deserializer)?;
        let raw_fusion = obj.remove("fusion");
        let raw_filter = obj.remove("payload_filter");
        obj.entry("explain").or_insert(Value::Bool(true));
        let mut req: HybridQueryReq =
            serde_json::from_value(Value::Object(obj)).map_err(de::Error::custom)?;
        req.dense_index = req.dense_index.filter(|s| !s.trim().is_empty());
        req.sparse_index = req.sparse_index.filter(|s| !s.trim().is_empty());
        req.text_query = req.text_query.filter(|s| !s.trim().is_empty());
        req.fusion = match raw_fusion {
            Some(v) if !v.is_null() => parse_fusion_value(&v).map_err(de::Error::custom)?,
            _ => FusionStrategy::Rrf { k: 60 },
        };
        req.payload_filter =
            parse_optional_filter(raw_filter.as_ref()).map_err(de::Error::custom)?;
        Ok(Self(req))
    }
}

/// Console HTTP multi-vector search request backed directly by [`MultiVectorQueryReq`],
/// accepting flexible Dashboard Web `payload_filter` JSON shapes.
#[derive(Clone, Debug, PartialEq)]
pub struct MultiVecSearchReq(pub MultiVectorQueryReq);

impl<'de> Deserialize<'de> for MultiVecSearchReq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut obj = Map::<String, Value>::deserialize(deserializer)?;
        let raw_filter = obj.remove("payload_filter");
        obj.entry("explain").or_insert(Value::Bool(true));
        let mut req: MultiVectorQueryReq =
            serde_json::from_value(Value::Object(obj)).map_err(de::Error::custom)?;
        req.payload_filter =
            parse_optional_filter(raw_filter.as_ref()).map_err(de::Error::custom)?;
        Ok(Self(req))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct HybridSearchResp {
    pub table: String,
    pub table_id: u64,
    #[serde(flatten)]
    pub result: HybridQueryResp,
}

#[derive(Clone, Debug, Serialize)]
pub struct MultiVecSearchResp {
    pub table: String,
    pub table_id: u64,
    #[serde(flatten)]
    pub result: MultiVectorQueryResp,
}

pub(super) fn build_multivec_query_req(
    table_id: TableId,
    mut input: MultiVecSearchReq,
) -> Result<MultiVectorQueryReq> {
    input.0.table_id = table_id;
    Ok(input.0)
}

fn parse_optional_filter(val: Option<&Value>) -> Result<Option<PayloadPredicate>> {
    match val {
        Some(v) if !v.is_null() => Ok(Some(parse_payload_predicate(v, 0)?)),
        _ => Ok(None),
    }
}

pub fn parse_fusion_value(val: &Value) -> Result<FusionStrategy> {
    if let Ok(native) = FusionStrategy::deserialize(val) {
        native.validate()?;
        return Ok(native);
    }
    if let Some(s) = val.as_str() {
        return match s.to_ascii_lowercase().as_str() {
            "rrf" => Ok(FusionStrategy::Rrf { k: 60 }),
            _ => Err(Error::InvalidArgument("unsupported fusion strategy".into())),
        };
    }
    let obj = val.as_object().ok_or(Error::InvalidArgument(
        "fusion must be an object or string".into(),
    ))?;
    if let Some(inner) = obj
        .get("rrf")
        .or_else(|| obj.get("Rrf"))
        .and_then(Value::as_object)
    {
        return parse_rrf_k(inner);
    }
    if let Some(inner) = obj
        .get("weighted_linear")
        .or_else(|| obj.get("WeightedLinear"))
        .and_then(Value::as_object)
    {
        return parse_linear_fields(inner);
    }
    if let Some(kind) = obj
        .get("type")
        .or_else(|| obj.get("strategy"))
        .and_then(Value::as_str)
    {
        return match kind.to_ascii_lowercase().as_str() {
            "rrf" => parse_rrf_k(obj),
            "weighted_linear" | "weightedlinear" | "linear" => parse_linear_fields(obj),
            _ => Err(Error::InvalidArgument("unsupported fusion strategy".into())),
        };
    }
    Err(Error::InvalidArgument(
        "invalid fusion specification".into(),
    ))
}

fn parse_rrf_k(obj: &Map<String, Value>) -> Result<FusionStrategy> {
    let k = obj.get("k").and_then(Value::as_u64).unwrap_or(60);
    let k_u32 = u32::try_from(k).map_err(|_| Error::InvalidArgument("RRF k exceeds u32".into()))?;
    Ok(FusionStrategy::Rrf { k: k_u32 })
}

fn parse_linear_fields(obj: &Map<String, Value>) -> Result<FusionStrategy> {
    let dense_weight =
        obj.get("dense_weight")
            .and_then(Value::as_f64)
            .ok_or(Error::InvalidArgument(
                "weighted_linear requires dense_weight".into(),
            ))? as f32;
    let sparse_weight =
        obj.get("sparse_weight")
            .and_then(Value::as_f64)
            .ok_or(Error::InvalidArgument(
                "weighted_linear requires sparse_weight".into(),
            ))? as f32;
    let strategy = FusionStrategy::WeightedLinear {
        dense_weight,
        sparse_weight,
    };
    strategy.validate()?;
    Ok(strategy)
}

pub fn parse_payload_predicate(val: &Value, depth: usize) -> Result<PayloadPredicate> {
    if depth >= MAX_PAYLOAD_PREDICATE_DEPTH {
        return Err(Error::InvalidArgument(
            "payload predicate exceeds max nesting depth of 16".into(),
        ));
    }
    if depth == 0
        && let Ok(native) = PayloadPredicate::deserialize(val)
    {
        native.validate()?;
        return Ok(native);
    }
    let obj = val.as_object().ok_or(Error::InvalidArgument(
        "payload_filter must be an object".into(),
    ))?;
    if obj.len() != 1 {
        return Err(Error::InvalidArgument(
            "payload_filter must contain exactly one operator tag".into(),
        ));
    }
    let Some((tag, inner)) = obj.iter().next() else {
        return Err(Error::InvalidArgument(
            "payload_filter must not be empty".into(),
        ));
    };
    match tag.to_ascii_lowercase().as_str() {
        "eq" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let v = m
                .get("value")
                .ok_or(Error::InvalidArgument("payload Eq requires value".into()))?;
            Ok(PayloadPredicate::Eq {
                attribute,
                value: parse_payload_value(v)?,
            })
        }
        "in" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let arr = m
                .get("values")
                .and_then(Value::as_array)
                .ok_or(Error::InvalidArgument(
                    "payload In requires values array".into(),
                ))?;
            let values = arr
                .iter()
                .map(parse_payload_value)
                .collect::<Result<Vec<_>>>()?;
            Ok(PayloadPredicate::In { attribute, values })
        }
        "range" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            Ok(PayloadPredicate::Range {
                attribute,
                min: opt_f64(m, "min")?,
                max: opt_f64(m, "max")?,
            })
        }
        "booleq" | "bool_eq" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let value = m
                .get("value")
                .and_then(Value::as_bool)
                .ok_or(Error::InvalidArgument(
                    "payload BoolEq requires boolean".into(),
                ))?;
            Ok(PayloadPredicate::BoolEq { attribute, value })
        }
        "tagcontainsany" | "tag_contains_any" => {
            let m = as_obj(inner)?;
            let attribute = req_str(m, "attribute")?.to_owned();
            let arr = m
                .get("tags")
                .and_then(Value::as_array)
                .ok_or(Error::InvalidArgument(
                    "payload TagContainsAny requires tags array".into(),
                ))?;
            let tags = arr
                .iter()
                .map(|t| {
                    t.as_str().map(str::to_owned).ok_or(Error::InvalidArgument(
                        "payload tags must be strings".into(),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(PayloadPredicate::TagContainsAny { attribute, tags })
        }
        "and" => Ok(PayloadPredicate::And(parse_predicate_list(
            inner,
            depth,
            "payload And must be an array",
        )?)),
        "or" => Ok(PayloadPredicate::Or(parse_predicate_list(
            inner,
            depth,
            "payload Or must be an array",
        )?)),
        _ => Err(Error::InvalidArgument(
            "unsupported payload_filter operator".into(),
        )),
    }
}

fn parse_predicate_list(
    inner: &Value,
    depth: usize,
    err_msg: &'static str,
) -> Result<Vec<PayloadPredicate>> {
    let arr = inner
        .as_array()
        .ok_or(Error::InvalidArgument(err_msg.into()))?;
    arr.iter()
        .map(|p| parse_payload_predicate(p, depth + 1))
        .collect()
}

fn as_obj(val: &Value) -> Result<&Map<String, Value>> {
    val.as_object().ok_or(Error::InvalidArgument(
        "payload operator body must be object".into(),
    ))
}

fn req_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidArgument(
            "payload operator missing attribute".into(),
        ))
}

fn opt_f64(obj: &Map<String, Value>, key: &str) -> Result<Option<f64>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or(Error::InvalidArgument(
            "payload range bound must be number".into(),
        )),
    }
}

fn parse_payload_value(val: &Value) -> Result<PayloadValue> {
    if let Some(s) = val.as_str() {
        return Ok(PayloadValue::Keyword(s.to_owned()));
    }
    if let Some(b) = val.as_bool() {
        return Ok(PayloadValue::Bool(b));
    }
    if let Some(i) = val.as_i64() {
        return Ok(PayloadValue::Int(i));
    }
    if let Some(f) = val.as_f64() {
        return Ok(PayloadValue::Float(f));
    }
    PayloadValue::deserialize(val)
        .map_err(|_| Error::InvalidArgument("unsupported payload value".into()))
}
