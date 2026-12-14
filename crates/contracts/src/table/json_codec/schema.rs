//! DynamoDB JSON 1.0 schema codec (`CreateTable`) and shared enum parsers.

use super::schema_ext::{decode_multi_vector_index, decode_payload_index, decode_sparse_index};
use crate::table::{
    AttributeType, DistanceMetric, GlobalSecondaryIndex, KeyAttribute, KeySchema,
    LocalSecondaryIndex, PayloadFieldType, Projection, ProvisionedThroughput, QuantizationKind,
    SparseMetric, SparseTokenizerMode, StreamSpecification, StreamViewType, TableName,
    TableOwnership, TableSpec, TtlSpec, VectorIndexSpec,
};
use model::{Error, Result};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Parse a key attribute type string (`"S"`/`"STRING"`, `"N"`/`"NUMBER"`, `"B"`/`"BINARY"`).
pub fn parse_attr_type(kind: &str) -> Result<AttributeType> {
    match kind.trim().to_ascii_uppercase().as_str() {
        "S" | "STRING" => Ok(AttributeType::String),
        "N" | "NUMBER" => Ok(AttributeType::Number),
        "B" | "BINARY" => Ok(AttributeType::Binary),
        other => Err(Error::InvalidArgument(
            format!("unsupported key AttributeType '{other}'").into(),
        )),
    }
}

/// Parse a sparse index metric tag (`"BM25"`, `"DOT_PRODUCT"`, `"DOT"`, `"SPLADE"`).
pub fn parse_sparse_metric_tag(raw: &str) -> Result<SparseMetric> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "BM25" => Ok(SparseMetric::Bm25 {
            k1_millis: 1200,
            b_millis: 750,
        }),
        "DOT_PRODUCT" | "DOTPRODUCT" | "DOT" | "SPLADE" => Ok(SparseMetric::DotProduct),
        other => Err(Error::InvalidArgument(
            format!("unsupported SparseMetric '{other}'").into(),
        )),
    }
}

/// Parse a sparse tokenizer mode (`"UNICODE_WORD_CJK_2GRAM"`, `"STANDARD"`, `"PRE_TOKENIZED_SPARSE"`, `"WHITESPACE"`).
pub fn parse_sparse_tokenizer(raw: &str) -> Result<SparseTokenizerMode> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "UNICODE_WORD_CJK_2GRAM" | "UNICODEWORDCJK2GRAM" | "CJK_2GRAM" | "TEXT" | "STANDARD" => {
            Ok(SparseTokenizerMode::UnicodeWordCjk2Gram)
        }
        "PRE_TOKENIZED_SPARSE"
        | "PRETOKENIZEDSPARSE"
        | "PRE_TOKENIZED"
        | "SPARSE"
        | "WHITESPACE" => Ok(SparseTokenizerMode::PreTokenizedSparse),
        other => Err(Error::InvalidArgument(
            format!("unsupported SparseTokenizerMode '{other}'").into(),
        )),
    }
}

/// Parse a payload index field type (`"KEYWORD"`, `"NUMERIC"`/`"NUMBER"`/`"INTEGER"`/`"FLOAT"`, `"BOOL"`/`"BOOLEAN"`, `"TAG_SET"`/`"TAGS"`).
pub fn parse_payload_field_type(raw: &str) -> Result<PayloadFieldType> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "KEYWORD" => Ok(PayloadFieldType::Keyword),
        "NUMERIC" | "NUMBER" | "INTEGER" | "FLOAT" => Ok(PayloadFieldType::Numeric),
        "BOOL" | "BOOLEAN" => Ok(PayloadFieldType::Bool),
        "TAG_SET" | "TAGSET" | "TAGS" => Ok(PayloadFieldType::TagSet),
        other => Err(Error::InvalidArgument(
            format!("unsupported PayloadFieldType '{other}'").into(),
        )),
    }
}

/// Parse a multi-vector distance metric (`"MAXSIM_COSINE"`/`"COSINE"`, `"MAXSIM_DOT"`/`"DOT"`, or standard [`DistanceMetric`]).
pub fn parse_multi_vector_metric(raw: &str) -> Result<DistanceMetric> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "MAXSIM_COSINE" | "COSINE" => Ok(DistanceMetric::Cosine),
        "MAXSIM_DOT" | "DOT" => Ok(DistanceMetric::Dot),
        _ => raw.parse::<DistanceMetric>(),
    }
}

/// Parse DynamoDB JSON 1.0 `CreateTable` payload into an id-less `(TableSpec, initial_partitions)`.
///
/// The table catalog assigns the [`TableId`](crate::table::TableId); a caller-supplied `TableId`
/// is rejected (#889).
/// Decode the closed AWS StreamSpecification shape.
pub fn decode_stream_specification(value: &Value, now_ms: u64) -> Result<StreamSpecification> {
    let object = value
        .as_object()
        .ok_or_else(|| Error::InvalidArgument("StreamSpecification must be an object".into()))?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "StreamEnabled" | "StreamViewType"))
    {
        return Err(Error::InvalidArgument(
            "unsupported StreamSpecification field".into(),
        ));
    }
    let enabled = object
        .get("StreamEnabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::InvalidArgument("StreamEnabled must be a boolean".into()))?;
    let view_type: Option<StreamViewType> = object
        .get("StreamViewType")
        .map(|view| {
            serde_json::from_value(view.clone())
                .map_err(|_| Error::InvalidArgument("invalid StreamViewType".into()))
        })
        .transpose()?;
    let stream = StreamSpecification {
        enabled,
        view_type,
        label_ms: if enabled { now_ms.max(1) } else { 0 },
    };
    stream.validate()?;
    Ok(stream)
}

pub fn decode_create_table(val: &Value, now_ms: u64) -> Result<(TableSpec, usize)> {
    let obj = val.as_object().ok_or_else(|| {
        Error::InvalidArgument("CreateTable request must be a JSON object".into())
    })?;
    let table_name = obj
        .get("TableName")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("CreateTable requires TableName".into()))?;
    TableName::validate_str(table_name)?;

    if obj.contains_key("TableId") {
        return Err(Error::InvalidArgument(
            "CreateTable does not accept TableId: the table catalog assigns it".into(),
        ));
    }
    let spec = decode_definition(
        obj,
        table_name,
        now_ms,
        super::super::allocate_table_incarnation(),
        decode_ttl(obj.get("TimeToLiveSpecification"))?,
    )?;
    let initial_partitions = obj
        .get("InitialPartitions")
        .and_then(Value::as_u64)
        .unwrap_or(1) as usize;
    Ok((spec, initial_partitions))
}

/// Decode spec-owned fields without allocating a new incarnation on a read.
pub fn decode_table_description(val: &Value) -> Result<TableSpec> {
    let invalid = || Error::InvalidArgument("incomplete TableDescription".into());
    let obj = val.as_object().ok_or_else(invalid)?;
    let name = val["TableName"].as_str().ok_or_else(invalid)?;
    if !obj.contains_key("StreamSpecification") {
        return Err(invalid());
    }
    let ttl = obj
        .get("TimeToLiveDescription")
        .map(|t| -> Result<_> {
            Ok(TtlSpec {
                attr_name: t["AttributeName"].as_str().ok_or_else(invalid)?.to_owned(),
                enabled: match t["TimeToLiveStatus"].as_str() {
                    Some("ENABLED") => true,
                    Some("DISABLED") => false,
                    _ => return Err(invalid()),
                },
            })
        })
        .transpose()?;
    decode_definition(obj, name, 0, 0, ttl)
}

fn decode_definition(
    obj: &Map<String, Value>,
    table_name: &str,
    now_ms: u64,
    incarnation: u64,
    ttl: Option<TtlSpec>,
) -> Result<TableSpec> {
    let attr_defs = decode_attr_definitions(obj.get("AttributeDefinitions"))?;
    let key_schema = decode_key_schema(
        obj.get("KeySchema")
            .ok_or_else(|| Error::InvalidArgument("CreateTable requires KeySchema".into()))?,
        &attr_defs,
    )?;

    let lsis = decode_lsis(obj.get("LocalSecondaryIndexes"), &attr_defs)?;
    let gsis = decode_gsis(obj.get("GlobalSecondaryIndexes"), &attr_defs)?;
    let vector_indexes = decode_index_array(
        obj.get("VectorIndexes"),
        "VectorIndexes",
        decode_vector_index,
    )?;
    let sparse_indexes = decode_index_array(
        obj.get("SparseIndexes"),
        "SparseIndexes",
        decode_sparse_index,
    )?;
    let payload_indexes = decode_index_array(
        obj.get("PayloadIndexes"),
        "PayloadIndexes",
        decode_payload_index,
    )?;
    let multi_vector_indexes = decode_index_array(
        obj.get("MultiVectorIndexes"),
        "MultiVectorIndexes",
        decode_multi_vector_index,
    )?;
    let throughput = decode_throughput(obj.get("ProvisionedThroughput"))?;
    let spec = TableSpec {
        name: table_name.to_owned(),
        ownership: TableOwnership::default(),
        key_schema,
        lsis,
        gsis,
        vector_indexes,
        sparse_indexes,
        payload_indexes,
        multi_vector_indexes,
        ttl,
        throughput,
        created_at_ms: now_ms,
        incarnation,
        stream_specification: obj
            .get("StreamSpecification")
            .map(|v| decode_stream_specification(v, now_ms))
            .transpose()?,
    };
    spec.validate()?;
    Ok(spec)
}

fn decode_lsis(
    raw: Option<&Value>,
    attr_defs: &BTreeMap<String, AttributeType>,
) -> Result<Vec<LocalSecondaryIndex>> {
    let Some(raw_lsis) = raw else {
        return Ok(Vec::new());
    };
    let arr = raw_lsis
        .as_array()
        .ok_or_else(|| Error::InvalidArgument("LocalSecondaryIndexes must be an array".into()))?;
    let mut lsis = Vec::with_capacity(arr.len());
    for entry in arr {
        let e = entry
            .as_object()
            .ok_or_else(|| Error::InvalidArgument("LSI entry must be an object".into()))?;
        let name = e
            .get("IndexName")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::InvalidArgument("LSI requires IndexName".into()))?;
        let lsi_ks = decode_key_schema(
            e.get("KeySchema")
                .ok_or_else(|| Error::InvalidArgument("LSI requires KeySchema".into()))?,
            attr_defs,
        )?;
        let sort_key = lsi_ks.sort_key.ok_or_else(|| {
            Error::InvalidArgument("LSI KeySchema requires RANGE sort key".into())
        })?;
        lsis.push(LocalSecondaryIndex {
            name: name.to_owned(),
            sort_key,
            projection: decode_projection(e.get("Projection"))?,
        });
    }
    Ok(lsis)
}

fn decode_gsis(
    raw: Option<&Value>,
    attr_defs: &BTreeMap<String, AttributeType>,
) -> Result<Vec<GlobalSecondaryIndex>> {
    let Some(raw_gsis) = raw else {
        return Ok(Vec::new());
    };
    let arr = raw_gsis
        .as_array()
        .ok_or_else(|| Error::InvalidArgument("GlobalSecondaryIndexes must be an array".into()))?;
    let mut gsis = Vec::with_capacity(arr.len());
    for entry in arr {
        let e = entry
            .as_object()
            .ok_or_else(|| Error::InvalidArgument("GSI entry must be an object".into()))?;
        let name = e
            .get("IndexName")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::InvalidArgument("GSI requires IndexName".into()))?;
        let ks = decode_key_schema(
            e.get("KeySchema")
                .ok_or_else(|| Error::InvalidArgument("GSI requires KeySchema".into()))?,
            attr_defs,
        )?;
        gsis.push(GlobalSecondaryIndex {
            name: name.to_owned(),
            key_schema: ks,
            projection: decode_projection(e.get("Projection"))?,
        });
    }
    Ok(gsis)
}

fn decode_ttl(raw: Option<&Value>) -> Result<Option<TtlSpec>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let t = raw.as_object().ok_or_else(|| {
        Error::InvalidArgument("TimeToLiveSpecification must be an object".into())
    })?;
    let attr_name = t
        .get("AttributeName")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("TTL requires AttributeName".into()))?;
    let enabled = t.get("Enabled").and_then(Value::as_bool).unwrap_or(true);
    Ok(Some(TtlSpec {
        attr_name: attr_name.to_owned(),
        enabled,
    }))
}

fn decode_throughput(raw: Option<&Value>) -> Result<ProvisionedThroughput> {
    let Some(raw) = raw else {
        return Ok(ProvisionedThroughput::default());
    };
    let p = raw
        .as_object()
        .ok_or_else(|| Error::InvalidArgument("ProvisionedThroughput must be an object".into()))?;
    Ok(ProvisionedThroughput {
        read_capacity_units: p
            .get("ReadCapacityUnits")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        write_capacity_units: p
            .get("WriteCapacityUnits")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    })
}

fn decode_attr_definitions(val: Option<&Value>) -> Result<BTreeMap<String, AttributeType>> {
    let mut defs = BTreeMap::new();
    let Some(raw) = val else {
        return Ok(defs);
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| Error::InvalidArgument("AttributeDefinitions must be an array".into()))?;
    for entry in arr {
        let obj = entry.as_object().ok_or_else(|| {
            Error::InvalidArgument("AttributeDefinition must be an object".into())
        })?;
        let name = obj
            .get("AttributeName")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidArgument("AttributeDefinition requires AttributeName".into())
            })?;
        let kind_str = obj
            .get("AttributeType")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidArgument("AttributeDefinition requires AttributeType".into())
            })?;
        let kind = match kind_str {
            "S" => AttributeType::String,
            "N" => AttributeType::Number,
            "B" => AttributeType::Binary,
            other => {
                return Err(Error::InvalidArgument(
                    format!("unsupported key AttributeType '{other}'").into(),
                ));
            }
        };
        defs.insert(name.to_owned(), kind);
    }
    Ok(defs)
}

fn decode_key_schema(val: &Value, defs: &BTreeMap<String, AttributeType>) -> Result<KeySchema> {
    let arr = val
        .as_array()
        .ok_or_else(|| Error::InvalidArgument("KeySchema must be an array".into()))?;
    let mut hash_attr = None;
    let mut range_attr = None;
    for entry in arr {
        let obj = entry
            .as_object()
            .ok_or_else(|| Error::InvalidArgument("KeySchemaElement must be an object".into()))?;
        let name = obj
            .get("AttributeName")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidArgument("KeySchemaElement requires AttributeName".into())
            })?;
        let key_type = obj
            .get("KeyType")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::InvalidArgument("KeySchemaElement requires KeyType".into()))?;
        let kind = defs.get(name).copied().unwrap_or(AttributeType::String);
        let attr = KeyAttribute {
            name: name.to_owned(),
            kind,
        };
        match key_type {
            "HASH" => hash_attr = Some(attr),
            "RANGE" => range_attr = Some(attr),
            other => {
                return Err(Error::InvalidArgument(
                    format!("unsupported KeyType '{other}'").into(),
                ));
            }
        }
    }
    let partition_key =
        hash_attr.ok_or_else(|| Error::InvalidArgument("KeySchema requires a HASH key".into()))?;
    Ok(KeySchema {
        partition_key,
        sort_key: range_attr,
    })
}

fn decode_projection(val: Option<&Value>) -> Result<Projection> {
    let Some(raw) = val else {
        return Ok(Projection::All);
    };
    let obj = raw
        .as_object()
        .ok_or_else(|| Error::InvalidArgument("Projection must be an object".into()))?;
    match obj
        .get("ProjectionType")
        .and_then(Value::as_str)
        .unwrap_or("ALL")
    {
        "ALL" => Ok(Projection::All),
        "KEYS_ONLY" => Ok(Projection::KeysOnly),
        "INCLUDE" => {
            let attrs = obj
                .get("NonKeyAttributes")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    Error::InvalidArgument("INCLUDE projection requires NonKeyAttributes".into())
                })?
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_owned).ok_or_else(|| {
                        Error::InvalidArgument("NonKeyAttributes must be strings".into())
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Projection::Include(attrs))
        }
        other => Err(Error::InvalidArgument(
            format!("unsupported ProjectionType '{other}'").into(),
        )),
    }
}

fn decode_index_array<T>(
    raw: Option<&Value>,
    field: &str,
    decode: fn(&Value) -> Result<T>,
) -> Result<Vec<T>> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| Error::InvalidArgument(format!("{field} must be an array").into()))?;
    arr.iter().map(decode).collect()
}

pub(super) fn first_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
}

fn decode_vector_index(val: &Value) -> Result<VectorIndexSpec> {
    let obj = val
        .as_object()
        .ok_or_else(|| Error::InvalidArgument("VectorIndex must be an object".into()))?;
    let name = obj
        .get("IndexName")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("VectorIndex requires IndexName".into()))?;
    let vector_attr = obj
        .get("VectorAttribute")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("VectorIndex requires VectorAttribute".into()))?;
    let dim_u64 = obj
        .get("Dimension")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::InvalidArgument("VectorIndex requires Dimension".into()))?;
    let dimension = u16::try_from(dim_u64)
        .map_err(|_| Error::InvalidArgument("VectorIndex Dimension exceeds u16".into()))?;
    let metric = obj
        .get("DistanceMetric")
        .and_then(Value::as_str)
        .map(str::parse::<DistanceMetric>)
        .transpose()?
        .unwrap_or(DistanceMetric::Cosine);
    let quantization = obj
        .get("Quantization")
        .and_then(Value::as_str)
        .map(str::parse::<QuantizationKind>)
        .transpose()?
        .unwrap_or(QuantizationKind::Float32);
    let nlist_u64 = obj.get("Nlist").and_then(Value::as_u64).unwrap_or(16);
    let nlist = u16::try_from(nlist_u64)
        .map_err(|_| Error::InvalidArgument("VectorIndex Nlist exceeds u16".into()))?;
    Ok(VectorIndexSpec {
        name: name.to_owned(),
        vector_attr: vector_attr.to_owned(),
        dimension,
        metric,
        quantization,
        nlist,
    })
}
