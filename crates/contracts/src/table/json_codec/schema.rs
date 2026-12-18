//! DynamoDB JSON 1.0 schema codec (`CreateTable`, `TableDescription`) and shared enum parsers.

use crate::table::{
    AttributeType, DistanceMetric, GlobalSecondaryIndex, KeyAttribute, KeySchema,
    LocalSecondaryIndex, MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec, Projection,
    ProvisionedThroughput, QuantizationKind, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
    StreamSpecification, StreamViewType, TableName, TableOwnership, TableSchema, TableSpec,
    TtlSpec, VectorIndexSpec,
};
use model::{Error, Result};
use serde_json::{Map, Value, json};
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

fn req_obj<'a>(val: &'a Value, ctx: &str) -> Result<&'a Map<String, Value>> {
    val.as_object()
        .ok_or_else(|| Error::InvalidArgument(format!("{ctx} must be an object").into()))
}

fn first_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
}

fn req_str<'a>(obj: &'a Map<String, Value>, keys: &[&str], ctx: &str) -> Result<&'a str> {
    first_str(obj, keys)
        .ok_or_else(|| Error::InvalidArgument(format!("{ctx} requires {}", keys[0]).into()))
}

fn first_u64(obj: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_u64))
}

fn u16_checked(val: u64, ctx: &str, field: &str) -> Result<u16> {
    u16::try_from(val)
        .map_err(|_| Error::InvalidArgument(format!("{ctx} {field} exceeds u16").into()))
}

fn opt_bool(obj: &Map<String, Value>, key: &str, field: &str, default: bool) -> Result<bool> {
    match obj.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| Error::InvalidArgument(format!("{field} must be a boolean").into())),
    }
}

fn opt_u64(obj: &Map<String, Value>, key: &str, field: &str, default: u64) -> Result<u64> {
    match obj.get(key) {
        None => Ok(default),
        Some(v) => v.as_u64().ok_or_else(|| {
            Error::InvalidArgument(format!("{field} must be an unsigned integer").into())
        }),
    }
}

/// Decode the closed AWS `StreamSpecification` shape.
pub fn decode_stream_specification(value: &Value, now_ms: u64) -> Result<StreamSpecification> {
    let object = req_obj(value, "StreamSpecification")?;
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

/// Parse DynamoDB JSON 1.0 `CreateTable` payload into an id-less `(TableSpec, initial_partitions)`
/// bound to an explicit verified `ownership`.
pub fn decode_create_table(
    val: &Value,
    now_ms: u64,
    ownership: TableOwnership,
) -> Result<(TableSpec, usize)> {
    let obj = req_obj(val, "CreateTable request")?;
    let table_name = req_str(obj, &["TableName"], "CreateTable")?;
    TableName::validate_str(table_name)?;
    if obj.contains_key("TableId") {
        return Err(Error::InvalidArgument(
            "CreateTable does not accept TableId: the table catalog assigns it".into(),
        ));
    }
    let ttl = obj
        .get("TimeToLiveSpecification")
        .map(|raw| {
            let t = req_obj(raw, "TimeToLiveSpecification")?;
            Ok::<_, Error>(TtlSpec {
                attr_name: req_str(t, &["AttributeName"], "TTL")?.to_owned(),
                enabled: opt_bool(t, "Enabled", "TimeToLiveSpecification.Enabled", true)?,
            })
        })
        .transpose()?;
    let spec = decode_definition(
        obj,
        table_name,
        ownership,
        now_ms,
        super::super::allocate_table_incarnation(),
        ttl,
    )?;
    let initial_partitions =
        usize::try_from(opt_u64(obj, "InitialPartitions", "InitialPartitions", 1)?)
            .map_err(|_| Error::InvalidArgument("InitialPartitions exceeds usize".into()))?;
    Ok((spec, initial_partitions))
}

/// Decode spec-owned fields without allocating a new incarnation on a read.
pub fn decode_table_description(val: &Value, ownership: TableOwnership) -> Result<TableSpec> {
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
    decode_definition(obj, name, ownership, 0, 0, ttl)
}

fn decode_definition(
    obj: &Map<String, Value>,
    table_name: &str,
    ownership: TableOwnership,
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
    let lsis = decode_array(
        obj.get("LocalSecondaryIndexes"),
        "LocalSecondaryIndexes",
        |v| {
            let (name, ks, projection) = decode_secondary_entry(v, "LSI", &attr_defs)?;
            let sort_key = ks.sort_key.ok_or_else(|| {
                Error::InvalidArgument("LSI KeySchema requires RANGE sort key".into())
            })?;
            Ok(LocalSecondaryIndex {
                name,
                sort_key,
                projection,
            })
        },
    )?;
    let gsis = decode_array(
        obj.get("GlobalSecondaryIndexes"),
        "GlobalSecondaryIndexes",
        |v| {
            let (name, key_schema, projection) = decode_secondary_entry(v, "GSI", &attr_defs)?;
            Ok(GlobalSecondaryIndex {
                name,
                key_schema,
                projection,
            })
        },
    )?;
    let throughput = match obj.get("ProvisionedThroughput") {
        None => ProvisionedThroughput::default(),
        Some(raw) => {
            let p = req_obj(raw, "ProvisionedThroughput")?;
            ProvisionedThroughput {
                read_capacity_units: opt_u64(
                    p,
                    "ReadCapacityUnits",
                    "ProvisionedThroughput.ReadCapacityUnits",
                    0,
                )?,
                write_capacity_units: opt_u64(
                    p,
                    "WriteCapacityUnits",
                    "ProvisionedThroughput.WriteCapacityUnits",
                    0,
                )?,
            }
        }
    };
    let spec = TableSpec {
        name: table_name.to_owned(),
        ownership,
        key_schema,
        lsis,
        gsis,
        vector_indexes: decode_array(
            obj.get("VectorIndexes"),
            "VectorIndexes",
            decode_vector_index,
        )?,
        sparse_indexes: decode_array(
            obj.get("SparseIndexes"),
            "SparseIndexes",
            decode_sparse_index,
        )?,
        payload_indexes: decode_array(
            obj.get("PayloadIndexes"),
            "PayloadIndexes",
            decode_payload_index,
        )?,
        multi_vector_indexes: decode_array(
            obj.get("MultiVectorIndexes"),
            "MultiVectorIndexes",
            decode_multi_vector_index,
        )?,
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

fn decode_array<T>(
    raw: Option<&Value>,
    field: &str,
    mut decode: impl FnMut(&Value) -> Result<T>,
) -> Result<Vec<T>> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| Error::InvalidArgument(format!("{field} must be an array").into()))?;
    arr.iter().map(&mut decode).collect()
}

fn decode_secondary_entry(
    entry: &Value,
    label: &str,
    attr_defs: &BTreeMap<String, AttributeType>,
) -> Result<(String, KeySchema, Projection)> {
    let e = req_obj(entry, &format!("{label} entry"))?;
    let name = req_str(e, &["IndexName"], label)?.to_owned();
    let ks = decode_key_schema(
        e.get("KeySchema")
            .ok_or_else(|| Error::InvalidArgument(format!("{label} requires KeySchema").into()))?,
        attr_defs,
    )?;
    Ok((name, ks, decode_projection(e.get("Projection"))?))
}

fn decode_attr_definitions(val: Option<&Value>) -> Result<BTreeMap<String, AttributeType>> {
    let mut defs = BTreeMap::new();
    for entry in decode_array(val, "AttributeDefinitions", |v| {
        let obj = req_obj(v, "AttributeDefinition")?;
        let name = req_str(obj, &["AttributeName"], "AttributeDefinition")?.to_owned();
        let kind = match req_str(obj, &["AttributeType"], "AttributeDefinition")? {
            "S" => AttributeType::String,
            "N" => AttributeType::Number,
            "B" => AttributeType::Binary,
            other => {
                return Err(Error::InvalidArgument(
                    format!("unsupported key AttributeType '{other}'").into(),
                ));
            }
        };
        Ok((name, kind))
    })? {
        defs.insert(entry.0, entry.1);
    }
    Ok(defs)
}

fn decode_key_schema(val: &Value, defs: &BTreeMap<String, AttributeType>) -> Result<KeySchema> {
    let arr = val
        .as_array()
        .ok_or_else(|| Error::InvalidArgument("KeySchema must be an array".into()))?;
    let (mut hash_attr, mut range_attr) = (None, None);
    for entry in arr {
        let obj = req_obj(entry, "KeySchemaElement")?;
        let name = req_str(obj, &["AttributeName"], "KeySchemaElement")?;
        let key_type = req_str(obj, &["KeyType"], "KeySchemaElement")?;
        let attr = KeyAttribute {
            name: name.to_owned(),
            kind: defs.get(name).copied().unwrap_or(AttributeType::String),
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
    let obj = req_obj(raw, "Projection")?;
    match first_str(obj, &["ProjectionType"]).unwrap_or("ALL") {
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

fn decode_vector_index(val: &Value) -> Result<VectorIndexSpec> {
    let obj = req_obj(val, "VectorIndex")?;
    let dim_u64 = first_u64(obj, &["Dimension"])
        .ok_or_else(|| Error::InvalidArgument("VectorIndex requires Dimension".into()))?;
    Ok(VectorIndexSpec {
        name: req_str(obj, &["IndexName"], "VectorIndex")?.to_owned(),
        vector_attr: req_str(obj, &["VectorAttribute"], "VectorIndex")?.to_owned(),
        dimension: u16_checked(dim_u64, "VectorIndex", "Dimension")?,
        metric: first_str(obj, &["DistanceMetric"])
            .map(str::parse::<DistanceMetric>)
            .transpose()?
            .unwrap_or(DistanceMetric::Cosine),
        quantization: first_str(obj, &["Quantization"])
            .map(str::parse::<QuantizationKind>)
            .transpose()?
            .unwrap_or(QuantizationKind::Float32),
        nlist: u16_checked(
            first_u64(obj, &["Nlist"]).unwrap_or(16),
            "VectorIndex",
            "Nlist",
        )?,
    })
}

fn decode_sparse_index(val: &Value) -> Result<SparseIndexSpec> {
    let obj = req_obj(val, "SparseIndex")?;
    let metric = if let Some(m_obj) = obj.get("Metric").and_then(Value::as_object) {
        if let Some(bm25) = m_obj
            .get("Bm25")
            .or_else(|| m_obj.get("BM25"))
            .and_then(Value::as_object)
        {
            parse_bm25_params(bm25)?
        } else if m_obj.contains_key("DotProduct") || m_obj.contains_key("DOT_PRODUCT") {
            SparseMetric::DotProduct
        } else {
            return Err(Error::InvalidArgument(
                "unsupported SparseIndex Metric object".into(),
            ));
        }
    } else {
        let tag = first_str(obj, &["Metric", "SparseMetric", "metric"]).unwrap_or("BM25");
        match parse_sparse_metric_tag(tag)? {
            SparseMetric::Bm25 { .. } => parse_bm25_params(obj)?,
            SparseMetric::DotProduct => SparseMetric::DotProduct,
        }
    };
    let tok_raw = first_str(obj, &["Tokenizer", "TokenizerMode", "tokenizer"])
        .unwrap_or("UNICODE_WORD_CJK_2GRAM");
    Ok(SparseIndexSpec {
        name: req_str(obj, &["IndexName", "index_name"], "SparseIndex")?.to_owned(),
        attribute: req_str(
            obj,
            &["Attribute", "SparseAttribute", "AttributeName", "attribute"],
            "SparseIndex",
        )?
        .to_owned(),
        metric,
        tokenizer: parse_sparse_tokenizer(tok_raw)?,
    })
}

fn parse_bm25_params(obj: &Map<String, Value>) -> Result<SparseMetric> {
    Ok(SparseMetric::Bm25 {
        k1_millis: u16_checked(
            first_u64(obj, &["K1Millis", "k1_millis"]).unwrap_or(1200),
            "SparseIndex",
            "K1Millis",
        )?,
        b_millis: u16_checked(
            first_u64(obj, &["BMillis", "b_millis"]).unwrap_or(750),
            "SparseIndex",
            "BMillis",
        )?,
    })
}

fn decode_payload_index(val: &Value) -> Result<PayloadIndexSpec> {
    let obj = req_obj(val, "PayloadIndex")?;
    Ok(PayloadIndexSpec {
        name: req_str(obj, &["IndexName", "index_name"], "PayloadIndex")?.to_owned(),
        attribute: req_str(
            obj,
            &[
                "Attribute",
                "PayloadAttribute",
                "AttributeName",
                "attribute",
            ],
            "PayloadIndex",
        )?
        .to_owned(),
        field_type: parse_payload_field_type(req_str(
            obj,
            &["FieldType", "field_type"],
            "PayloadIndex",
        )?)?,
    })
}

fn decode_multi_vector_index(val: &Value) -> Result<MultiVectorIndexSpec> {
    let obj = req_obj(val, "MultiVectorIndex")?;
    let dim_u64 = first_u64(obj, &["Dimensions", "Dimension", "dimensions"])
        .ok_or_else(|| Error::InvalidArgument("MultiVectorIndex requires Dimensions".into()))?;
    Ok(MultiVectorIndexSpec {
        name: req_str(obj, &["IndexName", "index_name"], "MultiVectorIndex")?.to_owned(),
        attribute: req_str(
            obj,
            &[
                "Attribute",
                "MultiVectorAttribute",
                "VectorAttribute",
                "AttributeName",
                "attribute",
            ],
            "MultiVectorIndex",
        )?
        .to_owned(),
        dimensions: u16_checked(dim_u64, "MultiVectorIndex", "Dimensions")?,
        metric: first_str(obj, &["DistanceMetric", "metric"])
            .map(parse_multi_vector_metric)
            .transpose()?
            .unwrap_or(DistanceMetric::Cosine),
        compression: first_str(obj, &["Compression", "Quantization", "compression"])
            .map(str::parse::<QuantizationKind>)
            .transpose()?
            .unwrap_or(QuantizationKind::Float32),
    })
}

// -- Encoders (`TableDescription` & `CreateTable`) ---------------------------

const fn attr_type_tag(kind: AttributeType) -> &'static str {
    match kind {
        AttributeType::String => "S",
        AttributeType::Number => "N",
        AttributeType::Binary => "B",
    }
}

fn encode_key_schema(pk_name: &str, sk_name: Option<&str>) -> Vec<Value> {
    let mut out = vec![json!({ "AttributeName": pk_name, "KeyType": "HASH" })];
    if let Some(sk) = sk_name {
        out.push(json!({ "AttributeName": sk, "KeyType": "RANGE" }));
    }
    out
}

fn encode_projection(proj: &Projection) -> Value {
    match proj {
        Projection::All => json!({ "ProjectionType": "ALL" }),
        Projection::KeysOnly => json!({ "ProjectionType": "KEYS_ONLY" }),
        Projection::Include(attrs) => {
            json!({ "ProjectionType": "INCLUDE", "NonKeyAttributes": attrs })
        }
    }
}

fn set_if_nonempty<T>(desc: &mut Value, key: &str, items: &[T], encode: impl Fn(&T) -> Value) {
    if !items.is_empty() {
        desc[key] = Value::Array(items.iter().map(encode).collect());
    }
}

/// Encode a `TableSchema` as a DynamoDB JSON 1.0 `TableDescription` payload.
pub fn encode_table_description(
    schema: &TableSchema,
    partition_count: usize,
    status: &str,
    region: &str,
) -> Value {
    let mut desc = encode_definition(&schema.clone().into());
    desc["TableId"] = json!(schema.id.get());
    desc["TableStatus"] = json!(status);
    desc["CreationDateTime"] = json!((schema.created_at_ms as f64) / 1000.0);
    desc["PartitionCount"] = json!(partition_count);
    let table_arn = schema.table_arn(region).map(|arn| arn.to_aws_arn());
    if let Some(arn) = &table_arn {
        desc["TableArn"] = json!(arn);
    }
    if let Some(stream) = &schema.stream_specification {
        let mut spec = json!({ "StreamEnabled": stream.enabled });
        if let Some(view_type) = stream.view_type {
            spec["StreamViewType"] = json!(view_type);
        }
        desc["StreamSpecification"] = spec;
        if stream.enabled
            && let Some(arn) = &table_arn
        {
            let label = stream.label();
            desc["LatestStreamArn"] = json!(format!("{arn}/stream/{label}"));
            desc["LatestStreamLabel"] = json!(label);
        }
    } else {
        desc["StreamSpecification"] = json!({ "StreamEnabled": false });
    }
    if let Some(ttl) = &schema.ttl {
        desc["TimeToLiveDescription"] = json!({
            "AttributeName": ttl.attr_name,
            "TimeToLiveStatus": if ttl.enabled { "ENABLED" } else { "DISABLED" },
        });
    }
    desc
}

/// Shared id-less DynamoDB request fields, without catalog-assigned identity.
pub fn encode_create_table(schema: &TableSpec) -> Value {
    let mut desc = encode_definition(schema);
    if let Some(ttl) = &schema.ttl {
        desc["TimeToLiveSpecification"] =
            json!({ "AttributeName": ttl.attr_name, "Enabled": ttl.enabled });
    }
    if let Some(stream) = &schema.stream_specification {
        desc["StreamSpecification"] = json!({ "StreamEnabled": stream.enabled });
        if let Some(view) = stream.view_type {
            desc["StreamSpecification"]["StreamViewType"] = json!(view);
        }
    }
    desc
}

fn encode_definition(schema: &TableSpec) -> Value {
    let mut defs: BTreeMap<&str, &'static str> = BTreeMap::new();
    let key_attrs = std::iter::once(&schema.key_schema.partition_key)
        .chain(&schema.key_schema.sort_key)
        .chain(schema.lsis.iter().map(|l| &l.sort_key))
        .chain(schema.gsis.iter().flat_map(|g| {
            std::iter::once(&g.key_schema.partition_key).chain(&g.key_schema.sort_key)
        }));
    for attr in key_attrs {
        defs.insert(attr.name.as_str(), attr_type_tag(attr.kind));
    }
    let attr_defs_json: Vec<Value> = defs
        .into_iter()
        .map(|(name, kind)| json!({ "AttributeName": name, "AttributeType": kind }))
        .collect();
    let mut desc = json!({
        "TableName": schema.name,
        "KeySchema": encode_key_schema(
            &schema.key_schema.partition_key.name,
            schema.key_schema.sort_key.as_ref().map(|s| s.name.as_str()),
        ),
        "AttributeDefinitions": attr_defs_json,
        "ProvisionedThroughput": {
            "ReadCapacityUnits": schema.throughput.read_capacity_units,
            "WriteCapacityUnits": schema.throughput.write_capacity_units,
        },
    });
    set_if_nonempty(&mut desc, "LocalSecondaryIndexes", &schema.lsis, |l| {
        json!({
            "IndexName": l.name,
            "KeySchema": encode_key_schema(&schema.key_schema.partition_key.name, Some(l.sort_key.name.as_str())),
            "Projection": encode_projection(&l.projection),
        })
    });
    set_if_nonempty(&mut desc, "GlobalSecondaryIndexes", &schema.gsis, |g| {
        json!({
            "IndexName": g.name,
            "KeySchema": encode_key_schema(
                &g.key_schema.partition_key.name,
                g.key_schema.sort_key.as_ref().map(|s| s.name.as_str()),
            ),
            "Projection": encode_projection(&g.projection),
        })
    });
    set_if_nonempty(&mut desc, "VectorIndexes", &schema.vector_indexes, |v| {
        json!({
            "IndexName": v.name,
            "VectorAttribute": v.vector_attr,
            "Dimension": v.dimension,
            "DistanceMetric": format!("{:?}", v.metric).to_ascii_uppercase(),
            "Quantization": format!("{:?}", v.quantization),
            "Nlist": v.nlist,
        })
    });
    set_if_nonempty(&mut desc, "SparseIndexes", &schema.sparse_indexes, |s| {
        let mut item = json!({
            "IndexName": s.name,
            "Attribute": s.attribute,
            "Tokenizer": match s.tokenizer {
                SparseTokenizerMode::UnicodeWordCjk2Gram => "UNICODE_WORD_CJK_2GRAM",
                SparseTokenizerMode::PreTokenizedSparse => "PRE_TOKENIZED_SPARSE",
            },
        });
        match s.metric {
            SparseMetric::Bm25 {
                k1_millis,
                b_millis,
            } => {
                item["Metric"] = Value::String("BM25".into());
                item["K1Millis"] = Value::from(k1_millis);
                item["BMillis"] = Value::from(b_millis);
            }
            SparseMetric::DotProduct => item["Metric"] = Value::String("DOT_PRODUCT".into()),
        }
        item
    });
    set_if_nonempty(&mut desc, "PayloadIndexes", &schema.payload_indexes, |p| {
        json!({
            "IndexName": p.name,
            "Attribute": p.attribute,
            "FieldType": match p.field_type {
                PayloadFieldType::Keyword => "KEYWORD",
                PayloadFieldType::Numeric => "NUMERIC",
                PayloadFieldType::Bool => "BOOL",
                PayloadFieldType::TagSet => "TAG_SET",
            },
        })
    });
    set_if_nonempty(
        &mut desc,
        "MultiVectorIndexes",
        &schema.multi_vector_indexes,
        |m| {
            json!({
                "IndexName": m.name,
                "Attribute": m.attribute,
                "Dimensions": m.dimensions,
                "DistanceMetric": format!("{:?}", m.metric).to_ascii_uppercase(),
                "Compression": format!("{:?}", m.compression),
            })
        },
    );
    desc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::TableId;

    fn valid_create_table() -> Value {
        json!({
            "TableName": "orders",
            "KeySchema": [{ "AttributeName": "pk", "KeyType": "HASH" }],
            "AttributeDefinitions": [{ "AttributeName": "pk", "AttributeType": "S" }]
        })
    }

    fn assert_malformed_uint(field: &str, build: impl Fn(Value) -> Value) {
        let overflow: Value = serde_json::from_str("18446744073709551616").unwrap();
        for bad in [
            Value::Null,
            json!("8"),
            json!(-1),
            json!(1.5),
            json!(true),
            json!([]),
            json!({}),
            overflow,
        ] {
            let err = decode_create_table(
                &build(bad.clone()),
                1_700_000_000_000,
                TableOwnership::user("acct"),
            )
            .expect_err(&format!("{field} should reject {bad}"));
            match err {
                Error::InvalidArgument(msg) => assert!(
                    msg.contains(field),
                    "expected field '{field}' in error '{msg}' for {bad}"
                ),
                other => panic!("expected InvalidArgument for {field}={bad}, got {other:?}"),
            }
        }
    }

    #[test]
    fn create_table_settings_reject_malformed_and_preserve_defaults() {
        let ownership = TableOwnership::user("acct");

        // String "false" and other non-booleans for TimeToLiveSpecification.Enabled are rejected.
        for bad in [Value::Null, json!("false"), json!(0), json!([]), json!({})] {
            let mut body = valid_create_table();
            body["TimeToLiveSpecification"] = json!({ "AttributeName": "expires", "Enabled": bad });
            let err = decode_create_table(&body, 1_700_000_000_000, ownership.clone())
                .expect_err(&format!("TTL Enabled should reject {bad}"));
            match err {
                Error::InvalidArgument(msg) => {
                    assert!(msg.contains("TimeToLiveSpecification.Enabled"), "{msg}");
                }
                other => panic!("expected InvalidArgument, got {other:?}"),
            }
        }

        // Boolean false stays disabled; omission inside a valid TTL object keeps default true.
        let mut disabled = valid_create_table();
        disabled["TimeToLiveSpecification"] =
            json!({ "AttributeName": "expires", "Enabled": false });
        let (spec_disabled, partitions) =
            decode_create_table(&disabled, 1_700_000_000_000, ownership.clone()).unwrap();
        assert_eq!(partitions, 1);
        assert_eq!(spec_disabled.ownership, ownership);
        assert_eq!(
            spec_disabled.ttl,
            Some(TtlSpec {
                attr_name: "expires".into(),
                enabled: false,
            })
        );

        let mut omitted_enabled = valid_create_table();
        omitted_enabled["TimeToLiveSpecification"] = json!({ "AttributeName": "expires" });
        let (spec_default_ttl, _) =
            decode_create_table(&omitted_enabled, 1_700_000_000_000, ownership.clone()).unwrap();
        assert_eq!(
            spec_default_ttl.ttl,
            Some(TtlSpec {
                attr_name: "expires".into(),
                enabled: true,
            })
        );

        // Compact shared assertion for malformed InitialPartitions and ProvisionedThroughput fields.
        assert_malformed_uint("InitialPartitions", |bad| {
            let mut body = valid_create_table();
            body["InitialPartitions"] = bad;
            body
        });
        assert_malformed_uint("ReadCapacityUnits", |bad| {
            let mut body = valid_create_table();
            body["ProvisionedThroughput"] =
                json!({ "ReadCapacityUnits": bad, "WriteCapacityUnits": 5 });
            body
        });
        assert_malformed_uint("WriteCapacityUnits", |bad| {
            let mut body = valid_create_table();
            body["ProvisionedThroughput"] =
                json!({ "ReadCapacityUnits": 5, "WriteCapacityUnits": bad });
            body
        });

        // Omitted settings and valid numeric inputs retain their existing meanings.
        let (omitted, omitted_parts) =
            decode_create_table(&valid_create_table(), 1_700_000_000_000, ownership.clone())
                .unwrap();
        assert_eq!(omitted_parts, 1);
        assert_eq!(omitted.ttl, None);
        assert_eq!(omitted.throughput, ProvisionedThroughput::default());

        let mut empty_tp = valid_create_table();
        empty_tp["ProvisionedThroughput"] = json!({});
        let (empty_tp_spec, _) =
            decode_create_table(&empty_tp, 1_700_000_000_000, ownership.clone()).unwrap();
        assert_eq!(empty_tp_spec.throughput, ProvisionedThroughput::default());

        let mut explicit = valid_create_table();
        explicit["InitialPartitions"] = json!(8);
        explicit["ProvisionedThroughput"] =
            json!({ "ReadCapacityUnits": 12, "WriteCapacityUnits": 7 });
        explicit["TimeToLiveSpecification"] =
            json!({ "AttributeName": "expires", "Enabled": false });
        let (spec, parts) =
            decode_create_table(&explicit, 1_700_000_000_000, ownership.clone()).unwrap();
        assert_eq!(parts, 8);
        assert_eq!(
            spec.throughput,
            ProvisionedThroughput {
                read_capacity_units: 12,
                write_capacity_units: 7,
            }
        );

        // Valid TableDescription round trip preserves TTL and throughput.
        let desc = encode_table_description(
            &spec.clone().into_schema(TableId(7)),
            parts,
            "ACTIVE",
            "us-east-1",
        );
        let decoded = decode_table_description(&desc, ownership).unwrap();
        assert_eq!(decoded.ttl, spec.ttl);
        assert_eq!(decoded.throughput, spec.throughput);
    }
}
