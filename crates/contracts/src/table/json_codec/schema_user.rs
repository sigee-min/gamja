//! User Table creation request DTOs and id-less `TableSpec` builder (Dashboard Web wire format).

use super::schema::{
    parse_attr_type, parse_multi_vector_metric, parse_payload_field_type, parse_sparse_metric_tag,
    parse_sparse_tokenizer,
};
use crate::table::{
    DistanceMetric, KeyAttribute, KeySchema, MAX_MULTI_VECTOR_DIMENSION, MAX_VECTOR_DIMENSION,
    MAX_VECTOR_NLIST, MultiVectorIndexSpec, PayloadIndexSpec, ProvisionedThroughput,
    QuantizationKind, SparseIndexSpec, SparseTokenizerMode, TableName, TableOwnership, TableSpec,
    VectorIndexSpec,
};
use model::{Error, Result};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableKeySpec {
    pub name: String,
    pub kind: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableVectorSpec {
    pub name: String,
    pub vector_attr: String,
    pub dimension: u16,
    pub metric: String,
    pub quantization: String,
    #[serde(default)]
    pub nlist: Option<u16>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableSparseSpec {
    pub name: String,
    pub attribute: String,
    pub metric: String,
    #[serde(default)]
    pub tokenizer: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTablePayloadSpec {
    pub name: String,
    pub attribute: String,
    pub field_type: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTableMultiVecSpec {
    pub name: String,
    pub attribute: String,
    pub dimensions: u16,
    pub metric: String,
    #[serde(default)]
    pub compression: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserTableRequest {
    pub name: String,
    pub partition_key: UserTableKeySpec,
    #[serde(default)]
    pub sort_key: Option<UserTableKeySpec>,
    #[serde(default)]
    pub read_capacity_units: Option<u64>,
    #[serde(default)]
    pub write_capacity_units: Option<u64>,
    #[serde(default)]
    pub vector_indexes: Vec<UserTableVectorSpec>,
    #[serde(default)]
    pub sparse_indexes: Vec<UserTableSparseSpec>,
    #[serde(default)]
    pub payload_indexes: Vec<UserTablePayloadSpec>,
    #[serde(default)]
    pub multi_vector_indexes: Vec<UserTableMultiVecSpec>,
}

/// Build and validate an id-less [`TableSpec`] from a [`CreateUserTableRequest`] bound to
/// an explicit verified `namespace`; the table catalog assigns the id.
pub fn build_user_table_spec(
    req: CreateUserTableRequest,
    now_ms: u64,
    namespace: &str,
) -> Result<TableSpec> {
    TableName::validate_str(&req.name)?;
    crate::authz::validate_namespace(namespace)?;
    let to_key = |k: UserTableKeySpec| -> Result<KeyAttribute> {
        Ok(KeyAttribute {
            name: k.name,
            kind: parse_attr_type(&k.kind)?,
        })
    };
    let rcu = req.read_capacity_units.unwrap_or(0);
    let wcu = req.write_capacity_units.unwrap_or(0);
    if rcu > 1_000_000 || wcu > 1_000_000 {
        return Err(Error::InvalidArgument(
            "provisioned capacity exceeds 1,000,000 units".into(),
        ));
    }
    let spec = TableSpec {
        name: req.name,
        ownership: TableOwnership::user(namespace),
        key_schema: KeySchema {
            partition_key: to_key(req.partition_key)?,
            sort_key: req.sort_key.map(to_key).transpose()?,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: req
            .vector_indexes
            .into_iter()
            .map(|v| {
                let nlist = v.nlist.unwrap_or(16);
                if v.dimension == 0 || v.dimension > MAX_VECTOR_DIMENSION {
                    return Err(Error::InvalidArgument(
                        "vector dimension must be within 1..=16384".into(),
                    ));
                }
                if nlist == 0 || nlist > MAX_VECTOR_NLIST {
                    return Err(Error::InvalidArgument(
                        "vector nlist must be within 1..=16384".into(),
                    ));
                }
                Ok(VectorIndexSpec {
                    name: v.name,
                    vector_attr: v.vector_attr,
                    dimension: v.dimension,
                    metric: v.metric.parse::<DistanceMetric>()?,
                    quantization: v.quantization.parse::<QuantizationKind>()?,
                    nlist,
                })
            })
            .collect::<Result<_>>()?,
        sparse_indexes: req
            .sparse_indexes
            .into_iter()
            .map(|s| {
                Ok(SparseIndexSpec {
                    name: s.name,
                    attribute: s.attribute,
                    metric: parse_sparse_metric_tag(&s.metric)?,
                    tokenizer: s.tokenizer.as_deref().map_or(
                        Ok(SparseTokenizerMode::UnicodeWordCjk2Gram),
                        parse_sparse_tokenizer,
                    )?,
                })
            })
            .collect::<Result<_>>()?,
        payload_indexes: req
            .payload_indexes
            .into_iter()
            .map(|p| {
                Ok(PayloadIndexSpec {
                    name: p.name,
                    attribute: p.attribute,
                    field_type: parse_payload_field_type(&p.field_type)?,
                })
            })
            .collect::<Result<_>>()?,
        multi_vector_indexes: req
            .multi_vector_indexes
            .into_iter()
            .map(|mv| {
                if mv.dimensions == 0 || mv.dimensions > MAX_MULTI_VECTOR_DIMENSION {
                    return Err(Error::InvalidArgument(
                        "multi-vector dimensions must be within 1..=4096".into(),
                    ));
                }
                Ok(MultiVectorIndexSpec {
                    name: mv.name,
                    attribute: mv.attribute,
                    dimensions: mv.dimensions,
                    metric: parse_multi_vector_metric(&mv.metric)?,
                    compression: mv.compression.as_deref().map_or(
                        Ok(QuantizationKind::RaBitQ4),
                        str::parse::<QuantizationKind>,
                    )?,
                })
            })
            .collect::<Result<_>>()?,
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: rcu,
            write_capacity_units: wcu,
        },
        created_at_ms: now_ms,
        incarnation: super::super::allocate_table_incarnation(),
        stream_specification: None,
    };
    spec.validate()?;
    Ok(spec)
}
