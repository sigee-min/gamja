//! User Table creation request DTOs and id-less `TableSpec` builder (Dashboard Web wire format).

use super::schema::parse_attr_type;
use crate::table::{
    DistanceMetric, KeyAttribute, KeySchema, MultiVectorIndexSpec, PayloadIndexSpec,
    ProvisionedThroughput, QuantizationKind, SparseIndexSpec, SparseMetric, TableName,
    TableOwnership, TableSpec, VectorIndexSpec,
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
                VectorIndexSpec::build(
                    v.name,
                    v.vector_attr,
                    v.dimension,
                    Some(&v.metric),
                    Some(&v.quantization),
                    QuantizationKind::Float32,
                    v.nlist,
                )
            })
            .collect::<Result<_>>()?,
        sparse_indexes: req
            .sparse_indexes
            .into_iter()
            .map(|s| {
                let metric = SparseMetric::parse_tag(&s.metric)?;
                SparseIndexSpec::build(s.name, s.attribute, metric, s.tokenizer.as_deref())
            })
            .collect::<Result<_>>()?,
        payload_indexes: req
            .payload_indexes
            .into_iter()
            .map(|p| PayloadIndexSpec::build(p.name, p.attribute, &p.field_type))
            .collect::<Result<_>>()?,
        multi_vector_indexes: req
            .multi_vector_indexes
            .into_iter()
            .map(|mv| {
                MultiVectorIndexSpec::build(
                    mv.name,
                    mv.attribute,
                    mv.dimensions,
                    Some(&mv.metric),
                    DistanceMetric::Cosine,
                    mv.compression.as_deref(),
                    QuantizationKind::RaBitQ4,
                )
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
