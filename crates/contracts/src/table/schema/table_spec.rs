//! Id-less user table definition (`CreateTable` input) bound to a catalog-assigned [`TableId`].
//!
//! Callers describe a table with a [`TableSpec`]; only the table catalog owner (the controller, or
//! the direct-mode agent) turns it into a [`TableSchema`] through [`TableSpec::into_schema`] with an
//! id minted by [`TableIdCatalog`](crate::table::TableIdCatalog). The serde form is closed, so a
//! caller-supplied `id` is rejected instead of ignored (#889).

use super::{
    identifiers::TableId,
    indexes::{MultiVectorIndexSpec, PayloadIndexSpec, SparseIndexSpec, VectorIndexSpec},
    keys::{GlobalSecondaryIndex, KeySchema, LocalSecondaryIndex},
    platform::TableOwnership,
    table_def::{ProvisionedThroughput, TableSchema, TtlSpec},
};
use model::Result;
use serde::{Deserialize, Serialize};

/// Every [`TableSchema`] field except the catalog-assigned `id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableSpec {
    pub name: String,
    pub ownership: TableOwnership,
    pub key_schema: KeySchema,
    #[serde(default)]
    pub lsis: Vec<LocalSecondaryIndex>,
    #[serde(default)]
    pub gsis: Vec<GlobalSecondaryIndex>,
    #[serde(default)]
    pub vector_indexes: Vec<VectorIndexSpec>,
    #[serde(default)]
    pub sparse_indexes: Vec<SparseIndexSpec>,
    #[serde(default)]
    pub payload_indexes: Vec<PayloadIndexSpec>,
    #[serde(default)]
    pub multi_vector_indexes: Vec<MultiVectorIndexSpec>,
    #[serde(default)]
    pub ttl: Option<TtlSpec>,
    #[serde(default)]
    pub throughput: ProvisionedThroughput,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub incarnation: u64,
    #[serde(default)]
    pub stream_specification: Option<super::StreamSpecification>,
}

impl TableSpec {
    pub fn embeddings(&self) -> impl Iterator<Item = (&super::EmbeddingBinding, u16)> {
        self.vector_indexes
            .iter()
            .filter_map(|v| Some((v.embedding.as_ref()?, v.dimension)))
            .chain(
                self.multi_vector_indexes
                    .iter()
                    .filter_map(|v| Some((v.embedding.as_ref()?, v.dimensions))),
            )
    }

    /// Binds this spec to the catalog-assigned `id`; the result still needs [`TableSchema::validate`].
    pub fn into_schema(self, id: TableId) -> TableSchema {
        TableSchema {
            id,
            name: self.name,
            ownership: self.ownership,
            key_schema: self.key_schema,
            lsis: self.lsis,
            gsis: self.gsis,
            vector_indexes: self.vector_indexes,
            sparse_indexes: self.sparse_indexes,
            payload_indexes: self.payload_indexes,
            multi_vector_indexes: self.multi_vector_indexes,
            ttl: self.ttl,
            throughput: self.throughput,
            created_at_ms: self.created_at_ms,
            incarnation: self.incarnation,
            stream_specification: self.stream_specification,
            schema_version: 0,
        }
    }

    /// Validates everything except the id by checking a template [`TableSchema`].
    pub fn validate(&self) -> Result<()> {
        self.clone().into_schema(TableId(1)).validate()
    }

    pub fn is_platform_managed(&self) -> bool {
        matches!(self.ownership, TableOwnership::PlatformManaged { .. })
    }

    pub fn user_namespace(&self) -> Option<&str> {
        self.ownership.user_namespace()
    }
}

impl From<TableSchema> for TableSpec {
    /// Drops the id of an existing definition (e.g. to describe a re-create).
    fn from(schema: TableSchema) -> Self {
        Self {
            name: schema.name,
            ownership: schema.ownership,
            key_schema: schema.key_schema,
            lsis: schema.lsis,
            gsis: schema.gsis,
            vector_indexes: schema.vector_indexes,
            sparse_indexes: schema.sparse_indexes,
            payload_indexes: schema.payload_indexes,
            multi_vector_indexes: schema.multi_vector_indexes,
            ttl: schema.ttl,
            throughput: schema.throughput,
            created_at_ms: schema.created_at_ms,
            incarnation: schema.incarnation,
            stream_specification: schema.stream_specification,
        }
    }
}
