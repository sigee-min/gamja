#![forbid(unsafe_code)]
//! Auto-RAG target table schema builder and attribute compatibility verification.

use crate::engine::TableEngine;
use contracts::{
    auto_rag::AutoRagPolicy,
    table::{
        AttributeType, DistanceMetric, KeyAttribute, KeySchema, PayloadFieldType, PayloadIndexSpec,
        ProvisionedThroughput, QuantizationKind, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, TableId, TableName, TableSchema, VectorIndexSpec,
    },
};
use model::{Error, Result};
use std::sync::Arc;

const VECTOR_METRIC: DistanceMetric = DistanceMetric::Cosine;
const SPARSE_METRIC: SparseMetric = SparseMetric::Bm25 {
    k1_millis: 1200,
    b_millis: 750,
};
const SPARSE_TOKENIZER: SparseTokenizerMode = SparseTokenizerMode::UnicodeWordCjk2Gram;

pub(super) mod chunk_fields {
    pub(crate) const BUCKET: &str = "bucket";
    pub(crate) const OBJECT_KEY: &str = "object_key";
    pub(crate) const POLICY_ID: &str = "policy_id";
    pub(crate) const CHUNK_INDEX: &str = "chunk_index";
    pub(crate) const CHUNK_HASH: &str = "chunk_hash";
    pub(crate) const SOURCE_CHUNK_HASH: &str = "source_chunk_hash";
}

fn required_metadata(attr: &str) -> bool {
    use chunk_fields::*;
    matches!(
        attr,
        BUCKET | OBJECT_KEY | POLICY_ID | CHUNK_INDEX | SOURCE_CHUNK_HASH
    )
}

/// Build a canonical Auto-RAG target [`TableSchema`] matching `policy` owned by `owner_namespace`.
pub fn default_rag_table_schema(
    table_id: TableId,
    policy: &AutoRagPolicy,
    owner_namespace: &str,
    provider_etag: Option<String>,
    generation: u64,
) -> Result<TableSchema> {
    policy.validate()?;
    contracts::authz::validate_namespace(owner_namespace)?;
    if let Some(source_owner) = &policy.source_owner
        && source_owner.account_id != owner_namespace
    {
        return Err(Error::Unauthorized);
    }
    table_id.validate()?;

    let mut vector_indexes = Vec::new();
    if let (Some(provider_id), Some(dims), Some(provider_etag)) = (
        &policy.provider_id,
        policy.provider_dims,
        provider_etag.as_ref(),
    ) {
        vector_indexes.push(VectorIndexSpec {
            embedding: Some(contracts::table::EmbeddingBinding {
                provider_id: provider_id.clone(),
                provider_etag: provider_etag.clone(),
                generation,
                source: Some(contracts::table::EmbeddingSource::from_policy(policy)?),
            }),
            name: policy.effective_vector_index_name().to_owned(),
            vector_attr: "emb".to_owned(),
            dimension: u16::try_from(dims)
                .map_err(|_| Error::InvalidArgument("vector dimension exceeds u16".into()))?,
            metric: VECTOR_METRIC,
            quantization: QuantizationKind::RaBitQ4,
            nlist: 8,
        });
    } else if policy.provider_id.is_some()
        || policy.provider_dims.is_some()
        || provider_etag.is_some()
    {
        return Err(Error::InvalidArgument(
            "unresolved embedding provider".into(),
        ));
    }

    let mut sparse_indexes = Vec::new();
    if policy.sparse_bm25 {
        sparse_indexes.push(SparseIndexSpec {
            name: policy.effective_sparse_index_name().to_owned(),
            attribute: "body".to_owned(),
            metric: SPARSE_METRIC,
            tokenizer: SPARSE_TOKENIZER,
        });
    }

    let payload_indexes = vec![
        PayloadIndexSpec {
            name: "p_bucket".to_owned(),
            attribute: chunk_fields::BUCKET.to_owned(),
            field_type: PayloadFieldType::Keyword,
        },
        PayloadIndexSpec {
            name: "p_object_key".to_owned(),
            attribute: chunk_fields::OBJECT_KEY.to_owned(),
            field_type: PayloadFieldType::Keyword,
        },
        PayloadIndexSpec {
            name: "p_policy_id".to_owned(),
            attribute: chunk_fields::POLICY_ID.to_owned(),
            field_type: PayloadFieldType::Keyword,
        },
        PayloadIndexSpec {
            name: "p_chunk_index".to_owned(),
            attribute: chunk_fields::CHUNK_INDEX.to_owned(),
            field_type: PayloadFieldType::Numeric,
        },
    ];

    Ok(TableSchema {
        id: table_id,
        name: policy.target_table.clone(),
        ownership: contracts::table::TableOwnership::user(owner_namespace),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".to_owned(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".to_owned(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes,
        sparse_indexes,
        payload_indexes,
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: policy.created_at_ms,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    })
}

/// Ensure `policy.target_table` exists in `engine` (creating it with `table_id` if absent).
pub fn ensure_rag_table(
    engine: &TableEngine,
    table_id: TableId,
    policy: &AutoRagPolicy,
    owner_namespace: &str,
    provider_etag: Option<String>,
) -> Result<Arc<TableSchema>> {
    let table_name = TableName::parse(&policy.target_table)?;
    let schema = match engine.get_table_schema_by_name(&table_name) {
        Ok(schema) => schema,
        Err(Error::NotFound) => {
            let schema =
                default_rag_table_schema(table_id, policy, owner_namespace, provider_etag, 0)?;
            engine.create_table(&schema)?;
            engine.get_table_schema_by_name(&table_name)?
        }
        Err(err) => return Err(err),
    };
    validate_rag_target(&schema, policy)?;
    Ok(schema)
}

/// Whether the target schema keeps `"chunk_hash"` as an independent proof attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChunkHashProof {
    /// No resolved key, body, or vector attribute is named `"chunk_hash"`, so `"chunk_hash"`
    /// independently proves the indexed chunk text.
    Available,
    /// A resolved key, body, or vector attribute is named `"chunk_hash"`, so the exact-match
    /// fast path and cached-vector reuse must be skipped in favor of the full write path.
    Unavailable,
}

pub(crate) struct ResolvedRagTableAttrs {
    pub(crate) pk_attr: String,
    pub(crate) sk_attr: String,
    pub(crate) body_attr: String,
    pub(crate) vec_attr_dim: Option<(String, usize)>,
    pub(crate) chunk_hash_proof: ChunkHashProof,
}

/// Verify that the Auto-RAG indexer can address the target's keys and indexes.
pub fn validate_rag_target(schema: &TableSchema, policy: &AutoRagPolicy) -> Result<()> {
    resolve_table_attrs(schema, policy).map(drop)
}

pub(crate) fn resolve_table_attrs(
    schema: &TableSchema,
    policy: &AutoRagPolicy,
) -> Result<ResolvedRagTableAttrs> {
    if schema.key_schema.partition_key.kind != AttributeType::String {
        return Err(Error::InvalidArgument(
            "Auto-RAG target table partition key must be String".into(),
        ));
    }
    let Some(sk) = &schema.key_schema.sort_key else {
        return Err(Error::InvalidArgument(
            "Auto-RAG target table must have a String sort key".into(),
        ));
    };
    if sk.kind != AttributeType::String {
        return Err(Error::InvalidArgument(
            "Auto-RAG target table sort key must be String".into(),
        ));
    }
    let body_attr = if policy.sparse_bm25 {
        let sparse_name = policy.effective_sparse_index_name();
        let spec = schema
            .sparse_indexes
            .iter()
            .find(|s| s.name == sparse_name)
            .ok_or(Error::InvalidArgument(
                "Auto-RAG target table missing configured sparse BM25 index".into(),
            ))?;
        if spec.metric != SPARSE_METRIC {
            return Err(Error::InvalidArgument(
                format!("Auto-RAG sparse index {sparse_name} requires {SPARSE_METRIC:?} metric")
                    .into(),
            ));
        }
        spec.attribute.clone()
    } else {
        "body".to_owned()
    };
    let vec_attr_dim = if let Some(dims) = policy.provider_dims {
        let vec_name = policy.effective_vector_index_name();
        let spec = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == vec_name)
            .ok_or(Error::InvalidArgument(
                "Auto-RAG target table missing configured vector index".into(),
            ))?;
        if spec.dimension as usize != dims {
            return Err(Error::InvalidArgument(
                "Auto-RAG target table vector index dimension mismatches policy".into(),
            ));
        }
        if spec.metric != VECTOR_METRIC {
            return Err(Error::InvalidArgument(
                format!("Auto-RAG vector index {vec_name} requires {VECTOR_METRIC:?} metric")
                    .into(),
            ));
        }
        Some((spec.vector_attr.clone(), dims))
    } else {
        None
    };
    let pk_attr = schema.key_schema.partition_key.name.clone();
    let sk_attr = sk.name.clone();
    // Custom column names are supported, but each required value needs its own slot.
    // A dense-only target may store its vector in place of the optional body.
    let is_key = |attr: &str| attr == pk_attr || attr == sk_attr;
    if pk_attr == sk_attr
        || is_key(&body_attr)
        || vec_attr_dim
            .as_ref()
            .is_some_and(|(attr, _)| is_key(attr) || (policy.sparse_bm25 && attr == &body_attr))
    {
        return Err(Error::InvalidArgument(
            "Auto-RAG keys, text and vector must use distinct attributes".into(),
        ));
    }
    let roles = [
        Some(&pk_attr),
        Some(&sk_attr),
        Some(&body_attr),
        vec_attr_dim.as_ref().map(|(attr, _)| attr),
    ];
    if roles
        .into_iter()
        .flatten()
        .any(|attr| required_metadata(attr))
    {
        return Err(Error::InvalidArgument(
            "Auto-RAG keys, text and vector cannot overwrite required chunk metadata".into(),
        ));
    }
    let chunk_hash_proof = if roles
        .into_iter()
        .flatten()
        .any(|attr| attr == chunk_fields::CHUNK_HASH)
    {
        ChunkHashProof::Unavailable
    } else {
        ChunkHashProof::Available
    };
    let attrs = ResolvedRagTableAttrs {
        pk_attr,
        sk_attr,
        body_attr,
        vec_attr_dim,
        chunk_hash_proof,
    };
    attrs.validate_sparse_projections(&schema.sparse_indexes)?;
    Ok(attrs)
}

impl ResolvedRagTableAttrs {
    fn validate_sparse_projections(&self, indexes: &[SparseIndexSpec]) -> Result<()> {
        // Projection visits every sparse index, even for dense-only policies. The vector
        // wins over body or chunk_hash when a custom schema shares their slot.
        for spec in indexes {
            let attr = spec.attribute.as_str();
            let vector = self
                .vec_attr_dim
                .as_ref()
                .is_some_and(|(name, _)| name == attr);
            if vector || attr == chunk_fields::CHUNK_INDEX {
                return Err(Error::InvalidArgument(
                    format!(
                        "Auto-RAG sparse index {} cannot project non-text attribute {attr}",
                        spec.name
                    )
                    .into(),
                ));
            }
            if (attr == self.pk_attr
                || attr == self.sk_attr
                || attr == self.body_attr
                || required_metadata(attr)
                || attr == chunk_fields::CHUNK_HASH)
                && spec.tokenizer != SPARSE_TOKENIZER
            {
                return Err(Error::InvalidArgument(
                format!(
                    "Auto-RAG sparse index {} requires {SPARSE_TOKENIZER:?} tokenizer for {attr}",
                    spec.name
                )
                .into(),
            ));
            }
        }
        Ok(())
    }
}
