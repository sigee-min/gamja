//! Hybrid sparse+dense query, payload filter predicate, query plan, and multi-vector DTOs.

use super::{
    dto::{VectorSearchHit, validate_dense_query_vec, validate_vector_search_bounds},
    ensure,
    item::{validate_multi_vector, validate_sparse_vector},
    schema::{
        MAX_SCHEMA_ATTR_NAME_BYTES, PayloadFieldType, TableId, validate_dynamo_identifier,
        validate_schema_attr_name,
    },
};
use crate::serde_defaults::default_true;
use model::Result;
use serde::{Deserialize, Serialize};

pub const MAX_PAYLOAD_STR_BYTES: usize = 4096;
pub const MAX_PAYLOAD_LIST_LEN: usize = 1024;
pub const MAX_PAYLOAD_PREDICATE_DEPTH: usize = 16;
pub const MAX_TEXT_QUERY_BYTES: usize = 16_384;
pub const MAX_RRF_K: u32 = 10_000;
pub const MAX_HYBRID_EF_SEARCH: usize = 4096;

pub type ScoredTableItem = VectorSearchHit;

/// Typed value stored in or matched against a payload inverted index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum PayloadValue {
    Keyword(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    TagSet(Vec<String>),
}

impl PayloadValue {
    /// Returns the corresponding [`PayloadFieldType`].
    pub const fn field_type(&self) -> PayloadFieldType {
        match self {
            Self::Keyword(_) => PayloadFieldType::Keyword,
            Self::Int(_) | Self::Float(_) => PayloadFieldType::Numeric,
            Self::Bool(_) => PayloadFieldType::Bool,
            Self::TagSet(_) => PayloadFieldType::TagSet,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Keyword(s) => ensure(
                s.len() <= MAX_PAYLOAD_STR_BYTES,
                "payload keyword value exceeds 4096 bytes",
            ),
            Self::Int(_) | Self::Bool(_) => Ok(()),
            Self::Float(f) => ensure(f.is_finite(), "payload float value must be finite"),
            Self::TagSet(tags) => {
                ensure(
                    tags.len() <= MAX_PAYLOAD_LIST_LEN,
                    "payload TagSet exceeds 1024 tags",
                )?;
                tags.iter().try_for_each(|tag| {
                    ensure(
                        tag.len() <= MAX_PAYLOAD_STR_BYTES,
                        "payload tag exceeds 4096 bytes",
                    )
                })
            }
        }
    }

    /// Convert numeric variants (`Int` / `Float`) into `f64` for uniform range evaluation.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Float(f) => Some(*f),
            Self::Keyword(_) | Self::Bool(_) | Self::TagSet(_) => None,
        }
    }
}

/// Composable filter predicate evaluated against indexed non-PK payload attributes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum PayloadPredicate {
    Eq {
        attribute: String,
        value: PayloadValue,
    },
    In {
        attribute: String,
        values: Vec<PayloadValue>,
    },
    Range {
        attribute: String,
        min: Option<f64>,
        max: Option<f64>,
    },
    BoolEq {
        attribute: String,
        value: bool,
    },
    TagContainsAny {
        attribute: String,
        tags: Vec<String>,
    },
    And(Vec<PayloadPredicate>),
    Or(Vec<PayloadPredicate>),
    RangeBounds {
        attribute: String,
        min: Option<f64>,
        min_inclusive: bool,
        max: Option<f64>,
        max_inclusive: bool,
    },
    TagContainsAll {
        attribute: String,
        tags: Vec<String>,
    },
}

impl PayloadPredicate {
    /// Validate predicate depth, attribute names, finite bounds, and collection sizes.
    pub fn validate(&self) -> Result<()> {
        self.validate_inner(0)
    }

    fn validate_inner(&self, depth: usize) -> Result<()> {
        ensure(
            depth < MAX_PAYLOAD_PREDICATE_DEPTH,
            "payload predicate exceeds max nesting depth of 16",
        )?;
        match self {
            Self::Eq { attribute, value } => {
                validate_payload_attr(attribute)?;
                value.validate()
            }
            Self::In { attribute, values } => {
                validate_payload_attr(attribute)?;
                ensure(
                    (1..=MAX_PAYLOAD_LIST_LEN).contains(&values.len()),
                    "payload IN predicate must contain 1..=1024 values",
                )?;
                values.iter().try_for_each(PayloadValue::validate)
            }
            Self::Range {
                attribute,
                min,
                max,
            }
            | Self::RangeBounds {
                attribute,
                min,
                max,
                ..
            } => {
                validate_payload_attr(attribute)?;
                ensure(
                    min.is_some() || max.is_some(),
                    "payload range predicate requires min or max bound",
                )?;
                ensure(
                    min.is_none_or(f64::is_finite),
                    "payload range min must be finite",
                )?;
                ensure(
                    max.is_none_or(f64::is_finite),
                    "payload range max must be finite",
                )?;
                ensure(
                    !matches!((min, max), (Some(lo), Some(hi)) if lo > hi),
                    "payload range min cannot exceed max",
                )
            }
            Self::BoolEq { attribute, .. } => validate_payload_attr(attribute),
            Self::TagContainsAny { attribute, tags } | Self::TagContainsAll { attribute, tags } => {
                validate_payload_attr(attribute)?;
                ensure(
                    (1..=MAX_PAYLOAD_LIST_LEN).contains(&tags.len()),
                    "payload TagContainsAny must contain 1..=1024 tags",
                )?;
                tags.iter().try_for_each(|tag| {
                    ensure(
                        (1..=MAX_PAYLOAD_STR_BYTES).contains(&tag.len()),
                        "payload tag must be 1..=4096 UTF-8 bytes",
                    )
                })
            }
            Self::And(preds) | Self::Or(preds) => {
                ensure(
                    (1..=MAX_PAYLOAD_LIST_LEN).contains(&preds.len()),
                    "boolean predicate list must contain 1..=1024 predicates",
                )?;
                preds.iter().try_for_each(|p| p.validate_inner(depth + 1))
            }
        }
    }
}

fn validate_payload_attr(attribute: &str) -> Result<()> {
    const { assert!(MAX_SCHEMA_ATTR_NAME_BYTES == 255) };
    validate_schema_attr_name(
        attribute,
        "payload attribute name must be 1..=255 UTF-8 bytes",
    )
}

/// Score fusion strategy combining dense and sparse ranking lists.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum FusionStrategy {
    Rrf {
        k: u32,
    },
    WeightedLinear {
        dense_weight: f32,
        sparse_weight: f32,
    },
}

impl FusionStrategy {
    pub fn validate(&self) -> Result<()> {
        match *self {
            Self::Rrf { k } => ensure(
                (1..=MAX_RRF_K).contains(&k),
                "RRF k must be within 1..=10000",
            ),
            Self::WeightedLinear {
                dense_weight,
                sparse_weight,
            } => ensure(
                dense_weight.is_finite()
                    && sparse_weight.is_finite()
                    && dense_weight >= 0.0
                    && sparse_weight >= 0.0
                    && dense_weight + sparse_weight > 0.0,
                "weighted linear fusion weights must be finite, non-negative, and sum > 0.0",
            ),
        }
    }
}

/// Query execution strategy selected by the cost-based optimizer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExecutionPath {
    DenseOnly,
    SparseWand,
    HybridRrf,
    HybridLinear,
    PayloadPreFilterExact,
    PostFilterIvfBitmap,
    MultiVectorMaxSim,
}

/// Optimizer plan metadata optionally returned when `explain` is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryPlanInfo {
    pub execution_path: ExecutionPath,
    pub estimated_candidates: u64,
    pub selectivity_bps: u16,
}

impl QueryPlanInfo {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.selectivity_bps <= 10_000,
            "selectivity_bps must be within 0..=10000",
        )
    }
}

const fn default_top_k() -> usize {
    10
}

const fn default_rrf_fusion() -> FusionStrategy {
    FusionStrategy::Rrf { k: 60 }
}

/// Hybrid dense + sparse (BM25/SPLADE) + payload-filtered search request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HybridQueryReq {
    #[serde(default)]
    pub table_id: TableId,
    #[serde(default)]
    pub dense_index: Option<String>,
    #[serde(default)]
    pub dense_vector: Option<Vec<f32>>,
    #[serde(default)]
    pub sparse_index: Option<String>,
    #[serde(default)]
    pub sparse_vector: Option<Vec<(u32, f32)>>,
    #[serde(default)]
    pub text_query: Option<String>,
    #[serde(default = "default_rrf_fusion")]
    pub fusion: FusionStrategy,
    #[serde(default)]
    pub payload_filter: Option<PayloadPredicate>,
    #[serde(default = "default_top_k", with = "crate::binary_serde::usize_u32")]
    pub top_k: usize,
    #[serde(default, with = "crate::binary_serde::opt_usize_u32")]
    pub nprobe: Option<usize>,
    #[serde(default, with = "crate::binary_serde::opt_usize_u32")]
    pub ef_search: Option<usize>,
    #[serde(default)]
    pub consistent_read: bool,
    #[serde(default = "default_true")]
    pub include_item: bool,
    #[serde(default)]
    pub explain: bool,
}

pub fn validate_query_text(text: &str) -> Result<()> {
    ensure(
        !text.trim().is_empty() && text.len() <= MAX_TEXT_QUERY_BYTES,
        "text_query must be nonblank and at most 16384 UTF-8 bytes",
    )
}

impl HybridQueryReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        if let Some(idx) = &self.dense_index {
            validate_dynamo_identifier(
                idx,
                "dense index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
            )?;
        }
        if let Some(idx) = &self.sparse_index {
            validate_dynamo_identifier(
                idx,
                "sparse index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
            )?;
        }
        if let Some(vec) = &self.dense_vector {
            ensure(
                self.dense_index.is_some(),
                "dense_index is required when dense_vector is provided",
            )?;
            validate_dense_query_vec(
                vec,
                "dense query vector dimension must be within 1..=16384",
                "dense query vector must contain only finite f32 values",
            )?;
        }
        if let Some(sv) = &self.sparse_vector {
            ensure(
                self.sparse_index.is_some(),
                "sparse_index is required when sparse_vector is provided",
            )?;
            validate_sparse_vector(sv)?;
        }
        if let Some(tq) = &self.text_query {
            ensure(
                self.sparse_index.is_some(),
                "sparse_index is required when text_query is provided",
            )?;
            validate_query_text(tq)?;
        }
        ensure(
            self.dense_vector.is_some()
                || self.sparse_vector.is_some()
                || self.text_query.is_some(),
            "hybrid query requires dense_vector, sparse_vector, or text_query",
        )?;
        self.fusion.validate()?;
        self.payload_filter
            .as_ref()
            .map_or(Ok(()), PayloadPredicate::validate)?;
        validate_vector_search_bounds(self.top_k, self.nprobe)?;
        if let Some(ef) = self.ef_search {
            ensure(
                (1..=MAX_HYBRID_EF_SEARCH).contains(&ef),
                "ef_search must be within 1..=4096",
            )?;
        }
        Ok(())
    }
}

/// Fused search hit carrying optional item document and source dense/sparse ranks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HybridScoredItem {
    pub key: super::item::TableKey,
    pub item: Option<super::item::Item>,
    pub score: f32,
    pub dense_rank: Option<u32>,
    pub sparse_rank: Option<u32>,
}

/// Response from `VectorSearchPort::hybrid_query`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HybridQueryResp {
    pub items: Vec<HybridScoredItem>,
    pub plan: Option<QueryPlanInfo>,
}

/// ColBERT late-interaction (`MaxSim`) multi-vector query request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MultiVectorQueryReq {
    #[serde(default)]
    pub table_id: TableId,
    pub index_name: String,
    pub query_vectors: Vec<Vec<f32>>,
    #[serde(default)]
    pub payload_filter: Option<PayloadPredicate>,
    #[serde(default = "default_top_k", with = "crate::binary_serde::usize_u32")]
    pub top_k: usize,
    #[serde(default)]
    pub consistent_read: bool,
    #[serde(default = "default_true")]
    pub include_item: bool,
    #[serde(default)]
    pub explain: bool,
}

impl MultiVectorQueryReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        validate_dynamo_identifier(
            &self.index_name,
            "multi-vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_multi_vector(&self.query_vectors)?;
        self.payload_filter
            .as_ref()
            .map_or(Ok(()), PayloadPredicate::validate)?;
        validate_vector_search_bounds(self.top_k, None)
    }
}

/// Response from `VectorSearchPort::multi_vector_query`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MultiVectorQueryResp {
    pub items: Vec<ScoredTableItem>,
    pub plan: Option<QueryPlanInfo>,
}
