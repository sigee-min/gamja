//! Hybrid sparse+dense query, payload filter predicate, query plan, and multi-vector DTOs.

use super::{
    dto::{MAX_VECTOR_NPROBE, MAX_VECTOR_TOP_K, VectorSearchHit},
    item::{validate_multi_vector, validate_sparse_vector},
    schema::{
        MAX_SCHEMA_ATTR_NAME_BYTES, MAX_VECTOR_DIMENSION, PayloadFieldType, TableId,
        validate_dynamo_identifier, validate_schema_attr_name,
    },
};
use crate::serde_defaults::default_true;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum UTF-8 byte length of a string literal inside a `PayloadPredicate`.
pub const MAX_PAYLOAD_STR_BYTES: usize = 4096;

/// Maximum number of elements in `PayloadPredicate::{In, TagContainsAny, And, Or}`.
pub const MAX_PAYLOAD_LIST_LEN: usize = 1024;

/// Maximum recursive nesting depth for `PayloadPredicate::{And, Or}`.
pub const MAX_PAYLOAD_PREDICATE_DEPTH: usize = 16;

/// Maximum UTF-8 byte length of a `HybridQueryReq::text_query`.
pub const MAX_TEXT_QUERY_BYTES: usize = 16_384;

/// Maximum `k` smoothing parameter for Reciprocal Rank Fusion (`Rrf`).
pub const MAX_RRF_K: u32 = 10_000;

/// Maximum `ef_search` beam width parameter for graph-based dense search.
pub const MAX_HYBRID_EF_SEARCH: usize = 4096;

/// Scored table item returned by vector and multi-vector search queries.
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

    /// Validate string length bounds, tag sets, and finite floating-point representation.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Keyword(s) => {
                if s.len() > MAX_PAYLOAD_STR_BYTES {
                    return Err(Error::InvalidArgument(
                        "payload keyword value exceeds 4096 bytes".into(),
                    ));
                }
                Ok(())
            }
            Self::Int(_) | Self::Bool(_) => Ok(()),
            Self::Float(f) => {
                if !f.is_finite() {
                    return Err(Error::InvalidArgument(
                        "payload float value must be finite".into(),
                    ));
                }
                Ok(())
            }
            Self::TagSet(tags) => {
                if tags.len() > MAX_PAYLOAD_LIST_LEN {
                    return Err(Error::InvalidArgument(
                        "payload TagSet exceeds 1024 tags".into(),
                    ));
                }
                for tag in tags {
                    if tag.len() > MAX_PAYLOAD_STR_BYTES {
                        return Err(Error::InvalidArgument(
                            "payload tag exceeds 4096 bytes".into(),
                        ));
                    }
                }
                Ok(())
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
        if depth >= MAX_PAYLOAD_PREDICATE_DEPTH {
            return Err(Error::InvalidArgument(
                "payload predicate exceeds max nesting depth of 16".into(),
            ));
        }
        match self {
            Self::Eq { attribute, value } => {
                validate_payload_attr(attribute)?;
                value.validate()
            }
            Self::In { attribute, values } => {
                validate_payload_attr(attribute)?;
                if values.is_empty() || values.len() > MAX_PAYLOAD_LIST_LEN {
                    return Err(Error::InvalidArgument(
                        "payload IN predicate must contain 1..=1024 values".into(),
                    ));
                }
                for v in values {
                    v.validate()?;
                }
                Ok(())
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
                if min.is_none() && max.is_none() {
                    return Err(Error::InvalidArgument(
                        "payload range predicate requires min or max bound".into(),
                    ));
                }
                if let Some(lo) = min
                    && !lo.is_finite()
                {
                    return Err(Error::InvalidArgument(
                        "payload range min must be finite".into(),
                    ));
                }
                if let Some(hi) = max
                    && !hi.is_finite()
                {
                    return Err(Error::InvalidArgument(
                        "payload range max must be finite".into(),
                    ));
                }
                if let (Some(lo), Some(hi)) = (min, max)
                    && lo > hi
                {
                    return Err(Error::InvalidArgument(
                        "payload range min cannot exceed max".into(),
                    ));
                }
                Ok(())
            }
            Self::BoolEq { attribute, .. } => validate_payload_attr(attribute),
            Self::TagContainsAny { attribute, tags } | Self::TagContainsAll { attribute, tags } => {
                validate_payload_attr(attribute)?;
                if tags.is_empty() || tags.len() > MAX_PAYLOAD_LIST_LEN {
                    return Err(Error::InvalidArgument(
                        "payload TagContainsAny must contain 1..=1024 tags".into(),
                    ));
                }
                for tag in tags {
                    if tag.is_empty() || tag.len() > MAX_PAYLOAD_STR_BYTES {
                        return Err(Error::InvalidArgument(
                            "payload tag must be 1..=4096 UTF-8 bytes".into(),
                        ));
                    }
                }
                Ok(())
            }
            Self::And(preds) | Self::Or(preds) => {
                if preds.is_empty() || preds.len() > MAX_PAYLOAD_LIST_LEN {
                    return Err(Error::InvalidArgument(
                        "boolean predicate list must contain 1..=1024 predicates".into(),
                    ));
                }
                for pred in preds {
                    pred.validate_inner(depth + 1)?;
                }
                Ok(())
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
    /// Validate smoothing parameter `k` or non-negative finite linear weights.
    pub fn validate(&self) -> Result<()> {
        match *self {
            Self::Rrf { k } => {
                if k == 0 || k > MAX_RRF_K {
                    return Err(Error::InvalidArgument(
                        "RRF k must be within 1..=10000".into(),
                    ));
                }
                Ok(())
            }
            Self::WeightedLinear {
                dense_weight,
                sparse_weight,
            } => {
                if !dense_weight.is_finite()
                    || !sparse_weight.is_finite()
                    || dense_weight < 0.0
                    || sparse_weight < 0.0
                    || dense_weight + sparse_weight <= 0.0
                {
                    return Err(Error::InvalidArgument(
                        "weighted linear fusion weights must be finite, non-negative, and sum > 0.0".into(),
                    ));
                }
                Ok(())
            }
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
    /// Validate basis-points selectivity range (`0..=10_000`).
    pub fn validate(&self) -> Result<()> {
        if self.selectivity_bps > 10_000 {
            return Err(Error::InvalidArgument(
                "selectivity_bps must be within 0..=10000".into(),
            ));
        }
        Ok(())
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

impl HybridQueryReq {
    /// Validate table, index identifiers, dense/sparse vectors, text query, fusion, and bounds.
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
            if self.dense_index.is_none() {
                return Err(Error::InvalidArgument(
                    "dense_index is required when dense_vector is provided".into(),
                ));
            }
            if vec.is_empty() || vec.len() > MAX_VECTOR_DIMENSION as usize {
                return Err(Error::InvalidArgument(
                    "dense query vector dimension must be within 1..=16384".into(),
                ));
            }
            if vec.iter().any(|x| !x.is_finite()) {
                return Err(Error::InvalidArgument(
                    "dense query vector must contain only finite f32 values".into(),
                ));
            }
        }
        if let Some(sv) = &self.sparse_vector {
            if self.sparse_index.is_none() {
                return Err(Error::InvalidArgument(
                    "sparse_index is required when sparse_vector is provided".into(),
                ));
            }
            validate_sparse_vector(sv)?;
        }
        if let Some(tq) = &self.text_query {
            if self.sparse_index.is_none() {
                return Err(Error::InvalidArgument(
                    "sparse_index is required when text_query is provided".into(),
                ));
            }
            if tq.is_empty() || tq.len() > MAX_TEXT_QUERY_BYTES {
                return Err(Error::InvalidArgument(
                    "text_query must be 1..=16384 UTF-8 bytes".into(),
                ));
            }
        }
        if self.dense_vector.is_none() && self.sparse_vector.is_none() && self.text_query.is_none()
        {
            return Err(Error::InvalidArgument(
                "hybrid query requires dense_vector, sparse_vector, or text_query".into(),
            ));
        }
        self.fusion.validate()?;
        if let Some(filter) = &self.payload_filter {
            filter.validate()?;
        }
        if self.top_k == 0 || self.top_k > MAX_VECTOR_TOP_K {
            return Err(Error::InvalidArgument(
                "top_k must be within 1..=1024".into(),
            ));
        }
        if let Some(nprobe) = self.nprobe
            && (nprobe == 0 || nprobe > MAX_VECTOR_NPROBE)
        {
            return Err(Error::InvalidArgument(
                "nprobe must be within 1..=1024".into(),
            ));
        }
        if let Some(ef) = self.ef_search
            && (ef == 0 || ef > MAX_HYBRID_EF_SEARCH)
        {
            return Err(Error::InvalidArgument(
                "ef_search must be within 1..=4096".into(),
            ));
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
    /// Validate table, index name, token matrix dimensions, payload filter, and `top_k`.
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        validate_dynamo_identifier(
            &self.index_name,
            "multi-vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_multi_vector(&self.query_vectors)?;
        if let Some(filter) = &self.payload_filter {
            filter.validate()?;
        }
        if self.top_k == 0 || self.top_k > MAX_VECTOR_TOP_K {
            return Err(Error::InvalidArgument(
                "top_k must be within 1..=1024".into(),
            ));
        }
        Ok(())
    }
}

/// Response from `VectorSearchPort::multi_vector_query`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MultiVectorQueryResp {
    pub items: Vec<ScoredTableItem>,
    pub plan: Option<QueryPlanInfo>,
}
