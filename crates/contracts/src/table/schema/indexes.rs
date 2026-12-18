//! Vector, sparse, payload, and multi-vector search index specifications.

use super::identifiers::{
    MAX_MULTI_VECTOR_DIMENSION, MAX_VECTOR_DIMENSION, MAX_VECTOR_NLIST, validate_dynamo_identifier,
    validate_schema_attr_name,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Similarity metric used for approximate and exact vector ranking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DistanceMetric {
    /// Squared Euclidean distance (`sum((a[i] - b[i])^2)`). Smaller is closer.
    L2 = 0,
    /// Cosine distance (`1.0 - cosine_similarity(a, b)`). Smaller is closer.
    Cosine = 1,
    /// Negative inner product (`-dot(a, b)`). Smaller means higher inner product.
    Dot = 2,
}

impl Serialize for DistanceMetric {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(match self {
                Self::L2 => "L2",
                Self::Cosine => "Cosine",
                Self::Dot => "Dot",
            })
        } else {
            s.serialize_u8(match self {
                Self::Cosine => 0,
                Self::Dot => 1,
                Self::L2 => 2,
            })
        }
    }
}

impl<'de> Deserialize<'de> for DistanceMetric {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        if d.is_human_readable() {
            match String::deserialize(d)?.as_str() {
                "L2" => Ok(Self::L2),
                "Cosine" => Ok(Self::Cosine),
                "Dot" => Ok(Self::Dot),
                other => Err(serde::de::Error::custom(format!(
                    "unknown distance metric '{other}'"
                ))),
            }
        } else {
            match u8::deserialize(d)? {
                0 => Ok(Self::Cosine),
                1 => Ok(Self::Dot),
                2 => Ok(Self::L2),
                _ => Err(serde::de::Error::custom("unknown distance metric tag")),
            }
        }
    }
}

impl DistanceMetric {
    /// Decodes a metric tag byte, rejecting unknown values fail-closed.
    pub fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::L2),
            1 => Ok(Self::Cosine),
            2 => Ok(Self::Dot),
            _ => Err(Error::Corruption(
                format!("unknown distance metric tag {tag}").into(),
            )),
        }
    }
}

impl FromStr for DistanceMetric {
    type Err = Error;

    fn from_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cosine" => Ok(Self::Cosine),
            "dot" => Ok(Self::Dot),
            "l2" | "euclidean" => Ok(Self::L2),
            _ => Err(Error::InvalidArgument(
                format!("unsupported distance metric '{raw}'").into(),
            )),
        }
    }
}

/// Vector quantization representation stored inside IVF posting lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum QuantizationKind {
    Float32 = 0,
    Float16 = 1,
    Int8Scalar = 2,
    RaBitQ4 = 3,
}

impl QuantizationKind {
    /// Decodes a quantizer tag byte, rejecting unknown values fail-closed.
    pub fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Float32),
            1 => Ok(Self::Float16),
            2 => Ok(Self::Int8Scalar),
            3 => Ok(Self::RaBitQ4),
            _ => Err(Error::Corruption(
                format!("unknown quantizer kind tag {tag}").into(),
            )),
        }
    }
}

impl FromStr for QuantizationKind {
    type Err = Error;

    fn from_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "float32" | "exactf32" | "f32" => Ok(Self::Float32),
            "float16" | "f16" => Ok(Self::Float16),
            "int8" | "int8scalar" | "int8_scalar" => Ok(Self::Int8Scalar),
            "rabitq4" | "rabitq" => Ok(Self::RaBitQ4),
            _ => Err(Error::InvalidArgument(
                format!("unsupported vector quantization '{raw}'").into(),
            )),
        }
    }
}

/// Compression mode alias used by dense and multi-vector index specifications.
pub type VectorCompression = QuantizationKind;

/// Scoring metric used by a sparse inverted index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SparseMetric {
    Bm25 { k1_millis: u16, b_millis: u16 },
    DotProduct,
}

/// Tokenization mode used when indexing sparse / text attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SparseTokenizerMode {
    UnicodeWordCjk2Gram,
    PreTokenizedSparse,
}

/// Specification of a sparse (BM25 / SPLADE) inverted index bound to a table attribute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SparseIndexSpec {
    pub name: String,
    pub attribute: String,
    pub metric: SparseMetric,
    pub tokenizer: SparseTokenizerMode,
}

impl SparseIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "sparse index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.attribute,
            "sparse attribute name must be 1..=255 UTF-8 bytes",
        )?;
        if let SparseMetric::Bm25 { b_millis, .. } = self.metric
            && b_millis > 1000
        {
            return Err(Error::InvalidArgument(
                "BM25 b_millis must be within 0..=1000".into(),
            ));
        }
        Ok(())
    }
}

/// Field type tracked by a non-PK payload inverted index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PayloadFieldType {
    Keyword,
    Numeric,
    Bool,
    TagSet,
}

/// Specification of a non-PK payload inverted index for filtered search.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PayloadIndexSpec {
    pub name: String,
    pub attribute: String,
    pub field_type: PayloadFieldType,
}

impl PayloadIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "payload index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.attribute,
            "payload attribute name must be 1..=255 UTF-8 bytes",
        )
    }
}

/// Specification of a multi-vector (ColBERT `MaxSim`) index bound to an `MV` attribute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MultiVectorIndexSpec {
    pub name: String,
    pub attribute: String,
    pub dimensions: u16,
    pub metric: DistanceMetric,
    pub compression: VectorCompression,
}

impl MultiVectorIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "multi-vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.attribute,
            "multi-vector attribute name must be 1..=255 UTF-8 bytes",
        )?;
        if self.dimensions == 0 || self.dimensions > MAX_MULTI_VECTOR_DIMENSION {
            return Err(Error::InvalidArgument(
                "multi-vector dimensions must be within 1..=4096".into(),
            ));
        }
        Ok(())
    }
}

/// Specification of a native IVF-quantized vector index bound to a table attribute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VectorIndexSpec {
    pub name: String,
    pub vector_attr: String,
    pub dimension: u16,
    pub metric: DistanceMetric,
    pub quantization: QuantizationKind,
    pub nlist: u16,
}

impl VectorIndexSpec {
    pub fn validate(&self) -> Result<()> {
        validate_dynamo_identifier(
            &self.name,
            "vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        validate_schema_attr_name(
            &self.vector_attr,
            "vector attribute name must be 1..=255 UTF-8 bytes",
        )?;
        if self.dimension == 0 || self.dimension > MAX_VECTOR_DIMENSION {
            return Err(Error::InvalidArgument(
                "vector dimension must be within 1..=16384".into(),
            ));
        }
        if self.nlist == 0 || self.nlist > MAX_VECTOR_NLIST {
            return Err(Error::InvalidArgument(
                "vector index nlist must be within 1..=16384".into(),
            ));
        }
        Ok(())
    }
}
