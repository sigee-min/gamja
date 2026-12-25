//! Vector, sparse, payload, and multi-vector search index specifications.

use super::super::ensure;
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
        let mut buf = [0u8; 16];
        match upper_key(raw, &mut buf) {
            b"COSINE" | b"MAXSIM_COSINE" => Ok(Self::Cosine),
            b"DOT" | b"MAXSIM_DOT" => Ok(Self::Dot),
            b"L2" | b"EUCLIDEAN" => Ok(Self::L2),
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
        let mut buf = [0u8; 16];
        match upper_key(raw, &mut buf) {
            b"FLOAT32" | b"EXACTF32" | b"F32" => Ok(Self::Float32),
            b"FLOAT16" | b"F16" => Ok(Self::Float16),
            b"INT8" | b"INT8SCALAR" | b"INT8_SCALAR" => Ok(Self::Int8Scalar),
            b"RABITQ4" | b"RABITQ" => Ok(Self::RaBitQ4),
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

impl SparseMetric {
    pub fn bm25(k1_millis: Option<u16>, b_millis: Option<u16>) -> Self {
        Self::Bm25 {
            k1_millis: k1_millis.unwrap_or(1200),
            b_millis: b_millis.unwrap_or(750),
        }
    }

    pub fn parse_tag(raw: &str) -> Result<Self> {
        let mut buf = [0u8; 16];
        match upper_key(raw, &mut buf) {
            b"BM25" => Ok(Self::bm25(None, None)),
            b"DOT_PRODUCT" | b"DOTPRODUCT" | b"DOT" | b"SPLADE" => Ok(Self::DotProduct),
            _ => Err(unsupported("SparseMetric", raw)),
        }
    }
}

/// Tokenization mode used when indexing sparse / text attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SparseTokenizerMode {
    UnicodeWordCjk2Gram,
    PreTokenizedSparse,
}

impl SparseTokenizerMode {
    pub fn parse(raw: &str) -> Result<Self> {
        let mut buf = [0u8; 24];
        match upper_key(raw, &mut buf) {
            b"UNICODE_WORD_CJK_2GRAM"
            | b"UNICODEWORDCJK2GRAM"
            | b"CJK_2GRAM"
            | b"UNICODE"
            | b"CJK"
            | b"TEXT"
            | b"STANDARD" => Ok(Self::UnicodeWordCjk2Gram),
            b"PRE_TOKENIZED_SPARSE"
            | b"PRETOKENIZEDSPARSE"
            | b"PRE_TOKENIZED"
            | b"PRETOKENIZED"
            | b"SPARSE"
            | b"WHITESPACE" => Ok(Self::PreTokenizedSparse),
            _ => Err(unsupported("SparseTokenizerMode", raw)),
        }
    }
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
    pub fn build(
        name: impl Into<String>,
        attribute: impl Into<String>,
        metric: SparseMetric,
        tokenizer: Option<&str>,
    ) -> Result<Self> {
        Ok(Self {
            tokenizer: tokenizer.map_or(
                Ok(SparseTokenizerMode::UnicodeWordCjk2Gram),
                SparseTokenizerMode::parse,
            )?,
            name: name.into(),
            attribute: attribute.into(),
            metric,
        })
    }

    pub fn validate(&self) -> Result<()> {
        validate_index_name_and_attr(
            &self.name,
            "sparse index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
            &self.attribute,
            "sparse attribute name must be 1..=255 UTF-8 bytes",
        )?;
        match self.metric {
            SparseMetric::Bm25 { b_millis, .. } => {
                ensure(b_millis <= 1000, "BM25 b_millis must be within 0..=1000")
            }
            SparseMetric::DotProduct => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PayloadFieldType {
    Keyword,
    Numeric,
    Bool,
    TagSet,
}

impl PayloadFieldType {
    pub fn parse(raw: &str) -> Result<Self> {
        let mut buf = [0u8; 16];
        match upper_key(raw, &mut buf) {
            b"KEYWORD" => Ok(Self::Keyword),
            b"NUMERIC" | b"NUMBER" | b"INTEGER" | b"FLOAT" => Ok(Self::Numeric),
            b"BOOL" | b"BOOLEAN" => Ok(Self::Bool),
            b"TAG_SET" | b"TAGSET" | b"TAGS" => Ok(Self::TagSet),
            _ => Err(unsupported("PayloadFieldType", raw)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PayloadIndexSpec {
    pub name: String,
    pub attribute: String,
    pub field_type: PayloadFieldType,
}

impl PayloadIndexSpec {
    pub fn build(
        name: impl Into<String>,
        attribute: impl Into<String>,
        field_type: &str,
    ) -> Result<Self> {
        Ok(Self {
            field_type: PayloadFieldType::parse(field_type)?,
            name: name.into(),
            attribute: attribute.into(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        validate_index_name_and_attr(
            &self.name,
            "payload index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
            &self.attribute,
            "payload attribute name must be 1..=255 UTF-8 bytes",
        )
    }
}

/// Pins the source without copying the bucket record into an index description.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddingSource {
    pub policy_id: String,
    version: [u8; 32],
}

impl EmbeddingSource {
    pub fn from_policy(p: &crate::auto_rag::AutoRagPolicy) -> Result<Self> {
        let bytes =
            serde_json::to_vec(&(&p.source_bucket, &p.source_owner)).map_err(Error::backend)?;
        Ok(Self {
            policy_id: p.policy_id.clone(),
            version: model::crypto::sha256(&bytes),
        })
    }
}

/// The provider row is immutable. Its etag fences deletion and reuse of the same ID.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddingBinding {
    pub provider_id: String,
    pub provider_etag: String,
    pub generation: u64,
    pub source: Option<EmbeddingSource>,
}

impl EmbeddingBinding {
    pub fn validate(&self) -> Result<()> {
        crate::embedding::validate_provider_id(&self.provider_id)?;
        ensure(
            self.provider_etag
                .parse::<crate::Ulid>()
                .is_ok_and(|tag| tag.to_u128() != 0),
            "invalid provider version",
        )?;
        if let Some(source) = &self.source {
            crate::auto_rag::validate_policy_id(&source.policy_id)?;
            ensure(source.version != [0; 32], "invalid source version")?;
        } else {
            ensure(
                self.generation == 0,
                "user index generation must start at zero",
            )?;
        }
        Ok(())
    }
}

// GJTB01 is positional, including inside catalog records. Tags 0..=2 are the
// original DistanceMetric bytes. Tag 3 introduces a complete bound index.
#[derive(Serialize, Deserialize)]
enum IndexMetric<B> {
    Cosine,
    Dot,
    L2,
    Bound(DistanceMetric, B),
}

macro_rules! vector_index {
    ($name:ident, $attr:ident, $dim:ident, $($field:ident : $ty:ty),+) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(remote = "Self")]
        pub struct $name {
            pub name: String,
            pub $attr: String,
            pub $dim: u16,
            pub metric: DistanceMetric,
            $(pub $field: $ty,)+
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub embedding: Option<EmbeddingBinding>,
        }
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    return Self::serialize(self, s);
                }
                let tag = match &self.embedding {
                    Some(b) => IndexMetric::Bound(self.metric, b),
                    None => match self.metric {
                        DistanceMetric::Cosine => IndexMetric::Cosine,
                        DistanceMetric::Dot => IndexMetric::Dot,
                        DistanceMetric::L2 => IndexMetric::L2,
                    }
                };
                (&self.name, &self.$attr, self.$dim, tag, $(self.$field),+).serialize(s)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                if d.is_human_readable() {
                    return Self::deserialize(d);
                }
                let (name, $attr, $dim, tag, $($field),+) =
                    <(String, String, u16, IndexMetric<EmbeddingBinding>, $($ty),+)>::deserialize(d)?;
                let (metric, embedding) = match tag {
                    IndexMetric::Cosine => (DistanceMetric::Cosine, None),
                    IndexMetric::Dot => (DistanceMetric::Dot, None),
                    IndexMetric::L2 => (DistanceMetric::L2, None),
                    IndexMetric::Bound(m, b) => (m, Some(b)),
                };
                Ok(Self { name, $attr, $dim, metric, $($field,)+ embedding })
            }
        }
    }
}
vector_index!(MultiVectorIndexSpec, attribute, dimensions, compression: VectorCompression);
vector_index!(VectorIndexSpec, vector_attr, dimension, quantization: QuantizationKind, nlist: u16);

impl MultiVectorIndexSpec {
    pub fn build(
        name: impl Into<String>,
        attribute: impl Into<String>,
        dimensions: u16,
        metric: Option<&str>,
        default_metric: DistanceMetric,
        compression: Option<&str>,
        default_compression: QuantizationKind,
    ) -> Result<Self> {
        Ok(Self {
            embedding: None,
            metric: metric.map_or(Ok(default_metric), str::parse)?,
            compression: compression.map_or(Ok(default_compression), str::parse)?,
            name: name.into(),
            attribute: attribute.into(),
            dimensions,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(binding) = &self.embedding {
            binding.validate()?;
        }
        validate_index_name_and_attr(
            &self.name,
            "multi-vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
            &self.attribute,
            "multi-vector attribute name must be 1..=255 UTF-8 bytes",
        )?;
        ensure(
            (1..=MAX_MULTI_VECTOR_DIMENSION).contains(&self.dimensions),
            "multi-vector dimensions must be within 1..=4096",
        )
    }
}

impl VectorIndexSpec {
    pub fn build(
        name: impl Into<String>,
        vector_attr: impl Into<String>,
        dimension: u16,
        metric: Option<&str>,
        quantization: Option<&str>,
        default_quantization: QuantizationKind,
        nlist: Option<u16>,
    ) -> Result<Self> {
        Ok(Self {
            embedding: None,
            metric: metric.map_or(Ok(DistanceMetric::Cosine), str::parse)?,
            quantization: quantization.map_or(Ok(default_quantization), str::parse)?,
            name: name.into(),
            vector_attr: vector_attr.into(),
            dimension,
            nlist: nlist.unwrap_or(16),
        })
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(binding) = &self.embedding {
            binding.validate()?;
        }
        validate_index_name_and_attr(
            &self.name,
            "vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
            &self.vector_attr,
            "vector attribute name must be 1..=255 UTF-8 bytes",
        )?;
        ensure(
            (1..=MAX_VECTOR_DIMENSION).contains(&self.dimension),
            "vector dimension must be within 1..=16384",
        )?;
        ensure(
            (1..=MAX_VECTOR_NLIST).contains(&self.nlist),
            "vector index nlist must be within 1..=16384",
        )
    }
}

fn upper_key<'a, const N: usize>(raw: &str, buf: &'a mut [u8; N]) -> &'a [u8] {
    let t = raw.trim().as_bytes();
    if t.len() > N {
        return b"";
    }
    for (dst, &b) in buf.iter_mut().zip(t) {
        *dst = b.to_ascii_uppercase();
    }
    &buf[..t.len()]
}

fn unsupported(kind: &str, raw: &str) -> Error {
    Error::InvalidArgument(
        format!("unsupported {kind} '{}'", raw.trim().to_ascii_uppercase()).into(),
    )
}

fn validate_index_name_and_attr(
    name: &str,
    name_err: &'static str,
    attr: &str,
    attr_err: &'static str,
) -> Result<()> {
    validate_dynamo_identifier(name, name_err)?;
    validate_schema_attr_name(attr, attr_err)
}
