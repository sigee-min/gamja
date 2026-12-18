//! Attribute values, items, key scalars, and composite primary/sort key encoding.

pub use super::number::{
    CanonicalNumber, MAX_NUMBER_EXPONENT, MAX_NUMBER_STR_BYTES, cmp_number_str,
    encode_canonical_number,
};
use super::{
    order_key::encode_escaped_bytes,
    schema::{AttributeType, KeySchema, MAX_VECTOR_DIMENSION},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashSet},
};

/// Maximum recursive nesting depth for `AttributeValue::L` and `AttributeValue::M`.
pub const MAX_ATTRIBUTE_DEPTH: usize = 32;

/// Maximum logical item size in bytes (matching DynamoDB 400 KiB limit).
/// Maximum encoded logical size of a single user-owned table item (`400 KiB`).
pub const MAX_ITEM_BYTES: usize = 400 * 1024;

/// Maximum encoded logical size of a `PlatformManaged` system table item (`16 MiB`).
pub const MAX_PLATFORM_ITEM_BYTES: usize = 16 * 1024 * 1024;

/// Maximum length in bytes of a single attribute name inside an `Item` or `M`.
pub const MAX_ITEM_ATTR_NAME_BYTES: usize = 4096;

/// Maximum number of elements in a list, map, set, or vector attribute.
pub const MAX_COLLECTION_LEN: usize = 16_384;

/// Maximum number of `(term_id, weight)` entries in `AttributeValue::SparseVector`.
pub const MAX_SPARSE_TERMS: usize = 16_384;

/// Maximum number of token embeddings in `AttributeValue::MultiVector`.
pub const MAX_MULTI_VECTOR_TOKENS: usize = 2_048;

/// Maximum per-token embedding dimension in `AttributeValue::MultiVector`.
pub const MAX_MULTI_VECTOR_DIM: usize = 4096;

/// Maximum encoded partition key length in bytes.
pub const MAX_PARTITION_KEY_BYTES: usize = 2048;

/// Maximum encoded sort key length in bytes.
pub const MAX_SORT_KEY_BYTES: usize = 1024;

/// DynamoDB-compatible attribute value extended with dense (`V`), sparse (`SV`), and multi-vector (`MV`) embeddings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AttributeValue {
    S(String),
    N(String),
    B(#[serde(with = "crate::binary_serde::raw_bytes")] Vec<u8>),
    Bool(bool),
    Null,
    L(Vec<AttributeValue>),
    M(BTreeMap<String, AttributeValue>),
    Ss(Vec<String>),
    Ns(Vec<String>),
    Bs(#[serde(with = "crate::binary_serde::vec_raw_bytes")] Vec<Vec<u8>>),
    V(Vec<f32>),
    #[serde(rename = "SV")]
    SparseVector(Vec<(u32, f32)>),
    #[serde(rename = "MV")]
    MultiVector(Vec<Vec<f32>>),
}

/// Top-level item document keyed by attribute name.
pub type Item = BTreeMap<String, AttributeValue>;

impl AttributeValue {
    /// Validate recursion depth, number syntax, finite vector elements, and 400 KiB byte size bounds.
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    /// Validate recursion depth, number syntax, finite vector elements, and an explicit item byte cap.
    pub fn validate_with_limit(&self, max_bytes: usize) -> Result<()> {
        let mut total_bytes = 0usize;
        self.validate_inner(0, &mut total_bytes, max_bytes)
    }

    pub(crate) fn validate_inner(
        &self,
        depth: usize,
        total_bytes: &mut usize,
        max_bytes: usize,
    ) -> Result<()> {
        if depth >= MAX_ATTRIBUTE_DEPTH {
            return Err(Error::InvalidArgument(
                "attribute value exceeds max nesting depth of 32".into(),
            ));
        }
        match self {
            Self::S(s) => add_bytes(total_bytes, s.len(), max_bytes)?,
            Self::N(n) => {
                CanonicalNumber::parse(n)?;
                add_bytes(total_bytes, n.len(), max_bytes)?;
            }
            Self::B(b) => add_bytes(total_bytes, b.len(), max_bytes)?,
            Self::Bool(_) | Self::Null => add_bytes(total_bytes, 1, max_bytes)?,
            Self::L(items) => {
                check_collection_len(items.len())?;
                add_bytes(total_bytes, 4, max_bytes)?;
                for elem in items {
                    elem.validate_inner(depth + 1, total_bytes, max_bytes)?;
                }
            }
            Self::M(map) => Self::validate_map_inner(map, depth, total_bytes, max_bytes)?,
            Self::Ss(set) => {
                validate_unique_set(set, |s| add_bytes(total_bytes, s.len(), max_bytes))?
            }
            Self::Ns(set) => {
                if set.is_empty() || set.len() > MAX_COLLECTION_LEN {
                    return Err(Error::InvalidArgument(
                        "number set must contain 1..=16384 elements".into(),
                    ));
                }
                let mut seen = HashSet::with_capacity(set.len());
                for raw in set {
                    let parsed = CanonicalNumber::parse(raw)?;
                    add_bytes(total_bytes, raw.len(), max_bytes)?;
                    if !seen.insert(parsed) {
                        return Err(Error::InvalidArgument(
                            "duplicate value in number set".into(),
                        ));
                    }
                }
            }
            Self::Bs(set) => {
                validate_unique_set(set, |b| add_bytes(total_bytes, b.len(), max_bytes))?
            }
            Self::V(vec) => {
                if vec.is_empty() || vec.len() > MAX_VECTOR_DIMENSION as usize {
                    return Err(Error::InvalidArgument(
                        "vector attribute dimension must be within 1..=16384".into(),
                    ));
                }
                if vec.iter().any(|x| !x.is_finite()) {
                    return Err(Error::InvalidArgument(
                        "vector attribute must contain only finite f32 values".into(),
                    ));
                }
                add_bytes(total_bytes, vec.len().saturating_mul(4), max_bytes)?;
            }
            Self::SparseVector(terms) => {
                validate_sparse_vector(terms)?;
                add_bytes(
                    total_bytes,
                    4usize.saturating_add(terms.len().saturating_mul(8)),
                    max_bytes,
                )?;
            }
            Self::MultiVector(tokens) => {
                validate_multi_vector(tokens)?;
                add_bytes(total_bytes, 4, max_bytes)?;
                for tok in tokens {
                    add_bytes(total_bytes, tok.len().saturating_mul(4), max_bytes)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn validate_map_inner(
        map: &BTreeMap<String, AttributeValue>,
        depth: usize,
        total_bytes: &mut usize,
        max_bytes: usize,
    ) -> Result<()> {
        if depth >= MAX_ATTRIBUTE_DEPTH {
            return Err(Error::InvalidArgument(
                "attribute value exceeds max nesting depth of 32".into(),
            ));
        }
        check_collection_len(map.len())?;
        add_bytes(total_bytes, 4, max_bytes)?;
        for (k, v) in map {
            validate_item_attr_name(k)?;
            add_bytes(total_bytes, k.len(), max_bytes)?;
            v.validate_inner(depth + 1, total_bytes, max_bytes)?;
        }
        Ok(())
    }

    pub fn as_key_scalar(&self, expected: AttributeType) -> Result<KeyScalar> {
        match (self, expected) {
            (Self::S(s), AttributeType::String) => {
                let scalar = KeyScalar::String(s.clone());
                scalar.validate()?;
                Ok(scalar)
            }
            (Self::N(n), AttributeType::Number) => {
                let scalar = KeyScalar::Number(n.clone());
                scalar.validate()?;
                Ok(scalar)
            }
            (Self::B(b), AttributeType::Binary) => {
                let scalar = KeyScalar::Binary(b.clone());
                scalar.validate()?;
                Ok(scalar)
            }
            _ => Err(Error::InvalidArgument(
                "attribute value does not match expected key attribute type".into(),
            )),
        }
    }
}

pub(crate) fn validate_sparse_vector(terms: &[(u32, f32)]) -> Result<()> {
    if terms.len() > MAX_SPARSE_TERMS {
        return Err(Error::InvalidArgument(
            "sparse vector exceeds maximum of 16384 terms".into(),
        ));
    }
    let mut prev_id: Option<u32> = None;
    for &(id, weight) in terms {
        if let Some(prev) = prev_id
            && id <= prev
        {
            return Err(Error::InvalidArgument(
                "sparse vector term IDs must be strictly ascending and unique".into(),
            ));
        }
        if !weight.is_finite() || weight <= 0.0 {
            return Err(Error::InvalidArgument(
                "sparse vector weights must be finite and > 0.0".into(),
            ));
        }
        prev_id = Some(id);
    }
    Ok(())
}

pub(crate) fn validate_multi_vector(tokens: &[Vec<f32>]) -> Result<()> {
    if tokens.is_empty() || tokens.len() > MAX_MULTI_VECTOR_TOKENS {
        return Err(Error::InvalidArgument(
            "multi-vector token count must be within 1..=2048".into(),
        ));
    }
    let Some(first) = tokens.first() else {
        return Err(Error::InvalidArgument(
            "multi-vector must be non-empty".into(),
        ));
    };
    let dim = first.len();
    if dim == 0 || dim > MAX_MULTI_VECTOR_DIM {
        return Err(Error::InvalidArgument(
            "multi-vector token dimension must be within 1..=4096".into(),
        ));
    }
    for tok in tokens {
        if tok.len() != dim {
            return Err(Error::InvalidArgument(
                "multi-vector token embeddings must have equal dimensions".into(),
            ));
        }
        if tok.iter().any(|x| !x.is_finite()) {
            return Err(Error::InvalidArgument(
                "multi-vector must contain only finite f32 values".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_item_attr_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_ITEM_ATTR_NAME_BYTES {
        return Err(Error::InvalidArgument(
            "item attribute name must be 1..=4096 UTF-8 bytes".into(),
        ));
    }
    Ok(())
}

/// Validate all attribute names, nesting depths, values, and the 400 KiB user item size bound.
pub fn validate_item(item: &Item) -> Result<()> {
    validate_item_with_limit(item, MAX_ITEM_BYTES)
}

/// Validate all attribute names, nesting depths, values, and an explicit item byte ceiling.
pub fn validate_item_with_limit(item: &Item, max_bytes: usize) -> Result<()> {
    validated_item_bytes(item, max_bytes).map(|_| ())
}

/// Validate an item against the byte ceiling and return its logical size.
pub fn validated_item_bytes(item: &Item, max_bytes: usize) -> Result<usize> {
    check_item_len(item.len())?;
    let mut total_bytes = 0usize;
    for (name, val) in item {
        validate_item_attr_name(name)?;
        add_bytes(&mut total_bytes, name.len(), max_bytes)?;
        val.validate_inner(0, &mut total_bytes, max_bytes)?;
    }
    Ok(total_bytes)
}

pub(super) fn check_item_len(len: usize) -> Result<()> {
    if len > MAX_COLLECTION_LEN {
        return Err(Error::InvalidArgument(
            format!("item attribute count exceeds {MAX_COLLECTION_LEN}").into(),
        ));
    }
    Ok(())
}

pub(super) fn add_bytes(total: &mut usize, delta: usize, max_bytes: usize) -> Result<()> {
    *total = total
        .checked_add(delta)
        .filter(|&sum| sum <= max_bytes)
        .ok_or_else(|| {
            if max_bytes == MAX_ITEM_BYTES {
                Error::InvalidArgument("item exceeds 400 KiB size bound".into())
            } else {
                Error::InvalidArgument(format!("item exceeds {max_bytes} byte size bound").into())
            }
        })?;
    Ok(())
}

pub(super) fn check_collection_len(len: usize) -> Result<()> {
    if len > MAX_COLLECTION_LEN {
        return Err(Error::InvalidArgument(
            format!("attribute collection exceeds {MAX_COLLECTION_LEN} elements").into(),
        ));
    }
    Ok(())
}

fn validate_unique_set<T: Eq + std::hash::Hash>(
    set: &[T],
    mut charge: impl FnMut(&T) -> Result<()>,
) -> Result<()> {
    if set.is_empty() || set.len() > MAX_COLLECTION_LEN {
        return Err(Error::InvalidArgument(
            "set attribute must contain 1..=16384 elements".into(),
        ));
    }
    let mut seen = HashSet::with_capacity(set.len());
    for elem in set {
        charge(elem)?;
        if !seen.insert(elem) {
            return Err(Error::InvalidArgument(
                "duplicate element in set attribute".into(),
            ));
        }
    }
    Ok(())
}

/// Scalar key component supporting string, canonical decimal number, and binary values.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyScalar {
    String(String),
    Number(String),
    Binary(#[serde(with = "crate::binary_serde::raw_bytes")] Vec<u8>),
}

/// A checked key component whose decimal representation is ready for encoding.
pub struct ValidatedKeyScalar<'a>(ValidatedKeyValue<'a>);

enum ValidatedKeyValue<'a> {
    String(&'a str),
    Number(CanonicalNumber),
    Binary(&'a [u8]),
}

impl ValidatedKeyScalar<'_> {
    /// Append the order-preserving, prefix-free encoding to an existing key buffer.
    pub fn append_order_key(&self, out: &mut Vec<u8>) {
        match &self.0 {
            ValidatedKeyValue::String(s) => {
                out.push(0x10);
                encode_escaped_bytes(s.as_bytes(), out);
            }
            ValidatedKeyValue::Number(n) => {
                out.push(0x20);
                n.encode_order_bytes(out);
            }
            ValidatedKeyValue::Binary(b) => {
                out.push(0x30);
                encode_escaped_bytes(b, out);
            }
        }
    }

    /// Return the order-preserving, prefix-free encoding.
    pub fn encode_order_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        self.append_order_key(&mut out);
        out
    }
}

impl KeyScalar {
    pub const fn kind(&self) -> AttributeType {
        match self {
            Self::String(_) => AttributeType::String,
            Self::Number(_) => AttributeType::Number,
            Self::Binary(_) => AttributeType::Binary,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.validated().map(|_| ())
    }

    /// Check scalar bounds and retain the parsed representation for encoding.
    pub fn validated(&self) -> Result<ValidatedKeyScalar<'_>> {
        let value = match self {
            Self::String(s) => {
                if s.len() > MAX_PARTITION_KEY_BYTES {
                    return Err(Error::InvalidArgument(
                        "string key exceeds 2048 bytes".into(),
                    ));
                }
                ValidatedKeyValue::String(s)
            }
            Self::Number(n) => ValidatedKeyValue::Number(CanonicalNumber::parse(n)?),
            Self::Binary(b) => {
                if b.len() > MAX_PARTITION_KEY_BYTES {
                    return Err(Error::InvalidArgument(
                        "binary key exceeds 2048 bytes".into(),
                    ));
                }
                ValidatedKeyValue::Binary(b)
            }
        };
        Ok(ValidatedKeyScalar(value))
    }

    pub fn to_attribute_value(&self) -> AttributeValue {
        match self {
            Self::String(s) => AttributeValue::S(s.clone()),
            Self::Number(n) => AttributeValue::N(n.clone()),
            Self::Binary(b) => AttributeValue::B(b.clone()),
        }
    }

    /// Encode into an order-preserving, prefix-free byte sequence.
    pub fn encode_order_key(&self) -> Result<Vec<u8>> {
        Ok(self.validated()?.encode_order_key())
    }

    /// Compare two `KeyScalar` values using canonical ordering (numeric order for `Number`).
    pub fn cmp_canonical(&self, other: &Self) -> Result<Ordering> {
        match (self, other) {
            (Self::String(a), Self::String(b)) => Ok(a.cmp(b)),
            (Self::Number(a), Self::Number(b)) => cmp_number_str(a, b),
            (Self::Binary(a), Self::Binary(b)) => Ok(a.cmp(b)),
            _ => Err(Error::InvalidArgument(
                "cannot compare key scalars of different types".into(),
            )),
        }
    }

    /// Return whether two `KeyScalar` values denote the same canonical key.
    pub fn eq_canonical(&self, other: &Self) -> Result<bool> {
        Ok(self.cmp_canonical(other)? == Ordering::Equal)
    }
}

/// Primary or secondary key pair `(pk, optional sk)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TableKey {
    pub pk: KeyScalar,
    pub sk: Option<KeyScalar>,
}

// A physical secondary position includes the index and base keys plus framing.
// Keep the limit aligned with the storage tree's maximum key length.
pub const MAX_INDEX_POSITION_BYTES: usize = 8192;

impl TableKey {
    pub(crate) fn validate_query_cursor(&self) -> Result<()> {
        if let Some(KeyScalar::Binary(bytes)) = &self.sk {
            if !(1..=MAX_INDEX_POSITION_BYTES).contains(&bytes.len()) {
                return Err(Error::InvalidArgument("invalid query cursor length".into()));
            }
            return self.pk.validate();
        }
        self.validate()
    }

    pub fn validate(&self) -> Result<()> {
        self.validated_parts().map(|_| ())
    }

    /// Check both components, including the sort-key limit, and retain them for encoding.
    pub fn validated_parts(
        &self,
    ) -> Result<(ValidatedKeyScalar<'_>, Option<ValidatedKeyScalar<'_>>)> {
        let pk = self.pk.validated()?;
        let sk = if let Some(sk) = &self.sk {
            let validated = sk.validated()?;
            let sk_len = match sk {
                KeyScalar::String(s) => s.len(),
                KeyScalar::Number(n) => n.len(),
                KeyScalar::Binary(b) => b.len(),
            };
            if sk_len > MAX_SORT_KEY_BYTES {
                return Err(Error::InvalidArgument("sort key exceeds 1024 bytes".into()));
            }
            Some(validated)
        } else {
            None
        };
        Ok((pk, sk))
    }

    pub fn from_item(item: &Item, schema: &KeySchema) -> Result<Self> {
        let pk_val = item
            .get(&schema.partition_key.name)
            .ok_or(Error::InvalidArgument("item missing partition key".into()))?;
        let pk = pk_val.as_key_scalar(schema.partition_key.kind)?;
        let sk = match &schema.sort_key {
            Some(sk_attr) => {
                let sk_val = item
                    .get(&sk_attr.name)
                    .ok_or(Error::InvalidArgument("item missing sort key".into()))?;
                Some(sk_val.as_key_scalar(sk_attr.kind)?)
            }
            None => None,
        };
        let key = Self { pk, sk };
        key.validate()?;
        Ok(key)
    }

    pub fn encode_partition_key(&self) -> Result<Vec<u8>> {
        self.pk.encode_order_key()
    }

    pub fn encode_composite_key(&self) -> Result<Vec<u8>> {
        let (pk, sk) = self.validated_parts()?;
        let mut out = pk.encode_order_key();
        if let Some(sk) = sk {
            sk.append_order_key(&mut out);
        }
        Ok(out)
    }
}
