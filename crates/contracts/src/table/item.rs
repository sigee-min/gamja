//! Attribute values, items, key scalars, and composite primary/sort key encoding.

pub use super::number::{
    CanonicalNumber, MAX_NUMBER_EXPONENT, MAX_NUMBER_STR_BYTES, cmp_number_str,
    encode_canonical_number,
};
use super::{
    ITEM_MISSING_PARTITION_KEY, ITEM_MISSING_SORT_KEY, ensure, invalid,
    order_key::encode_escaped_bytes,
    schema::{AttributeType, KeySchema},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashSet},
};

pub const MAX_ATTRIBUTE_DEPTH: usize = 32;
pub const MAX_ITEM_BYTES: usize = 400 * 1024;
pub const MAX_PLATFORM_ITEM_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ITEM_ATTR_NAME_BYTES: usize = 4096;
pub const MAX_COLLECTION_LEN: usize = 16_384;
pub const MAX_SPARSE_TERMS: usize = 16_384;
pub const MAX_MULTI_VECTOR_TOKENS: usize = 2_048;
pub const MAX_MULTI_VECTOR_DIM: usize = 4096;
pub const MAX_PARTITION_KEY_BYTES: usize = 2048;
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
        ensure(
            depth < MAX_ATTRIBUTE_DEPTH,
            "attribute value exceeds max nesting depth of 32",
        )?;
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
                items
                    .iter()
                    .try_for_each(|e| e.validate_inner(depth + 1, total_bytes, max_bytes))?;
            }
            Self::M(map) => Self::validate_map_inner(map, depth, total_bytes, max_bytes)?,
            Self::Ss(set) => {
                validate_unique_set(set, |s| add_bytes(total_bytes, s.len(), max_bytes))?
            }
            Self::Ns(set) => {
                ensure(
                    (1..=MAX_COLLECTION_LEN).contains(&set.len()),
                    "number set must contain 1..=16384 elements",
                )?;
                let mut seen = HashSet::with_capacity(set.len());
                for raw in set {
                    let parsed = CanonicalNumber::parse(raw)?;
                    add_bytes(total_bytes, raw.len(), max_bytes)?;
                    ensure(seen.insert(parsed), "duplicate value in number set")?;
                }
            }
            Self::Bs(set) => {
                validate_unique_set(set, |b| add_bytes(total_bytes, b.len(), max_bytes))?
            }
            Self::V(vec) => {
                super::dto::validate_dense_query_vec(
                    vec,
                    "vector attribute dimension must be within 1..=16384",
                    "vector attribute must contain only finite f32 values",
                )?;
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
        ensure(
            depth < MAX_ATTRIBUTE_DEPTH,
            "attribute value exceeds max nesting depth of 32",
        )?;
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
        let scalar = match (self, expected) {
            (Self::S(s), AttributeType::String) => KeyScalar::String(s.clone()),
            (Self::N(n), AttributeType::Number) => KeyScalar::Number(n.clone()),
            (Self::B(b), AttributeType::Binary) => KeyScalar::Binary(b.clone()),
            _ => {
                return Err(invalid(
                    "attribute value does not match expected key attribute type",
                ));
            }
        };
        scalar.validate()?;
        Ok(scalar)
    }
}

pub(crate) fn validate_sparse_vector(terms: &[(u32, f32)]) -> Result<()> {
    ensure(
        terms.len() <= MAX_SPARSE_TERMS,
        "sparse vector exceeds maximum of 16384 terms",
    )?;
    let mut prev_id: Option<u32> = None;
    for &(id, weight) in terms {
        ensure(
            prev_id.is_none_or(|prev| id > prev),
            "sparse vector term IDs must be strictly ascending and unique",
        )?;
        ensure(
            weight.is_finite() && weight > 0.0,
            "sparse vector weights must be finite and > 0.0",
        )?;
        prev_id = Some(id);
    }
    Ok(())
}

pub(crate) fn validate_multi_vector(tokens: &[Vec<f32>]) -> Result<()> {
    ensure(
        (1..=MAX_MULTI_VECTOR_TOKENS).contains(&tokens.len()),
        "multi-vector token count must be within 1..=2048",
    )?;
    let dim = tokens[0].len();
    ensure(
        (1..=MAX_MULTI_VECTOR_DIM).contains(&dim),
        "multi-vector token dimension must be within 1..=4096",
    )?;
    for tok in tokens {
        ensure(
            tok.len() == dim,
            "multi-vector token embeddings must have equal dimensions",
        )?;
        ensure(
            tok.iter().all(|x| x.is_finite()),
            "multi-vector must contain only finite f32 values",
        )?;
    }
    Ok(())
}

pub(crate) fn validate_item_attr_name(name: &str) -> Result<()> {
    ensure(
        (1..=MAX_ITEM_ATTR_NAME_BYTES).contains(&name.len()),
        "item attribute name must be 1..=4096 UTF-8 bytes",
    )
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
    ensure(
        (1..=MAX_COLLECTION_LEN).contains(&set.len()),
        "set attribute must contain 1..=16384 elements",
    )?;
    let mut seen = HashSet::with_capacity(set.len());
    for elem in set {
        charge(elem)?;
        ensure(seen.insert(elem), "duplicate element in set attribute")?;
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

    pub fn validated(&self) -> Result<ValidatedKeyScalar<'_>> {
        let value = match self {
            Self::String(s) => {
                ensure(
                    s.len() <= MAX_PARTITION_KEY_BYTES,
                    "string key exceeds 2048 bytes",
                )?;
                ValidatedKeyValue::String(s)
            }
            Self::Number(n) => ValidatedKeyValue::Number(CanonicalNumber::parse(n)?),
            Self::Binary(b) => {
                ensure(
                    b.len() <= MAX_PARTITION_KEY_BYTES,
                    "binary key exceeds 2048 bytes",
                )?;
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
            .ok_or(invalid(ITEM_MISSING_PARTITION_KEY))?;
        let pk = pk_val.as_key_scalar(schema.partition_key.kind)?;
        let sk = match &schema.sort_key {
            Some(sk_attr) => {
                let sk_val = item
                    .get(&sk_attr.name)
                    .ok_or(invalid(ITEM_MISSING_SORT_KEY))?;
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
