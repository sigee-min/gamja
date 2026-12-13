//! Non-PK payload inverted index supporting `Keyword`, `Numeric`, `Bool`, and `TagSet`
//! fields with sorted `u32` posting lists, range scans, boolean sets, and exact cardinality.

#![forbid(unsafe_code)]

mod mutate;
mod query;

use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use model::IntHashMap;

use super::{DocBitset, PayloadFieldType, PayloadValue};
use crate::{Error, Result};

/// Configurable memory and entry guards for [`PayloadIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadIndexLimits {
    pub max_docs: usize,
    pub max_fields: usize,
    pub max_terms_per_field: usize,
    pub max_tags_per_doc: usize,
    pub max_value_bytes: usize,
    pub max_total_postings: usize,
}

impl Default for PayloadIndexLimits {
    fn default() -> Self {
        Self {
            max_docs: 4_194_304,
            max_fields: 1_024,
            max_terms_per_field: 1_000_000,
            max_tags_per_doc: 1_024,
            max_value_bytes: 16_384,
            max_total_postings: 64_000_000,
        }
    }
}

impl PayloadIndexLimits {
    /// Validates all limits are strictly positive.
    pub fn validate(&self) -> Result<()> {
        if self.max_docs == 0
            || self.max_fields == 0
            || self.max_terms_per_field == 0
            || self.max_tags_per_doc == 0
            || self.max_value_bytes == 0
            || self.max_total_postings == 0
        {
            return Err(Error::InvalidArgument(
                "payload index limits must be strictly positive".into(),
            ));
        }
        Ok(())
    }
}

/// Finite `f64` wrapper normalizing `-0.0` to `+0.0` for deterministic `BTreeMap` ordering.
#[derive(Debug, Clone, Copy)]
pub(super) struct OrderedNumeric(pub(super) f64);

impl OrderedNumeric {
    fn from_payload(value: &PayloadValue) -> Result<Self> {
        let n = value.as_f64().ok_or_else(|| {
            Error::InvalidArgument("payload predicate value type does not match field type".into())
        })?;
        Self::new(n)
    }

    pub(super) fn new(v: f64) -> Result<Self> {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "numeric payload value must be finite".into(),
            ));
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Ok(Self(normalized))
    }
}

/// Match a stored value against one Eq or In operand using the index's key semantics.
/// A keyword operand tests membership when the stored field is a tag set.
pub fn matches_payload_eq(stored: &PayloadValue, operand: &PayloadValue) -> bool {
    match (stored, operand) {
        (PayloadValue::TagSet(tags), PayloadValue::Keyword(tag)) => tags.contains(tag),
        _ => scalar_eq(stored, operand),
    }
}

fn scalar_eq(a: &PayloadValue, b: &PayloadValue) -> bool {
    match (a, b) {
        (PayloadValue::Keyword(x), PayloadValue::Keyword(y)) => x == y,
        (PayloadValue::Bool(x), PayloadValue::Bool(y)) => x == y,
        (
            PayloadValue::Int(_) | PayloadValue::Float(_),
            PayloadValue::Int(_) | PayloadValue::Float(_),
        ) => {
            matches!((OrderedNumeric::from_payload(a), OrderedNumeric::from_payload(b)), (Ok(x), Ok(y)) if x == y)
        }
        _ => false,
    }
}

impl PartialEq for OrderedNumeric {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for OrderedNumeric {}

impl Ord for OrderedNumeric {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl PartialOrd for OrderedNumeric {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
pub(super) enum FieldIndex {
    Keyword(HashMap<String, Vec<u32>>),
    Numeric(BTreeMap<OrderedNumeric, Vec<u32>>),
    Bool([Vec<u32>; 2]),
    TagSet(HashMap<String, Vec<u32>>),
}

impl FieldIndex {
    pub(super) fn new(field_type: PayloadFieldType) -> Self {
        match field_type {
            PayloadFieldType::Keyword => Self::Keyword(HashMap::new()),
            PayloadFieldType::Numeric => Self::Numeric(BTreeMap::new()),
            PayloadFieldType::Bool => Self::Bool([Vec::new(), Vec::new()]),
            PayloadFieldType::TagSet => Self::TagSet(HashMap::new()),
        }
    }

    pub(super) fn field_type(&self) -> PayloadFieldType {
        match self {
            Self::Keyword(_) => PayloadFieldType::Keyword,
            Self::Numeric(_) => PayloadFieldType::Numeric,
            Self::Bool(_) => PayloadFieldType::Bool,
            Self::TagSet(_) => PayloadFieldType::TagSet,
        }
    }

    pub(super) fn term_count(&self) -> usize {
        match self {
            Self::Keyword(m) | Self::TagSet(m) => m.len(),
            Self::Numeric(m) => m.len(),
            Self::Bool(_) => 2,
        }
    }
}

/// In-memory inverted index over non-PK payload attributes for `u32` document IDs
/// supplied by the caller. Only live documents count toward the document limit.
#[derive(Debug, Clone, Default)]
pub struct PayloadIndex {
    pub(super) fields: HashMap<Arc<str>, FieldIndex>,
    pub(super) live_docs: DocBitset,
    pub(super) doc_values: IntHashMap<u32, Vec<(Arc<str>, PayloadValue)>>,
    pub(super) limits: PayloadIndexLimits,
    pub(super) total_postings: usize,
}

impl PayloadIndex {
    /// Creates an empty [`PayloadIndex`] with default [`PayloadIndexLimits`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`PayloadIndex`] enforcing custom [`PayloadIndexLimits`].
    pub fn with_limits(limits: PayloadIndexLimits) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            limits,
            ..Self::default()
        })
    }

    /// Configured memory and cardinality bounds.
    #[inline]
    pub fn limits(&self) -> PayloadIndexLimits {
        self.limits
    }

    /// Total number of postings currently stored across all inverted lists.
    #[inline]
    pub fn total_postings(&self) -> usize {
        self.total_postings
    }

    /// Total number of live indexed documents.
    #[inline]
    pub fn total_docs(&self) -> usize {
        self.live_docs.len()
    }

    #[cfg(test)]
    pub(crate) fn assert_no_retired_docs(&self) {
        // Exhaustively account for every place the index could retain an ID.
        let Self {
            fields,
            live_docs,
            doc_values,
            total_postings,
            limits: _,
        } = self;
        assert_eq!(live_docs, &DocBitset::new());
        assert!(doc_values.is_empty());
        assert_eq!(*total_postings, 0);
        for field in fields.values() {
            match field {
                FieldIndex::Bool(buckets) => assert!(buckets.iter().all(Vec::is_empty)),
                _ => assert_eq!(field.term_count(), 0),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn field_key_arc(&self, field: &str) -> Option<&Arc<str>> {
        self.fields.get_key_value(field).map(|(k, _)| k)
    }

    #[cfg(test)]
    pub(crate) fn doc_field_key_arc(&self, doc_id: u32, field: &str) -> Option<&Arc<str>> {
        self.doc_values
            .get(&doc_id)?
            .iter()
            .find(|(k, _)| k.as_ref() == field)
            .map(|(k, _)| k)
    }
}
