//! Expression wire contracts and bounded single-item / query / scan DTOs.

pub use super::dto::*;
use super::{
    ensure,
    item::{AttributeValue, Item, MAX_ITEM_BYTES, TableKey, validate_item_with_limit},
    schema::{TableId, TableSchema, validate_dynamo_identifier},
};
use model::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_EXPR_BYTES: usize = 4096;
pub const MAX_EXPR_DEPTH: usize = 64;
pub const MAX_EXPR_ATTR_NAMES: usize = 256;
pub const MAX_EXPR_ATTR_VALUES: usize = 256;
pub const MAX_QUERY_LIMIT: usize = 1024;
pub const MAX_SCAN_SEGMENTS: u32 = 1024;

/// Assigns an order-encoded partition key to a scan segment in `0..total_segments`.
pub fn scan_segment(pk_ord: &[u8], total_segments: u32) -> u32 {
    let digest = blake3::hash(pk_ord);
    let bytes = digest.as_bytes();
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) % total_segments
}

fn validate_expr_maps_with_limit(
    expr: &str,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
    max_attr_bytes: usize,
) -> Result<()> {
    #[cfg(feature = "test-support")]
    EXPR_VALIDATION_COUNT.with(|count| count.set(count.get() + 1));

    ensure(
        (1..=MAX_EXPR_BYTES).contains(&expr.len()),
        "expression string must be 1..=4096 UTF-8 bytes",
    )?;
    validate_attr_names_map(names)?;
    ensure(
        values.len() <= MAX_EXPR_ATTR_VALUES,
        "expression attribute values map exceeds 256 entries",
    )?;
    for (k, v) in values {
        ensure(
            (2..=255).contains(&k.len()) && k.starts_with(':'),
            "expression attribute value placeholder must start with ':'",
        )?;
        v.validate_with_limit(max_attr_bytes)?;
    }
    Ok(())
}

#[cfg(feature = "test-support")]
std::thread_local! {
    static EXPR_VALIDATION_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts expression map validation calls made by `f` on the current test thread.
#[cfg(feature = "test-support")]
pub fn count_expr_validations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = EXPR_VALIDATION_COUNT.with(std::cell::Cell::get);
    let result = f();
    let after = EXPR_VALIDATION_COUNT.with(std::cell::Cell::get);
    (result, after - before)
}

pub(crate) fn validate_attr_names_map(names: &BTreeMap<String, String>) -> Result<()> {
    ensure(
        names.len() <= MAX_EXPR_ATTR_NAMES,
        "expression attribute names map exceeds 256 entries",
    )?;
    for (k, v) in names {
        ensure(
            (2..=255).contains(&k.len()) && k.starts_with('#'),
            "expression attribute name placeholder must start with '#'",
        )?;
        ensure(
            (1..=255).contains(&v.len()),
            "expression attribute target name must be 1..=255 bytes",
        )?;
    }
    Ok(())
}

pub(crate) fn validate_projection_opt(projection: Option<&str>) -> Result<()> {
    ensure(
        projection.is_none_or(|p| (1..=MAX_EXPR_BYTES).contains(&p.len())),
        "projection expression must be 1..=4096 UTF-8 bytes",
    )
}

/// Borrows an expression whose text length and attribute maps have been validated.
/// The expression grammar and placeholder references still need to be parsed.
pub struct ValidatedExpr<'a, E>(&'a E);

impl<'a, E> ValidatedExpr<'a, E> {
    pub fn into_expr(self) -> &'a E {
        self.0
    }
}

macro_rules! define_expr_struct {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub struct $name {
            pub expression: String,
            pub expr_attr_names: BTreeMap<String, String>,
            pub expr_attr_values: BTreeMap<String, AttributeValue>,
        }

        impl $name {
            pub fn validate(&self) -> Result<()> {
                self.validate_with_limit(MAX_ITEM_BYTES)
            }

            pub fn validate_with_limit(&self, max_attr_bytes: usize) -> Result<()> {
                self.validated_with_limit(max_attr_bytes).map(drop)
            }

            /// Validates expression bounds and borrows the checked input for compilation.
            pub fn validated_with_limit(
                &self,
                max_attr_bytes: usize,
            ) -> Result<ValidatedExpr<'_, Self>> {
                validate_expr_maps_with_limit(
                    &self.expression,
                    &self.expr_attr_names,
                    &self.expr_attr_values,
                    max_attr_bytes,
                )?;
                Ok(ValidatedExpr(self))
            }
        }
    };
}

define_expr_struct!(
    /// Key condition expression for `QueryReq` (`pk = :pk [AND sk ...]`).
    KeyCondition
);
define_expr_struct!(
    /// Conditional write guard expression (`Put`, `Update`, `Delete`, `ConditionCheck`).
    ConditionExpr
);
define_expr_struct!(
    /// Post-read filter expression for `Query`, `Scan`, and `VectorQuery`.
    FilterExpr
);
define_expr_struct!(
    /// Mutation expression (`SET`, `REMOVE`, `ADD`, `DELETE`) for `UpdateItem`.
    UpdateExpr
);

/// Controls which item attributes a mutation returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReturnValues {
    #[default]
    None,
    AllOld,
    AllNew,
    UpdatedOld,
    UpdatedNew,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PutItemReq {
    pub table_id: TableId,
    pub item: Item,
    pub condition: Option<ConditionExpr>,
    pub return_values: ReturnValues,
}

impl PutItemReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.validate_for_compile(max_item_bytes).map(drop)
    }

    /// Validates the request and returns the checked condition if present.
    pub fn validate_for_compile(
        &self,
        max_item_bytes: usize,
    ) -> Result<Option<ValidatedExpr<'_, ConditionExpr>>> {
        self.table_id.validate()?;
        validate_item_with_limit(&self.item, max_item_bytes)?;
        self.condition
            .as_ref()
            .map(|cond| cond.validated_with_limit(max_item_bytes))
            .transpose()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PutItemResp {
    pub attributes: Option<Item>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetItemReq {
    pub table_id: TableId,
    pub key: TableKey,
    pub consistent_read: bool,
    pub projection_expr: Option<String>,
    pub expr_attr_names: BTreeMap<String, String>,
}

impl GetItemReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.key.validate()?;
        validate_projection_opt(self.projection_expr.as_deref())?;
        validate_attr_names_map(&self.expr_attr_names)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GetItemResp {
    pub item: Option<Item>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateItemReq {
    pub table_id: TableId,
    pub key: TableKey,
    pub update: UpdateExpr,
    pub condition: Option<ConditionExpr>,
    pub return_values: ReturnValues,
}

impl UpdateItemReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.validate_for_compile(max_item_bytes).map(drop)
    }

    /// Validates the request and returns its checked update and condition.
    pub fn validate_for_compile(
        &self,
        max_item_bytes: usize,
    ) -> Result<ValidatedUpdateExpressions<'_>> {
        self.table_id.validate()?;
        self.key.validate()?;
        let update = self.update.validated_with_limit(max_item_bytes)?;
        let condition = self
            .condition
            .as_ref()
            .map(|cond| cond.validated_with_limit(max_item_bytes))
            .transpose()?;
        Ok(ValidatedUpdateExpressions { update, condition })
    }
}

pub struct ValidatedUpdateExpressions<'a> {
    pub update: ValidatedExpr<'a, UpdateExpr>,
    pub condition: Option<ValidatedExpr<'a, ConditionExpr>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateItemResp {
    pub attributes: Option<Item>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeleteItemReq {
    pub table_id: TableId,
    pub key: TableKey,
    pub condition: Option<ConditionExpr>,
    pub return_values: ReturnValues,
}

impl DeleteItemReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_for_compile().map(drop)
    }

    /// Validates the request and returns the checked condition if present.
    pub fn validate_for_compile(&self) -> Result<Option<ValidatedExpr<'_, ConditionExpr>>> {
        self.table_id.validate()?;
        self.key.validate()?;
        self.condition
            .as_ref()
            .map(|cond| cond.validated_with_limit(MAX_ITEM_BYTES))
            .transpose()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeleteItemResp {
    pub attributes: Option<Item>,
}

/// The first two binary tags match the optional expression on the table wire.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub enum QuerySelection {
    #[default]
    Declared,
    Specific(String),
    All,
}

impl QuerySelection {
    pub fn expression(&self) -> Option<&str> {
        match self {
            Self::Specific(expr) => Some(expr),
            Self::Declared | Self::All => None,
        }
    }
}

// Branch RPC uses JSON. An empty object requests expansion and cannot be
// mistaken for either a missing projection or a literal attribute name.
impl Serialize for QuerySelection {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return Self::serialize(self, s);
        }
        match self {
            Self::All => serde_json::json!({}).serialize(s),
            _ => self.expression().serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for QuerySelection {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        if !d.is_human_readable() {
            return Self::deserialize(d);
        }
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::Null => Ok(Self::Declared),
            serde_json::Value::String(expr) => Ok(Self::Specific(expr)),
            serde_json::Value::Object(map) if map.is_empty() => Ok(Self::All),
            _ => Err(serde::de::Error::custom("invalid query selection")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryReq {
    pub table_id: TableId,
    pub index_name: Option<String>,
    pub key_condition: KeyCondition,
    pub filter: Option<FilterExpr>,
    #[serde(rename = "projection_expr")]
    pub selection: QuerySelection,
    #[serde(default)]
    pub expr_attr_names: BTreeMap<String, String>,
    pub consistent_read: bool,
    pub scan_index_forward: bool,
    /// Maximum items evaluated before applying the filter.
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub limit: usize,
    /// Primary queries use the base key. Secondary queries echo the complete
    /// prior cursor, including the opaque physical index and base position.
    pub exclusive_start_key: Option<TableKey>,
}

impl QueryReq {
    pub fn validate(&self) -> Result<()> {
        validate_read_common(
            self.table_id,
            self.index_name.as_deref(),
            self.filter.as_ref(),
            self.selection.expression(),
            &self.expr_attr_names,
            self.limit,
            "query limit must be within 1..=1024",
        )?;
        self.key_condition.validate()?;
        if let Some(start) = &self.exclusive_start_key {
            if self.index_name.is_some() {
                start.validate_query_cursor()?;
            } else {
                start.validate()?;
            }
        }
        Ok(())
    }

    /// Extract the order-encoded base-table partition key from an equality predicate in
    /// `key_condition` (`pk = :v` or `#alias = :v`) for base-table and LSI queries.
    ///
    /// Returns `None` for GSI queries (whose partition key differs from the base table's
    /// partition boundaries) or when no equality predicate on the base partition key is found.
    pub fn extract_base_partition_key_bytes(&self, schema: &TableSchema) -> Option<Vec<u8>> {
        if let Some(idx) = &self.index_name
            && !schema.lsis.iter().any(|lsi| lsi.name == *idx)
        {
            return None;
        }
        self.extract_eq_key_bytes(
            &schema.key_schema.partition_key.name,
            schema.key_schema.partition_key.kind,
        )
    }

    /// Extract `(gsi_index_name, order_encoded_gsi_pk)` from an equality predicate in
    /// `key_condition` (`gsi_pk = :v` or `#alias = :v`) when querying a Global Secondary Index.
    ///
    /// Returns `None` for base-table/LSI queries or when no matching equality predicate exists.
    pub fn extract_gsi_partition_key_bytes<'a>(
        &'a self,
        schema: &'a TableSchema,
    ) -> Option<(&'a str, Vec<u8>)> {
        let idx_name = self.index_name.as_deref()?;
        let gsi = schema.gsis.iter().find(|g| g.name == idx_name)?;
        let pk_bytes = self.extract_eq_key_bytes(
            &gsi.key_schema.partition_key.name,
            gsi.key_schema.partition_key.kind,
        )?;
        Some((gsi.name.as_str(), pk_bytes))
    }

    fn extract_eq_key_bytes(
        &self,
        pk_name: &str,
        expected_kind: super::schema::AttributeType,
    ) -> Option<Vec<u8>> {
        let val_token = super::key_cond::extract_key_condition_pk_value_token(
            &self.key_condition.expression,
            pk_name,
            |alias| {
                self.key_condition
                    .expr_attr_names
                    .get(alias)
                    .or_else(|| self.expr_attr_names.get(alias))
                    .map(String::as_str)
            },
        )?;
        let attr = self.key_condition.expr_attr_values.get(val_token)?;
        let scalar = attr.as_key_scalar(expected_kind).ok()?;
        scalar.encode_order_key().ok()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryResp {
    pub items: Vec<Item>,
    /// Exclusive resume key when more evaluable entries remain after this page.
    pub last_evaluated_key: Option<TableKey>,
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub scanned_count: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanReq {
    pub table_id: TableId,
    pub index_name: Option<String>,
    pub filter: Option<FilterExpr>,
    pub projection_expr: Option<String>,
    #[serde(default)]
    pub expr_attr_names: BTreeMap<String, String>,
    pub consistent_read: bool,
    pub segment: u32,
    pub total_segments: u32,
    /// Maximum items evaluated before applying the filter.
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub limit: usize,
    pub exclusive_start_key: Option<TableKey>,
}

impl ScanReq {
    pub fn validate(&self) -> Result<()> {
        validate_read_common(
            self.table_id,
            self.index_name.as_deref(),
            self.filter.as_ref(),
            self.projection_expr.as_deref(),
            &self.expr_attr_names,
            self.limit,
            "scan limit must be within 1..=1024",
        )?;
        ensure(
            (1..=MAX_SCAN_SEGMENTS).contains(&self.total_segments)
                && self.segment < self.total_segments,
            "scan segment must satisfy 0 <= segment < total_segments <= 1024",
        )?;
        if let Some(key) = &self.exclusive_start_key {
            let (pk, _) = key.validated_parts()?;
            if self.total_segments > 1 {
                ensure(
                    scan_segment(&pk.encode_order_key(), self.total_segments) == self.segment,
                    "scan exclusive start key must belong to the requested segment",
                )?;
            }
        }
        Ok(())
    }
}

fn validate_read_common(
    table_id: TableId,
    index_name: Option<&str>,
    filter: Option<&FilterExpr>,
    projection: Option<&str>,
    names: &BTreeMap<String, String>,
    limit: usize,
    limit_err: &'static str,
) -> Result<()> {
    table_id.validate()?;
    if let Some(idx) = index_name {
        validate_dynamo_identifier(idx, "index name must be 3..=255 ASCII [a-zA-Z0-9_.-]")?;
    }
    filter.map_or(Ok(()), FilterExpr::validate)?;
    validate_projection_opt(projection)?;
    validate_attr_names_map(names)?;
    ensure((1..=MAX_QUERY_LIMIT).contains(&limit), limit_err)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanResp {
    pub items: Vec<Item>,
    /// Exclusive resume key. A full partition page yields a key because later partitions may hold rows.
    pub last_evaluated_key: Option<TableKey>,
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub scanned_count: usize,
}
