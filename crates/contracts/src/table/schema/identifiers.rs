//! Table schema bounds constants, `TableId`, `TableName`, and identifier validators.

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Maximum byte length for DynamoDB-compatible table and index names.
pub const MAX_TABLE_NAME_BYTES: usize = 255;

/// Minimum byte length for DynamoDB-compatible table and index names.
pub const MIN_TABLE_NAME_BYTES: usize = 3;

/// Maximum byte length for key and schema attribute names.
pub const MAX_SCHEMA_ATTR_NAME_BYTES: usize = 255;

/// Maximum attribute names listed in a `Projection::Include` clause.
pub const MAX_PROJECTION_ATTRS: usize = 100;

/// Maximum local secondary indexes per table.
pub const MAX_LSIS_PER_TABLE: usize = 5;

/// Maximum global secondary indexes per table.
pub const MAX_GSIS_PER_TABLE: usize = 20;

/// Maximum vector indexes per table.
pub const MAX_VECTOR_IDX: usize = 8;

/// Maximum sparse indexes per table.
pub const MAX_SPARSE_IDX: usize = 8;

/// Maximum payload inverted indexes per table.
pub const MAX_PAYLOAD_IDX: usize = 32;

/// Maximum multi-vector indexes per table.
pub const MAX_MULTIVEC_IDX: usize = 8;

/// Maximum vector embedding dimensionality supported by a vector index.
pub const MAX_VECTOR_DIMENSION: u16 = 16_384;

/// Maximum per-token embedding dimensionality supported by a multi-vector index.
pub const MAX_MULTI_VECTOR_DIMENSION: u16 = 4096;

/// Maximum coarse IVF centroid lists (`nlist`) per vector index.
pub const MAX_VECTOR_NLIST: u16 = 16_384;

/// Maximum encoded partition boundary key length in bytes.
pub const MAX_BOUNDARY_BYTES: usize = 2048;

/// Maximum partitions tracked in a single table directory snapshot.
pub const MAX_PARTITIONS_PER_TABLE: usize = 4096;

pub use crate::ops::table_telemetry::TableId;

/// Validated DynamoDB-compatible table name (`3..=255` ASCII `[a-zA-Z0-9_.-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TableName(String);

impl TableName {
    pub fn parse(name: &str) -> Result<Self> {
        Self::validate_str(name)?;
        Ok(Self(name.to_owned()))
    }

    pub fn validate_str(name: &str) -> Result<()> {
        validate_dynamo_identifier(name, "table name must be 3..=255 ASCII [a-zA-Z0-9_.-]")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for TableName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TableName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TableName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for TableName {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<TableName> for String {
    fn from(value: TableName) -> Self {
        value.0
    }
}

pub(crate) fn validate_dynamo_identifier(name: &str, err: &'static str) -> Result<()> {
    crate::validation::validate_identifier_with(
        name,
        MIN_TABLE_NAME_BYTES,
        MAX_TABLE_NAME_BYTES,
        b"",
        err,
    )
}

/// Validate a table selector carrying an optional [`TableId`] and/or table name.
///
/// At least one selector must be present; any supplied `table_id` or `table_name`
/// is validated against its domain invariant.
pub fn validate_table_selector(table_id: Option<TableId>, table_name: Option<&str>) -> Result<()> {
    if table_id.is_none() && table_name.is_none() {
        return Err(Error::InvalidArgument(
            "table request requires table_id or table_name".into(),
        ));
    }
    if let Some(id) = table_id {
        id.validate()?;
    }
    if let Some(name) = table_name {
        TableName::validate_str(name)?;
    }
    Ok(())
}

/// Validate a string table selector accepting either a nonzero numeric [`TableId`]
/// or a valid [`TableName`].
pub fn validate_table_selector_str(table: &str) -> Result<()> {
    let trimmed = table.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidArgument(
            "table selector must be non-empty".into(),
        ));
    }
    if let Ok(id) = trimmed.parse::<u64>()
        && id > 0
    {
        return validate_table_selector(Some(TableId(id)), None);
    }
    validate_table_selector(None, Some(trimmed))
}

pub(crate) fn validate_schema_attr_name(name: &str, err: &'static str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SCHEMA_ATTR_NAME_BYTES {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok(())
}

