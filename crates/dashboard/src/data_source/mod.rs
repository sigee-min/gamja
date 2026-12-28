//! Source-neutral data browser trait and typed value model shared across console browsers
//! (RDB in Phase D5, plus future D6/D7 adapters for S3, Table, and Vector).
//!
//! This module intentionally contains zero backend-specific types.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Maximum number of rows a single [`DataSource::page`] request may ask for.
pub const MAX_PAGE_LIMIT: u32 = 200;

/// Source-neutral typed cell value returned by [`DataSource`] rows and item lookups.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Value {
    Null,
    Bool(bool),
    Int(#[serde(with = "i64_wire")] i64),
    Float(f64),
    String(String),
    Bytes(Vec<u8>),
    Array(Vec<Value>),
    Json(serde_json::Value),
}

mod i64_wire {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S>(value: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct I64StringVisitor;

        impl de::Visitor<'_> for I64StringVisitor {
            type Value = i64;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a base-10 64-bit integer string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                v.parse::<i64>().map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_str(I64StringVisitor)
    }
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// Top-level or nested container (for example: cluster, database, bucket, or namespace).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Browsable collection inside a [`Container`] (for example: schema+table, prefix, or index).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Collection {
    pub id: String,
    pub container_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub kind: String,
}

/// Single column or attribute descriptor returned by [`DataSource::describe`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub is_key: bool,
    pub ordinal: u32,
}

/// Schema and paging capability metadata for a [`Collection`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionSchema {
    pub collection: Collection,
    pub fields: Vec<FieldSpec>,
    pub key_fields: Vec<String>,
    pub paging_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Bounded keyset page request for [`DataSource::page`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    pub collection: Collection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub limit: u32,
}

impl PageRequest {
    /// Enforce the `1..=MAX_PAGE_LIMIT` (200) bound fail-closed.
    pub fn validate(&self) -> Result<(), DataSourceError> {
        if self.limit == 0 || self.limit > MAX_PAGE_LIMIT {
            return Err(DataSourceError::InvalidArgument(format!(
                "page limit must be between 1 and {MAX_PAGE_LIMIT}"
            )));
        }
        Ok(())
    }
}

/// One page of typed rows returned by [`DataSource::page`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PageResult {
    pub schema: CollectionSchema,
    pub rows: Vec<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub truncated: bool,
}

/// Point-lookup key for [`DataSource::get_item`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ItemKey {
    pub values: Vec<(String, Value)>,
}

/// Structured, user-surfaceable error returned by [`DataSource`] adapters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataSourceError {
    AccessDenied {
        message: String,
        request_id: Option<String>,
    },
    UnsupportedAuthMethod {
        message: String,
    },
    ReadOnlyViolation {
        message: String,
        request_id: Option<String>,
    },
    Timeout {
        message: String,
        request_id: Option<String>,
    },
    PagingUnavailable {
        message: String,
    },
    InvalidArgument(String),
    NotFound(String),
    Backend {
        message: String,
        request_id: Option<String>,
    },
}

impl DataSourceError {
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::AccessDenied { request_id, .. }
            | Self::ReadOnlyViolation { request_id, .. }
            | Self::Timeout { request_id, .. }
            | Self::Backend { request_id, .. } => request_id.as_deref(),
            Self::UnsupportedAuthMethod { .. }
            | Self::PagingUnavailable { .. }
            | Self::InvalidArgument(_)
            | Self::NotFound(_) => None,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::AccessDenied { .. } => "AccessDenied",
            Self::UnsupportedAuthMethod { .. } => "UnsupportedAuthMethod",
            Self::ReadOnlyViolation { .. } => "ReadOnlyTransaction",
            Self::Timeout { .. } => "StatementTimeout",
            Self::PagingUnavailable { .. } => "PagingUnavailable",
            Self::InvalidArgument(_) => "InvalidArgument",
            Self::NotFound(_) => "NotFound",
            Self::Backend { .. } => "DatabaseError",
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Self::AccessDenied { message, .. }
            | Self::UnsupportedAuthMethod { message }
            | Self::ReadOnlyViolation { message, .. }
            | Self::Timeout { message, .. }
            | Self::PagingUnavailable { message }
            | Self::InvalidArgument(message)
            | Self::NotFound(message)
            | Self::Backend { message, .. } => message.as_str(),
        }
    }

    pub(crate) fn map_message(
        mut self,
        f: impl FnOnce(String) -> String,
        fallback_request_id: Option<String>,
    ) -> Self {
        let (msg, req_id) = match &mut self {
            Self::AccessDenied {
                message,
                request_id,
            }
            | Self::ReadOnlyViolation {
                message,
                request_id,
            }
            | Self::Timeout {
                message,
                request_id,
            }
            | Self::Backend {
                message,
                request_id,
            } => (message, Some(request_id)),
            Self::UnsupportedAuthMethod { message }
            | Self::PagingUnavailable { message }
            | Self::InvalidArgument(message)
            | Self::NotFound(message) => (message, None),
        };
        *msg = f(std::mem::take(msg));
        if let Some(slot) = req_id
            && slot.is_none()
        {
            *slot = fallback_request_id;
        }
        self
    }

    pub fn http_status(&self) -> u16 {
        match self {
            Self::AccessDenied { .. } | Self::UnsupportedAuthMethod { .. } => 403,
            Self::NotFound(_) => 404,
            Self::Timeout { .. } => 408,
            Self::ReadOnlyViolation { .. }
            | Self::PagingUnavailable { .. }
            | Self::InvalidArgument(_) => 400,
            Self::Backend { .. } => 502,
        }
    }
}

impl fmt::Display for DataSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied {
                message,
                request_id: Some(id),
            } => write!(f, "{message} (Request ID: {id})"),
            _ => f.write_str(self.message()),
        }
    }
}

impl std::error::Error for DataSourceError {}

/// Source-neutral read-only browser contract shared by RDB (D5) and future console adapters (D6/D7).
#[async_trait]
pub trait DataSource: Send + Sync {
    async fn list_containers(&self) -> Result<Vec<Container>, DataSourceError>;
    async fn list_collections(
        &self,
        container_id: &str,
    ) -> Result<Vec<Collection>, DataSourceError>;
    async fn describe(&self, collection: &Collection) -> Result<CollectionSchema, DataSourceError>;
    async fn page(&self, req: &PageRequest) -> Result<PageResult, DataSourceError>;
    async fn get_item(
        &self,
        collection: &Collection,
        key: &ItemKey,
    ) -> Result<Option<Vec<Value>>, DataSourceError>;
}
