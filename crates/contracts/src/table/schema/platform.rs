//! Platform-managed system table ownership, naming invariants, and ensure DTOs.

use super::{
    identifiers::{MAX_TABLE_NAME_BYTES, MIN_TABLE_NAME_BYTES, TableId},
    keys::{GlobalSecondaryIndex, KeySchema, LocalSecondaryIndex},
    table_def::{ProvisionedThroughput, TableSchema, TtlSpec},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt};

/// Reserved naming prefix for Gamja platform-managed internal system tables.
pub const PLATFORM_TABLE_PREFIX: &str = "_gamja.";

/// Maximum number of tables accepted by a single `EnsurePlatformTables` request.
pub const MAX_ENSURE_PLATFORM_TABLES: usize = 64;

/// CoW branching and historical view eligibility class for a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TableHistoryClass {
    /// Table participates in CoW branches, forks, and `as_of` historical views.
    Branchable,
    /// Control-plane coordination/registry/decision table: forks and `as_of`
    /// historical views are rejected, so main writes targeting only this class
    /// incur no CoW history obligation.
    NonBranchable,
}

macro_rules! services {
    ($($variant:ident $name:literal $tag:literal $history:ident $batch:tt $rows:tt)*) => {
        /// Canonical owning platform service for a platform-managed system table.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum PlatformService {
            $($variant,)*
        }

        impl Serialize for PlatformService {
            fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.serialize_str(self.as_str())
                } else {
                    s.serialize_u8(self.to_tag())
                }
            }
        }

        impl<'de> Deserialize<'de> for PlatformService {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                if d.is_human_readable() {
                    Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
                } else {
                    Self::from_tag(u8::deserialize(d)?).map_err(serde::de::Error::custom)
                }
            }
        }

        impl PlatformService {
            pub const ALL: &'static [Self] = &[$(Self::$variant),*];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }

            pub const fn history_class(self) -> TableHistoryClass {
                match self { $(Self::$variant => TableHistoryClass::$history,)* }
            }

            pub fn parse(raw: &str) -> Result<Self> {
                match raw {
                    $($name => Ok(Self::$variant),)*
                    _ => Err(Error::InvalidArgument(
                        format!("unknown platform service '{raw}'").into(),
                    )),
                }
            }

            pub fn from_platform_table_name(name: &str) -> Option<Self> {
                let rest = name.strip_prefix(PLATFORM_TABLE_PREFIX)?;
                let (service, suffix) = rest.split_once('.')?;
                if suffix.is_empty() {
                    return None;
                }
                Self::parse(service).ok()
            }

            pub(crate) const fn to_tag(self) -> u8 {
                match self { $(Self::$variant => $tag,)* }
            }

            pub(crate) fn from_tag(tag: u8) -> Result<Self> {
                match tag {
                    $($tag => Ok(Self::$variant),)*
                    _ => Err(Error::corruption("unknown platform service wire tag")),
                }
            }
        }
    };
}

super::super::platform_specs::catalog!(services);

impl fmt::Display for PlatformService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ownership classification of a Gamja Table (`User` vs `PlatformManaged`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TableOwnership {
    User {
        #[serde(with = "bounded_namespace")]
        namespace: String,
    },
    PlatformManaged {
        service: PlatformService,
    },
}

mod bounded_namespace {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
    pub fn serialize<S: Serializer>(v: &str, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            crate::authz::validate_namespace(v).map_err(ser::Error::custom)?;
            crate::binary_serde::str_63::serialize(v, s)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
        if d.is_human_readable() {
            String::deserialize(d)
        } else {
            let ns = crate::binary_serde::str_63::deserialize(d)?;
            crate::authz::validate_namespace(&ns).map_err(de::Error::custom)?;
            Ok(ns)
        }
    }
}

impl TableOwnership {
    /// Construct user table ownership bound to an explicit IAM namespace.
    #[inline]
    pub fn user(namespace: impl Into<String>) -> Self {
        Self::User {
            namespace: namespace.into(),
        }
    }

    /// Returns the owning IAM namespace when `User`, or `None` when `PlatformManaged`.
    #[inline]
    pub fn user_namespace(&self) -> Option<&str> {
        match self {
            Self::User { namespace } => Some(namespace.as_str()),
            Self::PlatformManaged { .. } => None,
        }
    }

    /// Returns the authoritative CoW history/branching class for tables with this ownership.
    #[inline]
    pub const fn history_class(&self) -> TableHistoryClass {
        match self {
            Self::User { .. } => TableHistoryClass::Branchable,
            Self::PlatformManaged { service } => service.history_class(),
        }
    }
}

/// Enforce the canonical branchability rule for a `BranchScope::Table(target)` fork.
///
/// When `schema` is resolved, its typed [`TableSchema::history_class`] is authoritative.
/// When no schema exists yet, reject reserved platform table targets whose owning
/// service is [`TableHistoryClass::NonBranchable`] so a fork cannot be pre-created
/// before `ensure_platform_tables`.
pub fn require_branchable_table_target(schema: Option<&TableSchema>, target: &str) -> Result<()> {
    if let Some(schema) = schema {
        return schema.require_branchable();
    }
    if let Some(service) = PlatformService::from_platform_table_name(target)
        && service.history_class() != TableHistoryClass::Branchable
    {
        return Err(Error::InvalidArgument(
            format!("table '{target}' does not support branching or historical views").into(),
        ));
    }
    Ok(())
}

/// Returns `true` when `name` uses the reserved `_gamja.` platform table namespace prefix.
#[inline]
pub fn is_platform_table_name(name: &str) -> bool {
    name.starts_with(PLATFORM_TABLE_PREFIX)
}

/// Validates that `name` satisfies `_gamja.<service>.<table>` with `3..=255` lowercase ASCII
/// `[a-z0-9_.-]` bytes and a non-empty `<table>` suffix.
pub fn validate_platform_table_name(service: PlatformService, name: &str) -> Result<()> {
    if !(MIN_TABLE_NAME_BYTES..=MAX_TABLE_NAME_BYTES).contains(&name.len())
        || !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
    {
        return Err(Error::InvalidArgument(
            "platform table name must be 3..=255 ASCII [a-z0-9_.-]".into(),
        ));
    }
    let expected_prefix = format!("{PLATFORM_TABLE_PREFIX}{}.", service.as_str());
    let suffix = name.strip_prefix(&expected_prefix).ok_or_else(|| {
        Error::InvalidArgument(
            format!("platform table '{name}' must begin with '{expected_prefix}'").into(),
        )
    })?;
    if suffix.is_empty() {
        return Err(Error::InvalidArgument(
            format!(
                "platform table '{name}' must have a non-empty table suffix after '{expected_prefix}'"
            )
            .into(),
        ));
    }
    Ok(())
}

/// Formats the canonical IAM resource ARN for a platform-managed table:
/// `arn:gamja:platform-table:::service/<service>/<table>`.
#[inline]
pub fn platform_table_arn(service: PlatformService, table_name: &str) -> String {
    format!(
        "arn:gamja:platform-table:::service/{}/{table_name}",
        service.as_str()
    )
}

/// Validates `ownership`, `name`, and `throughput` invariants on a [`TableSchema`].
pub(crate) fn validate_ownership_and_throughput(
    ownership: &TableOwnership,
    name: &str,
    throughput: ProvisionedThroughput,
) -> Result<()> {
    match ownership {
        TableOwnership::User { namespace } => {
            crate::authz::validate_namespace(namespace)?;
            if is_platform_table_name(name) {
                return Err(Error::InvalidArgument(
                    "user tables cannot use reserved '_gamja.' prefix".into(),
                ));
            }
            Ok(())
        }
        TableOwnership::PlatformManaged { service } => {
            validate_platform_table_name(*service, name)?;
            if throughput.read_capacity_units != 0 || throughput.write_capacity_units != 0 {
                return Err(Error::InvalidArgument(
                    "platform-managed tables must use unthrottled ProvisionedThroughput(0, 0)"
                        .into(),
                ));
            }
            Ok(())
        }
    }
}

/// Desired schema specification for a single idempotent `EnsurePlatformTables` entry.
///
/// Closed: a spec never carries an id (the catalog assigns it), so any caller-supplied `id` or
/// `table_id` field is rejected instead of ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsurePlatformTableSpec {
    pub name: String,
    pub service: PlatformService,
    pub key_schema: KeySchema,
    #[serde(default)]
    pub lsis: Vec<LocalSecondaryIndex>,
    #[serde(default)]
    pub gsis: Vec<GlobalSecondaryIndex>,
    #[serde(default)]
    pub ttl: Option<TtlSpec>,
}

impl EnsurePlatformTableSpec {
    /// Validates the platform table spec by constructing and checking a template [`TableSchema`].
    pub fn validate(&self) -> Result<()> {
        self.to_table_schema(TableId(1), 0)?.validate()
    }

    /// Converts this spec into a full [`TableSchema`] with `PlatformManaged` ownership.
    pub fn to_table_schema(&self, id: TableId, created_at_ms: u64) -> Result<TableSchema> {
        let schema = TableSchema {
            id,
            name: self.name.clone(),
            ownership: TableOwnership::PlatformManaged {
                service: self.service,
            },
            key_schema: self.key_schema.clone(),
            lsis: self.lsis.clone(),
            gsis: self.gsis.clone(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: self.ttl.clone(),
            throughput: ProvisionedThroughput::default(),
            created_at_ms,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        };
        schema.validate()?;
        Ok(schema)
    }

    /// Reject drift before binding a platform table or returning its ID.
    pub fn validate_existing(&self, existing: &TableSchema) -> Result<()> {
        if !self.matches_existing(existing) {
            return Err(Error::Conflict(
                format!(
                    "platform table '{}' exists with conflicting schema",
                    self.name
                )
                .into(),
            ));
        }
        Ok(())
    }

    /// Returns `true` if `existing` already matches this spec idempotently.
    pub fn matches_existing(&self, existing: &TableSchema) -> bool {
        existing.name == self.name
            && existing.ownership
                == TableOwnership::PlatformManaged {
                    service: self.service,
                }
            && existing.key_schema == self.key_schema
            && existing.lsis == self.lsis
            && existing.gsis == self.gsis
            && existing.ttl == self.ttl
            && existing.stream_specification.is_none()
            && existing.vector_indexes.is_empty()
            && existing.sparse_indexes.is_empty()
            && existing.payload_indexes.is_empty()
            && existing.multi_vector_indexes.is_empty()
            && existing.throughput == ProvisionedThroughput::default()
    }
}

/// Request payload for `EnsurePlatformTables` on both `gamja-controller` and `gamja-agent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsurePlatformTablesRequest {
    pub tables: Vec<EnsurePlatformTableSpec>,
}

impl EnsurePlatformTablesRequest {
    /// Validates batch bounds, uniqueness, and every requested platform table spec.
    pub fn validate(&self) -> Result<()> {
        if self.tables.is_empty() || self.tables.len() > MAX_ENSURE_PLATFORM_TABLES {
            return Err(Error::InvalidArgument(
                format!(
                    "ensure-platform-tables batch must contain 1..={MAX_ENSURE_PLATFORM_TABLES} entries"
                )
                .into(),
            ));
        }
        let mut seen = HashSet::with_capacity(self.tables.len());
        for spec in &self.tables {
            spec.validate()?;
            if !seen.insert(spec.name.as_str()) {
                return Err(Error::InvalidArgument(
                    format!("duplicate platform table '{}' in ensure batch", spec.name).into(),
                ));
            }
        }
        Ok(())
    }
}

/// Result entry for a single ensured platform table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsuredPlatformTable {
    pub table_id: TableId,
    pub name: String,
    pub service: PlatformService,
    pub created: bool,
}

/// Reply payload returned by `EnsurePlatformTables`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsurePlatformTablesReply {
    pub tables: Vec<EnsuredPlatformTable>,
}

impl EnsurePlatformTablesReply {
    /// Validates response entry names, table IDs, and bounds.
    pub fn validate(&self) -> Result<()> {
        if self.tables.len() > MAX_ENSURE_PLATFORM_TABLES {
            return Err(Error::InvalidArgument(
                "ensure-platform-tables reply exceeds batch bound".into(),
            ));
        }
        for entry in &self.tables {
            entry.table_id.validate()?;
            validate_platform_table_name(entry.service, &entry.name)?;
        }
        Ok(())
    }
}
