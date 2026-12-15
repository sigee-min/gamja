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

/// Canonical owning platform service for a `PlatformManaged` system table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformService {
    Idp,
    Vault,
    Auth,
    S3,
    Nfs,
    Registry,
    Webdav,
    Autorag,
    Shield,
    Autopilot,
    Sqs,
    Rdb,
    Csi,
    Console,
    Function,
    Kvstore,
    Table,
    Branch,
    Stack,
    Rag,
    System,
}

impl PlatformService {
    /// Complete ordered list of all platform services.
    pub const ALL: &'static [Self] = &[
        Self::Idp,
        Self::Vault,
        Self::Auth,
        Self::S3,
        Self::Nfs,
        Self::Registry,
        Self::Webdav,
        Self::Autorag,
        Self::Shield,
        Self::Autopilot,
        Self::Sqs,
        Self::Rdb,
        Self::Csi,
        Self::Console,
        Self::Function,
        Self::Kvstore,
        Self::Table,
        Self::Branch,
        Self::Stack,
        Self::Rag,
        Self::System,
    ];

    /// Canonical lowercase service identifier used in `_gamja.<service>.<table>` and ARNs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idp => "idp",
            Self::Vault => "vault",
            Self::Auth => "auth",
            Self::S3 => "s3",
            Self::Nfs => "nfs",
            Self::Registry => "registry",
            Self::Webdav => "webdav",
            Self::Autorag => "autorag",
            Self::Shield => "shield",
            Self::Autopilot => "autopilot",
            Self::Sqs => "sqs",
            Self::Rdb => "rdb",
            Self::Csi => "csi",
            Self::Console => "console",
            Self::Function => "function",
            Self::Kvstore => "kvstore",
            Self::Table => "table",
            Self::Branch => "branch",
            Self::Stack => "stack",
            Self::Rag => "rag",
            Self::System => "system",
        }
    }

    /// Parses a service name from its canonical lowercase identifier.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "idp" => Ok(Self::Idp),
            "vault" => Ok(Self::Vault),
            "auth" => Ok(Self::Auth),
            "s3" => Ok(Self::S3),
            "nfs" => Ok(Self::Nfs),
            "registry" => Ok(Self::Registry),
            "webdav" => Ok(Self::Webdav),
            "autorag" => Ok(Self::Autorag),
            "shield" => Ok(Self::Shield),
            "autopilot" => Ok(Self::Autopilot),
            "sqs" => Ok(Self::Sqs),
            "rdb" => Ok(Self::Rdb),
            "csi" => Ok(Self::Csi),
            "console" => Ok(Self::Console),
            "function" => Ok(Self::Function),
            "kvstore" => Ok(Self::Kvstore),
            "table" => Ok(Self::Table),
            "branch" => Ok(Self::Branch),
            "stack" => Ok(Self::Stack),
            "rag" => Ok(Self::Rag),
            "system" => Ok(Self::System),
            _ => Err(Error::InvalidArgument(
                format!("unknown platform service '{raw}'").into(),
            )),
        }
    }

    /// Canonical 1-byte wire tag used by `GJTB01` binary schema codecs.
    #[inline]
    pub(crate) const fn to_tag(self) -> u8 {
        match self {
            Self::Idp => 0,
            Self::Vault => 1,
            Self::Auth => 2,
            Self::S3 => 3,
            Self::Nfs => 4,
            Self::Registry => 5,
            Self::Webdav => 6,
            Self::Autorag => 7,
            Self::Shield => 8,
            Self::Autopilot => 9,
            Self::Sqs => 10,
            Self::Rdb => 11,
            Self::System => 12,
            Self::Csi => 13,
            Self::Console => 14,
            Self::Function => 15,
            Self::Kvstore => 16,
            Self::Table => 17,
            Self::Branch => 18,
            Self::Stack => 19,
            Self::Rag => 20,
        }
    }

    /// Decodes a `GJTB01` wire tag into a [`PlatformService`].
    pub(crate) fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Idp),
            1 => Ok(Self::Vault),
            2 => Ok(Self::Auth),
            3 => Ok(Self::S3),
            4 => Ok(Self::Nfs),
            5 => Ok(Self::Registry),
            6 => Ok(Self::Webdav),
            7 => Ok(Self::Autorag),
            8 => Ok(Self::Shield),
            9 => Ok(Self::Autopilot),
            10 => Ok(Self::Sqs),
            11 => Ok(Self::Rdb),
            12 => Ok(Self::System),
            13 => Ok(Self::Csi),
            14 => Ok(Self::Console),
            15 => Ok(Self::Function),
            16 => Ok(Self::Kvstore),
            17 => Ok(Self::Table),
            18 => Ok(Self::Branch),
            19 => Ok(Self::Stack),
            20 => Ok(Self::Rag),
            _ => Err(Error::corruption("unknown platform service wire tag")),
        }
    }
}

impl fmt::Display for PlatformService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ownership classification of a Gamja Table (`User` vs `PlatformManaged`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TableOwnership {
    #[default]
    User,
    PlatformManaged {
        service: PlatformService,
    },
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
    ownership: TableOwnership,
    name: &str,
    throughput: ProvisionedThroughput,
) -> Result<()> {
    match ownership {
        TableOwnership::User => {
            if is_platform_table_name(name) {
                return Err(Error::InvalidArgument(
                    "user tables cannot use reserved '_gamja.' prefix".into(),
                ));
            }
            Ok(())
        }
        TableOwnership::PlatformManaged { service } => {
            validate_platform_table_name(service, name)?;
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
