#![forbid(unsafe_code)]
//! Cross-protocol zero-copy unified view (projection) contracts.
//!
//! Pure POD domain types, ACL/RBAC enforcement, validation bounds, and the
//! synchronous [`ProjectionPort`] trait shared across `pool::projection`,
//! `nfs`, `registry`, `gamja-controller`, and `gamja-console`.

pub mod files_adapter;
mod port;

pub use files_adapter::ProjectedFilesAdapter;
pub use port::{
    CreateProjectionReq, DeleteProjectionReq, MAX_PROJECTION_PATH_BYTES, ProjectedDirPage,
    ProjectedInode, ProjectedInodeKind, ProjectionActor, ProjectionPort, ProjectionRef,
    normalize_relative_path, validate_entry_name, validate_export_path,
};

use crate::branch::BranchId;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, collections::BTreeSet};

pub use crate::projection_id::{MAX_PROJECTION_ID_BYTES, ProjectionId};

/// Maximum entries accepted in a single [`MountProjectionSpec`].
pub const MAX_MOUNTS: usize = 16_384;

/// Maximum principals or role names in a single [`ProjectionRbacScope`] list.
pub const MAX_PROJECTION_RBAC_ENTRIES: usize = 256;

/// Encoded byte length of a canonical [`PreparedReceipt`] (`8 + 16 + 32 + 8`).
pub const ENCODED_RECEIPT_BYTES: usize = 64;

/// Encoded byte length of a canonical [`PreparedReceipt`] plus an `8`-byte sub-receipt offset.
pub const ENCODED_RECEIPT_SPAN_BYTES: usize = 72;

/// Source data domain projected into the unified POSIX namespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectionSource {
    S3Bucket {
        bucket: String,
        prefix: String,
    },
    OciRepositoryTag {
        repository: String,
        reference: String,
    },
}

impl ProjectionSource {
    /// Validate source bucket/prefix or repository/tag bounds.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::S3Bucket { bucket, prefix } => {
                if bucket.is_empty()
                    || bucket.len() > 256
                    || bucket.contains('/')
                    || bucket.chars().any(char::is_control)
                {
                    return Err(Error::InvalidArgument(
                        "invalid S3 projection bucket name".into(),
                    ));
                }
                if prefix.len() > MAX_PROJECTION_PATH_BYTES
                    || prefix.chars().any(char::is_control)
                    || prefix.split('/').any(|seg| seg == "..")
                {
                    return Err(Error::InvalidArgument(
                        "invalid S3 projection prefix".into(),
                    ));
                }
            }
            Self::OciRepositoryTag {
                repository,
                reference,
            } => {
                if repository.is_empty()
                    || repository.len() > 256
                    || repository.chars().any(char::is_control)
                    || repository.split('/').any(|seg| seg == "." || seg == "..")
                    || reference.is_empty()
                    || reference.len() > 256
                    || reference.chars().any(char::is_control)
                {
                    return Err(Error::InvalidArgument(
                        "invalid OCI projection repository or reference".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Canonical lowercase source kind tag.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::S3Bucket { .. } => "s3_bucket",
            Self::OciRepositoryTag { .. } => "oci_repository_tag",
        }
    }
}

/// Write/isolation policy for a projected POSIX mount.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectionMode {
    #[default]
    ReadOnly,
    CowBranchOverlay {
        branch_id: BranchId,
    },
}

impl ProjectionMode {
    /// Validate mode constraints (COW overlay must target a non-main branch).
    pub fn validate(&self) -> Result<()> {
        if let Self::CowBranchOverlay { branch_id } = self
            && branch_id.is_main()
        {
            return Err(Error::InvalidArgument(
                "cow_branch_overlay cannot target reserved 'main' branch".into(),
            ));
        }
        Ok(())
    }

    /// Returns `true` when this projection strictly forbids all POSIX mutations.
    pub const fn is_read_only(&self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Source bucket/repository ACLs preserved across NFS/POSIX projections.
///
/// Enforces fail-closed authorization against privilege escalation:
/// - Empty/control/wildcard identities are rejected.
/// - Non-owners listed in `allowed_principals` or `allow_read_roles` gain read access only.
/// - Non-owners gain write access ONLY when `!read_only_for_non_owners` AND they hold a role
///   explicitly present in `allow_write_roles`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionRbacScope {
    pub owner_principal: String,
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    #[serde(default)]
    pub allow_read_roles: Vec<String>,
    #[serde(default)]
    pub allow_write_roles: Vec<String>,
    #[serde(default)]
    pub read_only_for_non_owners: bool,
}

impl ProjectionRbacScope {
    /// Validate ACL principal and role bounds (rejecting wildcards and control bytes).
    pub fn validate(&self) -> Result<()> {
        validate_principal_token(&self.owner_principal, "invalid rbac owner_principal")?;
        for (list, msg) in [
            (&self.allowed_principals, "invalid rbac allowed_principals"),
            (&self.allow_read_roles, "invalid rbac allow_read_roles"),
            (&self.allow_write_roles, "invalid rbac allow_write_roles"),
        ] {
            if list.len() > MAX_PROJECTION_RBAC_ENTRIES {
                return Err(Error::InvalidArgument(msg.into()));
            }
            for item in list {
                validate_principal_token(item, msg)?;
            }
        }
        Ok(())
    }

    /// Fail-closed authorization check for a caller `principal` and `roles`.
    pub fn authorize<S: AsRef<str>>(
        &self,
        principal: &str,
        roles: &[S],
        is_write: bool,
    ) -> Result<()> {
        if validate_principal_token(principal, "unauthorized").is_err() {
            return Err(Error::Unauthorized);
        }
        if principal == self.owner_principal {
            return Ok(());
        }
        if is_write {
            if !self.read_only_for_non_owners && has_matching_role(roles, &self.allow_write_roles) {
                return Ok(());
            }
            return Err(Error::Unauthorized);
        }
        if self.allowed_principals.iter().any(|p| p == principal)
            || has_matching_role(roles, &self.allow_read_roles)
            || has_matching_role(roles, &self.allow_write_roles)
        {
            return Ok(());
        }
        Err(Error::Unauthorized)
    }
}

fn has_matching_role<S: AsRef<str>>(caller_roles: &[S], allowed_roles: &[String]) -> bool {
    caller_roles.iter().any(|role| {
        let r = role.as_ref();
        !r.is_empty() && r != "*" && allowed_roles.iter().any(|allowed| allowed == r)
    })
}

fn validate_principal_token(token: &str, msg: &'static str) -> Result<()> {
    if token.is_empty() || token == "*" || token.len() > 256 || token.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(msg.into()));
    }
    Ok(())
}

/// Encode a [`PreparedReceipt`] into canonical 64-byte wire format.
pub fn encode_receipt_bytes(receipt: &PreparedReceipt) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENCODED_RECEIPT_BYTES);
    out.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.content_hash.0);
    out.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
    out
}

/// Encode a [`PreparedReceipt`] plus a sub-receipt `receipt_offset` (`64` bytes when `0`, `72` otherwise).
pub fn encode_receipt_span_bytes(receipt: &PreparedReceipt, receipt_offset: u64) -> Vec<u8> {
    let mut out = encode_receipt_bytes(receipt);
    if receipt_offset != 0 {
        out.extend_from_slice(&receipt_offset.to_be_bytes());
    }
    out
}

/// Decode canonical `receipt_bytes` (`64` or `72` bytes) into `(PreparedReceipt, receipt_offset)`.
pub fn decode_receipt_bytes(bytes: &[u8]) -> Result<(PreparedReceipt, u64)> {
    if bytes.len() != ENCODED_RECEIPT_BYTES && bytes.len() != ENCODED_RECEIPT_SPAN_BYTES {
        return Err(Error::InvalidArgument(
            "receipt_bytes must be 64 or 72 bytes".into(),
        ));
    }
    let dataset_id = DatasetId(model::binary::read_u64_be(&bytes[..8])?);
    let operation_id = OperationId(model::binary::read_u128_be(&bytes[8..24])?);
    let content_hash = ChunkId(model::binary::read_bytes::<32>(&bytes[24..56])?);
    let logical_bytes = model::binary::read_u64_be(&bytes[56..64])?;
    let receipt_offset = if bytes.len() == ENCODED_RECEIPT_SPAN_BYTES {
        model::binary::read_u64_be(&bytes[64..72])?
    } else {
        0
    };
    Ok((
        PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash,
            logical_bytes,
        },
        receipt_offset,
    ))
}

/// Single contiguous chunk/receipt span inside a projected virtual file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedChunkSpan {
    pub logical_offset: u64,
    pub length: u64,
    pub chunk_id: [u8; 32],
    pub receipt_bytes: Vec<u8>,
}

impl ProjectedChunkSpan {
    /// Construct a [`ProjectedChunkSpan`] directly from a [`PreparedReceipt`].
    pub fn from_receipt(logical_offset: u64, length: u64, receipt: &PreparedReceipt) -> Self {
        Self {
            logical_offset,
            length,
            chunk_id: receipt.content_hash.0,
            receipt_bytes: encode_receipt_bytes(receipt),
        }
    }

    /// Decode `(PreparedReceipt, receipt_offset)` and validate span bounds.
    pub fn decode_receipt(&self) -> Result<(PreparedReceipt, u64)> {
        let (receipt, receipt_offset) = decode_receipt_bytes(&self.receipt_bytes)?;
        let span_end = receipt_offset
            .checked_add(self.length)
            .ok_or(Error::InvalidArgument(
                "projected span offset overflow".into(),
            ))?;
        if self.length == 0 || span_end > receipt.logical_bytes {
            return Err(Error::InvalidArgument(
                "projected chunk span exceeds receipt logical_bytes".into(),
            ));
        }
        Ok((receipt, receipt_offset))
    }
}

/// Source S3 object or OCI layer/file entry projected into the POSIX tree with 0 copied bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedSourceObject {
    pub logical_path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub chunks: Vec<ProjectedChunkSpan>,
}

impl ProjectedSourceObject {
    /// Normalize and validate `logical_path` and cumulative non-overlapping chunk spans.
    pub fn validate(&self) -> Result<Vec<String>> {
        let segments = normalize_relative_path(&self.logical_path)?;
        if self.size_bytes == 0 && !self.chunks.is_empty() {
            return Err(Error::InvalidArgument(
                "zero-byte projected object must have no chunk spans".into(),
            ));
        }
        if self.size_bytes > 0 && self.chunks.is_empty() {
            return Err(Error::InvalidArgument(
                "non-empty projected object must provide chunk spans".into(),
            ));
        }
        let mut cursor = 0u64;
        for span in &self.chunks {
            span.decode_receipt()?;
            if span.logical_offset != cursor {
                return Err(Error::InvalidArgument(
                    "projected chunk spans must be contiguous from offset 0".into(),
                ));
            }
            cursor = cursor
                .checked_add(span.length)
                .ok_or(Error::InvalidArgument(
                    "projected object size overflow".into(),
                ))?;
        }
        if cursor != self.size_bytes {
            return Err(Error::InvalidArgument(
                "projected chunk spans sum does not match size_bytes".into(),
            ));
        }
        Ok(segments)
    }
}

/// Descriptor specifying a zero-copy unified projection mount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountProjectionSpec {
    pub projection_id: ProjectionId,
    pub export_path: String,
    pub source: ProjectionSource,
    pub mode: ProjectionMode,
    pub rbac: ProjectionRbacScope,
    #[serde(default)]
    pub entries: Vec<ProjectedSourceObject>,
}

/// Proof of complete mount validation, borrowing the immutable input so it
/// cannot be changed between admission and storage.
#[derive(Debug)]
pub struct ValidatedMountProjectionSpec<'a>(&'a MountProjectionSpec);

impl<'a> ValidatedMountProjectionSpec<'a> {
    pub fn spec(&self) -> &'a MountProjectionSpec {
        self.0
    }
}

/// Sort by components rather than raw path bytes so a file sorts immediately
/// before its first descendant, even if a sibling name sorts before '/'.
#[derive(PartialEq, Eq)]
struct NormalizedFilePath(String);

impl Ord for NormalizedFilePath {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.split('/').cmp(other.0.split('/'))
    }
}

impl PartialOrd for NormalizedFilePath {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn validated_file_paths(entries: &[ProjectedSourceObject]) -> Result<BTreeSet<NormalizedFilePath>> {
    let mut paths = BTreeSet::new();
    for entry in entries {
        // Retain just one complete normalized path per file, never directory
        // prefixes. Entry validation still runs in request order.
        if !paths.insert(NormalizedFilePath(entry.validate()?.join("/"))) {
            return Err(Error::InvalidArgument(
                "duplicate projected logical_path".into(),
            ));
        }
    }
    Ok(paths)
}

impl MountProjectionSpec {
    /// Validate mount spec, export path, RBAC scope, and unique normalized entry paths.
    pub fn validate(&self) -> Result<()> {
        self.validated().map(|_| ())
    }

    /// Validate once and carry the proof across in-process create boundaries.
    pub fn validated(&self) -> Result<ValidatedMountProjectionSpec<'_>> {
        validate_export_path(&self.export_path)?;
        self.source.validate()?;
        self.mode.validate()?;
        self.rbac.validate()?;
        if self.entries.len() > MAX_MOUNTS {
            return Err(Error::InvalidArgument(
                "projection mount entries exceed maximum bound".into(),
            ));
        }
        let file_paths = validated_file_paths(&self.entries)?;
        for (parent, next) in file_paths.iter().zip(file_paths.iter().skip(1)) {
            if next
                .0
                .strip_prefix(parent.0.as_str())
                .is_some_and(|suffix| suffix.starts_with('/'))
            {
                return Err(Error::InvalidArgument(
                    "projected file path collides with synthetic directory path".into(),
                ));
            }
        }
        Ok(ValidatedMountProjectionSpec(self))
    }
}

