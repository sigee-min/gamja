//! Zero-copy data branching, time-travel (`as_of`), diff, and atomic merge contracts.
//!
//! Pure POD domain types, validation bounds, and the synchronous [`BranchPort`] trait.

pub use crate::branch_owner::{
    BranchFrameFormat, BranchFrameFormatSource, BranchOwner, MAX_BRANCH_OWNER_BYTES,
    MAX_QUALIFIED_OWNER_BYTES,
};

pub use crate::sql_value::RdbValue as SqlValue;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

pub use crate::branch_merge::{
    ApplyOutcome, ApplyReport, BranchMergeApplier, MergeCtx, MergePass, TableMergePort,
    TypedChange, TypedChangePayload,
};

/// Reserved canonical name for the default trunk branch.
pub const MAIN_BRANCH: &str = "main";

/// Envelope sentinel prefix used to carry `(branch_name, as_of_ms)` across `ObjectService`.
pub const BRANCH_ENVELOPE_PREFIX: &str = "\x1ebr\x1e";

/// Self-describing magic tag for receipt-backed branch overlay values.
pub const BRANCH_RECEIPT_MAGIC: &[u8] = model::binary::Magic::BranchReceipt.as_bytes();

/// Maximum byte length of a validated [`BranchId`].
pub const MAX_BRANCH_ID_BYTES: usize = crate::validation::MAX_BRANCH_ID_BYTES;

/// Maximum byte length of a [`BranchScope`] target identifier.
pub const MAX_BRANCH_SCOPE_BYTES: usize = 256;

/// Maximum number of entries returned by a single `diff_branches` page.
pub const MAX_BRANCH_DIFF_LIMIT: usize = 1000;

/// Maximum byte length of a validated resumable merge identifier (`merge_id`).
pub const MAX_MERGE_ID_BYTES: usize = 128;

/// Maximum byte length of an opaque diff pagination cursor.
pub const MAX_DIFF_CURSOR_BYTES: usize = 8192;

/// Validate a resumable `merge_id` (`1..=128` ASCII `[a-zA-Z0-9._/-]`).
pub fn validate_merge_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > MAX_MERGE_ID_BYTES
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(Error::InvalidArgument(
            "merge_id must be 1..=128 ASCII [a-zA-Z0-9._/-] bytes".into(),
        ));
    }
    Ok(())
}

/// Validated branch identifier (`1..=128` ASCII `[a-zA-Z0-9._/-]`).
///
/// Rejects leading/trailing `/`, empty path segments (`//`), `.` / `..` segments,
/// and non-ASCII or control characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BranchId(String);

impl BranchId {
    /// Construct the reserved `"main"` branch identifier.
    pub fn main() -> Self {
        Self(MAIN_BRANCH.to_owned())
    }

    /// Parse and validate a branch identifier string.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let s = input.as_ref();
        Self::validate_str(s)?;
        Ok(Self(s.to_owned()))
    }

    /// Validate a candidate branch identifier without allocating.
    pub fn validate_str(s: &str) -> Result<()> {
        crate::validation::validate_branch_id(s)
    }

    /// Borrow the raw branch identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the raw UTF-8 bytes of this branch identifier.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns `true` if this identifier names the reserved `"main"` branch.
    pub fn is_main(&self) -> bool {
        self.0 == MAIN_BRANCH
    }
}

impl Default for BranchId {
    fn default() -> Self {
        Self::main()
    }
}

impl AsRef<str> for BranchId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BranchId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for BranchId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<BranchId> for String {
    fn from(value: BranchId) -> Self {
        value.0
    }
}

/// Logical data domain owned by a branch.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum BranchScope {
    Bucket(String),
    Table(String),
    Volume(String),
    Namespace(String),
    Database(String),
}

impl BranchScope {
    /// Validate scope identifier bounds (`1..=256` non-control UTF-8 bytes).
    pub fn validate(&self) -> Result<()> {
        let target = self.target();
        if target.is_empty()
            || target.len() > MAX_BRANCH_SCOPE_BYTES
            || target.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument(
                "branch scope target must be 1..=256 non-control UTF-8 bytes".into(),
            ));
        }
        Ok(())
    }

    /// Canonical lowercase kind tag.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Bucket(_) => "bucket",
            Self::Table(_) => "table",
            Self::Volume(_) => "volume",
            Self::Namespace(_) => "namespace",
            Self::Database(_) => "database",
        }
    }

    /// Borrow the scope target name.
    pub fn target(&self) -> &str {
        match self {
            Self::Bucket(s)
            | Self::Table(s)
            | Self::Volume(s)
            | Self::Namespace(s)
            | Self::Database(s) => s,
        }
    }
}

/// Point-in-time read or branch-origin selector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AsOfPoint {
    #[default]
    Latest,
    Generation(u64),
    TimestampMs(u64),
}

impl AsOfPoint {
    /// Returns `true` when this selector targets the live latest head.
    pub const fn is_latest(self) -> bool {
        matches!(self, Self::Latest)
    }

    /// Validate point-in-time bounds.
    pub fn validate(self) -> Result<()> {
        Ok(())
    }
}

/// Optional `branch_name` and `as_of_ms` selector embeddable in table/object/block DTOs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ms: Option<u64>,
}

impl BranchSelector {
    /// Validate optional `branch_name` if present.
    pub fn validate(&self) -> Result<()> {
        if let Some(name) = &self.branch_name {
            BranchId::validate_str(name)?;
        }
        Ok(())
    }

    /// Parse the optional `branch_name` into a validated [`BranchId`].
    pub fn branch_id(&self) -> Result<Option<BranchId>> {
        self.branch_name.as_deref().map(BranchId::parse).transpose()
    }

    /// Convert `as_of_ms` into an [`AsOfPoint`].
    pub const fn as_of_point(&self) -> AsOfPoint {
        match self.as_of_ms {
            Some(ts) => AsOfPoint::TimestampMs(ts),
            None => AsOfPoint::Latest,
        }
    }

    /// Returns `true` when the request targets the live `"main"` fast path.
    pub fn is_main_latest(&self) -> bool {
        self.as_of_ms.is_none()
            && self
                .branch_name
                .as_deref()
                .is_none_or(|name| name == MAIN_BRANCH)
    }

    /// Encode `(self, key)` into the canonical `\x1ebr\x1e<branch>\x1e<as_of>\x1e<key>` envelope,
    /// returning `key` verbatim for `main/latest` while rejecting embedded control characters.
    pub fn encode_envelope(&self, key: &str) -> Result<String> {
        self.validate()?;
        reject_control_chars(key, "object key")?;
        if self.is_main_latest() {
            return Ok(key.to_owned());
        }
        let branch = self.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
        let as_of = self.as_of_ms.map(|ts| ts.to_string()).unwrap_or_default();
        let encoded = format!("{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e{key}");
        if encoded.len() > 4096 {
            return Err(Error::InvalidArgument(
                "branch-qualified object key exceeds 4096 bytes".into(),
            ));
        }
        Ok(encoded)
    }

    /// Decode a branch-prefixed key envelope if present, returning `Ok(None)` for ordinary `main` keys.
    pub fn decode_envelope(raw_key: &str) -> Result<Option<(Self, &str)>> {
        let Some(rest) = raw_key.strip_prefix(BRANCH_ENVELOPE_PREFIX) else {
            return Ok(None);
        };
        let Some((branch_raw, rest)) = rest.split_once('\x1e') else {
            return Err(Error::InvalidArgument(
                "malformed branch key envelope".into(),
            ));
        };
        let Some((as_of_raw, inner_key)) = rest.split_once('\x1e') else {
            return Err(Error::InvalidArgument(
                "malformed branch key envelope".into(),
            ));
        };
        let branch_id = BranchId::parse(branch_raw)?;
        let as_of_ms =
            if as_of_raw.is_empty() {
                None
            } else {
                if !as_of_raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::InvalidArgument(
                        "invalid branch envelope as_of_ms".into(),
                    ));
                }
                Some(as_of_raw.parse::<u64>().map_err(|_| {
                    Error::InvalidArgument("invalid branch envelope as_of_ms".into())
                })?)
            };
        reject_control_chars(inner_key, "object key")?;
        let branch_name = (!branch_id.is_main()).then(|| branch_id.as_str().to_owned());
        Ok(Some((
            Self {
                branch_name,
                as_of_ms,
            },
            inner_key,
        )))
    }

    /// Strip the `\x1ebr\x1e<branch>\x1e<as_of>\x1e` prefix matching `self` without allocation.
    pub fn strip_envelope_prefix<'a>(&self, raw_key: &'a str) -> &'a str {
        match Self::decode_envelope(raw_key) {
            Ok(Some((decoded, inner)))
                if decoded.as_of_ms == self.as_of_ms
                    && decoded.branch_name.as_deref().unwrap_or(MAIN_BRANCH)
                        == self.branch_name.as_deref().unwrap_or(MAIN_BRANCH) =>
            {
                inner
            }
            _ => raw_key,
        }
    }
}

fn reject_control_chars(value: &str, label: &str) -> Result<()> {
    if value.contains('\x1e') || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(
            format!("{label} must not contain control separator or control characters").into(),
        ));
    }
    Ok(())
}

/// Lifecycle state of a branch record in the branch catalog.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchStatus {
    #[default]
    Active,
    Merging,
    Merged,
    Deleted,
}

impl BranchStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Merging => "merging",
            Self::Merged => "merged",
            Self::Deleted => "deleted",
        }
    }
}

impl fmt::Display for BranchStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Durable metadata record describing one zero-copy COW branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchRef {
    pub branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_branch: Option<BranchId>,
    pub scope: BranchScope,
    pub base_generation: u64,
    pub base_timestamp_ms: u64,
    pub created_at_ms: u64,
    pub overlay_key_count: u64,
    pub status: BranchStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<BranchOwner>,
}

pub use crate::branch_stack::MemberService;

/// Typed key identifying a single entity in a branch diff or merge conflict.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "service", rename_all = "snake_case")]
pub enum DiffKey {
    S3 {
        bucket: String,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version_id: Option<String>,
    },
    Table {
        table: String,
        pk: crate::table::Item,
    },
    Rdb {
        database: String,
        schema: String,
        table: String,
        pk: Vec<SqlValue>,
    },
    RdbSchema {
        database: String,
        schema: String,
        table: String,
    },
}

impl DiffKey {
    pub const fn service(&self) -> MemberService {
        match self {
            Self::S3 { .. } => MemberService::S3,
            Self::Table { .. } => MemberService::Table,
            Self::Rdb { .. } | Self::RdbSchema { .. } => MemberService::Rdb,
        }
    }
}

/// Classification of a typed entity-level difference between two branches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchDiffKind {
    Added,
    Modified,
    Deleted,
}

/// Single typed delta entry returned by [`BranchPort::diff_branches`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchDiffEntry {
    pub service: MemberService,
    pub key: DiffKey,
    pub change: BranchDiffKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_etag: Option<String>,
}

/// Side names correspond to the ETags in the matching entry. Nulls are
/// represented inside a present typed row, never as a missing side.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub enum DiffImage {
    Absent,
    Unavailable,
    Oversized,
    Table(crate::table::Item),
    Rdb(Vec<(String, SqlValue)>),
    S3Bytes(u64),
}

impl std::fmt::Debug for DiffImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted diff image]")
    }
}

pub const MAX_IMAGE_BYTES: usize = 32 * 1024;
pub const MAX_DETAIL_ENTRIES: usize = 8;
pub const MAX_STACK_DIFF_BYTES: usize = 1024 * 1024;

impl DiffImage {
    pub fn bounded(self) -> Self {
        // Bound the encoding scratch space even for a large slab-backed row.
        // JSON cannot carry a non-finite SQL float as a typed number.
        fn representable(value: &SqlValue) -> bool {
            match value {
                SqlValue::Float4(v) => v.is_finite(),
                SqlValue::Float8(v) => v.is_finite(),
                SqlValue::Vector(v) => v.iter().all(|v| v.is_finite()),
                SqlValue::Array(v) => v.iter().all(representable),
                _ => true,
            }
        }
        if let Self::Rdb(row) = &self
            && row.iter().any(|(_, v)| !representable(v))
        {
            return Self::Unavailable;
        }
        let mut buffer = vec![0; MAX_IMAGE_BYTES];
        match serde_json::to_writer(buffer.as_mut_slice(), &self) {
            Ok(()) => self,
            Err(e) if e.io_error_kind() == Some(std::io::ErrorKind::WriteZero) => Self::Oversized,
            Err(_) => Self::Unavailable,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiffImages {
    pub base: DiffImage,
    pub main: DiffImage,
    pub branch: DiffImage,
}

/// One bounded page of typed branch diff entries (at most [`MAX_BRANCH_DIFF_LIMIT`] entries).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffPage {
    #[serde(default)]
    pub entries: Vec<BranchDiffEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Three-way conflict-handling policy applied by [`BranchPort::merge_branch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeStrategy {
    #[default]
    FailOnConflict,
    PreferBranch,
    PreferMain,
}

/// Outcome summary of a [`BranchPort::merge_branch`] invocation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeReport {
    pub merge_id: String,
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    pub strategy: MergeStrategy,
    pub applied: u64,
    pub skipped: u64,
    #[serde(default)]
    pub conflicts: Vec<BranchDiffEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_generation: Option<u64>,
    pub merged_at_ms: u64,
}

/// Request to create a zero-copy COW branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBranchReq {
    pub branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_branch: Option<BranchId>,
    pub scope: BranchScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<AsOfPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<BranchOwner>,
}

impl CreateBranchReq {
    pub fn validate(&self) -> Result<()> {
        if self.branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot create reserved 'main' branch".into(),
            ));
        }
        if let Some(parent) = &self.parent_branch
            && parent == &self.branch_id
        {
            return Err(Error::InvalidArgument(
                "branch parent_branch cannot equal branch_id".into(),
            ));
        }
        self.scope.validate()?;
        if let Some(as_of) = self.as_of {
            as_of.validate()?;
        }
        Ok(())
    }
}

/// Request for typed differences; main-target comparisons scan the source delta, while
/// historical branch comparisons also examine lineage and history candidates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffBranchReq {
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl DiffBranchReq {
    pub fn validate(&self) -> Result<()> {
        if let Some(cursor) = &self.cursor
            && (cursor.is_empty()
                || cursor.len() > MAX_DIFF_CURSOR_BYTES
                || cursor.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "diff cursor must be 1..=8192 non-control bytes".into(),
            ));
        }
        if let Some(limit) = self.limit
            && (limit == 0 || limit > MAX_BRANCH_DIFF_LIMIT)
        {
            return Err(Error::InvalidArgument(
                "diff limit must be within 1..=1000".into(),
            ));
        }
        Ok(())
    }
}

/// Request to merge `source_branch` into `target_branch` through service write paths.
/// An unfinished table merge can resume with `PreferMain` after `FailOnConflict`
/// reports conflicts. The original merge identity and cursor are retained, and the new
/// policy is persisted before any further effects. An omitted ID uses the source binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeBranchReq {
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    #[serde(default)]
    pub strategy: MergeStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_id: Option<String>,
}

impl MergeBranchReq {
    pub fn validate(&self) -> Result<()> {
        if self.source_branch.is_main() {
            return Err(Error::InvalidArgument(
                "source_branch cannot be reserved 'main'".into(),
            ));
        }
        if !self.target_branch.is_main() {
            return Err(Error::InvalidArgument(
                "typed branch merge supports target_branch = main only".into(),
            ));
        }
        if let Some(id) = &self.merge_id {
            validate_merge_id(id)?;
        }
        Ok(())
    }
}

/// Request to delete a branch and release its GC pins and overlay keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteBranchReq {
    pub branch_id: BranchId,
}

impl DeleteBranchReq {
    pub fn validate(&self) -> Result<()> {
        if self.branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot delete reserved 'main' branch".into(),
            ));
        }
        Ok(())
    }
}

/// Digest of one exact legacy partition key, sort key and binary value.
/// No historical identity can be inferred from these bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyObservation {
    pub id: BranchId,
    pub digest: [u8; 32],
}

impl LegacyObservation {
    pub fn new(id: BranchId, value: &[u8]) -> Self {
        let digest = model::ChunkId::from_parts([
            b"branch/legacy/v1".as_slice(),
            &(id.as_bytes().len() as u64).to_be_bytes(),
            id.as_bytes(),
            value,
        ])
        .0;
        Self { id, digest }
    }
    pub fn operation(&self, incarnation: u64) -> [u8; 16] {
        let hash = model::ChunkId::from_parts([
            b"branch/orphan/v1".as_slice(),
            &self.digest,
            &incarnation.to_be_bytes(),
            self.id.as_bytes(),
        ]);
        let mut key = [0; 16];
        key.copy_from_slice(&hash.0[..16]);
        key
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanHold {
    pub observation: LegacyObservation,
    pub reservation: crate::table::decision::BranchReservation,
}

impl OrphanHold {
    pub fn validate(&self) -> Result<()> {
        let r = &self.reservation;
        r.validate()?;
        if r.phase != crate::table::decision::BranchPhase::Inspect
            || r.fork.is_some()
            || r.branch != self.observation.id.as_str()
            || r.revision - r.incarnation > 1
            || self.observation.digest == [0; 32]
            || self.observation.operation(r.incarnation) != r.operation
        {
            return Err(Error::conflict("invalid orphan retirement proof"));
        }
        Ok(())
    }
}

/// Only resource identifiers cross the admin inventory boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedOwners {
    pub frames: Vec<String>,
    pub stacks: Vec<String>,
}

/// Synchronous local/control-plane port for zero-copy COW branching and time-travel resolution.
pub trait BranchPort: Send + Sync {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef>;
    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef>;
    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>>;
    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()>;
    fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage>;
    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport>;
    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64>;
    /// No immutable, incarnation-bound historical owner resolver exists.
    fn adopt_legacy_owner(&self, _: &BranchId, _: &BranchOwner) -> Result<()> {
        Err(Error::Unauthorized)
    }
    fn inspect_orphan(&self, _: &LegacyObservation) -> Result<Option<OrphanHold>> {
        Ok(None)
    }
    fn finalize_orphan(&self, _: &OrphanHold) -> Result<()> {
        Err(Error::FeatureNotActive)
    }
    fn unresolved_owners(&self) -> Result<UnresolvedOwners> {
        Err(Error::FeatureNotActive)
    }
    /// Report the active branch reference frame format (`GJBR01` vs `GJBR02`).
    fn branch_frame_format(&self) -> Result<BranchFrameFormat>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_id_validation_and_selector_roundtrip() -> Result<()> {
        assert!(BranchId::main().as_str() == MAIN_BRANCH && BranchId::main().is_main());
        assert!(
            BranchId::parse("feature/exp-1.v2_a").is_ok()
                && !BranchId::parse("feature/exp-1")?.is_main()
        );
        let over = "a".repeat(MAX_BRANCH_ID_BYTES + 1);
        for bad in [
            "",
            "/leading",
            "trailing/",
            "double//slash",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "bad space",
            "bad$char",
            over.as_str(),
        ] {
            assert!(BranchId::parse(bad).is_err());
        }
        assert!(BranchId::parse("a".repeat(MAX_BRANCH_ID_BYTES)).is_ok());

        let sel = BranchSelector::default();
        assert!(sel.is_main_latest() && sel.as_of_point() == AsOfPoint::Latest);
        let dec: BranchSelector =
            serde_json::from_str(r#"{"branch_name":"dev/test","as_of_ms":1700000000000}"#).unwrap();
        dec.validate()?;
        assert_eq!(
            (
                dec.branch_id()?.unwrap().as_str(),
                dec.as_of_point(),
                dec.is_main_latest()
            ),
            ("dev/test", AsOfPoint::TimestampMs(1_700_000_000_000), false)
        );
        assert!(
            serde_json::from_str::<BranchSelector>("{}")
                .unwrap()
                .is_main_latest()
        );

        let req = CreateBranchReq {
            branch_id: BranchId::parse("exp-1")?,
            parent_branch: None,
            scope: BranchScope::Table("orders".into()),
            as_of: Some(AsOfPoint::Generation(42)),
            owner: Some(BranchOwner::parse("v1 https://issuer.test root sub alice")?),
        };
        req.validate()?;
        assert_eq!(
            serde_json::from_str::<CreateBranchReq>(&serde_json::to_string(&req).unwrap()).unwrap(),
            req
        );

        // A72: Canonical BranchSelector envelope codec round-trips and rejects embedded \x1e / controls.
        let main_sel = BranchSelector::default();
        assert_eq!(main_sel.encode_envelope("dir/a.txt")?, "dir/a.txt");
        assert!(BranchSelector::decode_envelope("dir/a.txt")?.is_none());

        let feat = BranchSelector {
            branch_name: Some("exp/v1".into()),
            as_of_ms: Some(1_700_000_000_123),
        };
        let env = feat.encode_envelope("dir/a.txt")?;
        assert!(env.starts_with(BRANCH_ENVELOPE_PREFIX));
        assert_eq!(
            BranchSelector::decode_envelope(&env)?,
            Some((feat.clone(), "dir/a.txt"))
        );
        assert_eq!(feat.strip_envelope_prefix(&env), "dir/a.txt");

        let main_as_of = BranchSelector {
            branch_name: None,
            as_of_ms: Some(42),
        };
        let main_env = main_as_of.encode_envelope("k.bin")?;
        assert_eq!(
            BranchSelector::decode_envelope(&main_env)?,
            Some((main_as_of.clone(), "k.bin"))
        );
        assert_eq!(main_as_of.strip_envelope_prefix(&main_env), "k.bin");

        for bad_key in [
            "bad\x1ekey",
            "bad\0key",
            "bad\nkey",
            &format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1ekey"),
        ] {
            assert!(
                feat.encode_envelope(bad_key).is_err(),
                "expected rejection for {bad_key:?}"
            );
            assert!(
                main_sel.encode_envelope(bad_key).is_err(),
                "expected main rejection for {bad_key:?}"
            );
        }
        for bad_env in [
            format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1einner\x1esmuggle"),
            format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1einner\0smuggle"),
            format!("{BRANCH_ENVELOPE_PREFIX}../bad\x1e\x1ekey"),
            format!("{BRANCH_ENVELOPE_PREFIX}exp\x1enonnum\x1ekey"),
        ] {
            assert!(
                BranchSelector::decode_envelope(&bad_env).is_err(),
                "expected decode failure for {bad_env:?}"
            );
        }
        Ok(())
    }
}
