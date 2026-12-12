//! Core value types, plan schema, options, and reports for the reconcile engine.

use crate::engine::digest::canonical_json_digest;
use crate::engine::error::{EngineError, PlanError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::time::Duration;

/// Stable versioned format tag for serialized reconcile plans.
pub const PLAN_FORMAT_V1: &str = "gamja.stack.plan/v1";

/// Default bounded concurrency for parallel describe and level execution.
pub const DEFAULT_CONCURRENCY: usize = 16;

/// Default deployment lease time-to-live (30 seconds).
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);

/// Default deployment lease background renewal period (10 seconds).
pub const DEFAULT_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);

/// Closed taxonomy of declarative stack resource kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResourceKind {
    Bucket,
    BucketPolicy,
    Table,
    RdbDatabase,
    RdbRole,
    KvCluster,
    Queue,
    Function,
    IamPolicy,
    IamRole,
    Trigger,
    AutoIndex,
}

impl ResourceKind {
    /// All closed variants in canonical order.
    pub const ALL: [Self; 12] = [
        Self::Bucket,
        Self::BucketPolicy,
        Self::Table,
        Self::RdbDatabase,
        Self::RdbRole,
        Self::KvCluster,
        Self::Queue,
        Self::Function,
        Self::IamPolicy,
        Self::IamRole,
        Self::Trigger,
        Self::AutoIndex,
    ];

    /// Canonical camelCase string identifier matching serde serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bucket => "bucket",
            Self::BucketPolicy => "bucketPolicy",
            Self::Table => "table",
            Self::RdbDatabase => "rdbDatabase",
            Self::RdbRole => "rdbRole",
            Self::KvCluster => "kvCluster",
            Self::Queue => "queue",
            Self::Function => "function",
            Self::IamPolicy => "iamPolicy",
            Self::IamRole => "iamRole",
            Self::Trigger => "trigger",
            Self::AutoIndex => "autoIndex",
        }
    }

    /// Parses a canonical camelCase kind identifier.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "bucket" => Some(Self::Bucket),
            "bucketPolicy" => Some(Self::BucketPolicy),
            "table" => Some(Self::Table),
            "rdbDatabase" => Some(Self::RdbDatabase),
            "rdbRole" => Some(Self::RdbRole),
            "kvCluster" => Some(Self::KvCluster),
            "queue" => Some(Self::Queue),
            "function" => Some(Self::Function),
            "iamPolicy" => Some(Self::IamPolicy),
            "iamRole" => Some(Self::IamRole),
            "trigger" => Some(Self::Trigger),
            "autoIndex" => Some(Self::AutoIndex),
            _ => None,
        }
    }

    /// Returns `true` for stateful data kinds whose immutable field changes fail planning
    /// rather than silently replacing stored data.
    pub const fn is_data_kind(self) -> bool {
        matches!(
            self,
            Self::Bucket | Self::Table | Self::RdbDatabase | Self::KvCluster
        )
    }

    /// Safety default deletion policy: data kinds default to `Retain`, others to `Delete`.
    pub const fn default_deletion_policy(self) -> DeletionPolicy {
        if self.is_data_kind() {
            DeletionPolicy::Retain
        } else {
            DeletionPolicy::Delete
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable logical address identifying a resource node within a stack graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceAddr {
    pub kind: ResourceKind,
    pub logical: String,
}

impl ResourceAddr {
    /// Creates a new logical resource address.
    pub fn new(kind: ResourceKind, logical: impl Into<String>) -> Self {
        Self {
            kind,
            logical: logical.into(),
        }
    }

    /// Encodes this address into a lossless map-key string (`<kind>:<logical>`).
    pub fn to_key(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.logical)
    }

    /// Decodes a map-key string produced by [`Self::to_key`].
    pub fn parse_key(raw: &str) -> Option<Self> {
        let (kind_str, logical) = raw.split_once(':')?;
        let kind = ResourceKind::parse(kind_str)?;
        Some(Self {
            kind,
            logical: logical.to_owned(),
        })
    }
}

impl fmt::Display for ResourceAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.kind.as_str(), self.logical)
    }
}

/// Target-resolved physical name of a resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PhysicalName(pub String);

impl PhysicalName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for PhysicalName {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<String> for PhysicalName {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Display for PhysicalName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Live server-assigned or name-derived physical identifier returned by a driver.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PhysicalId(pub String);

// Count comparisons at the key itself so even a scan that bypasses the
// ownership index is visible to the journal regression test.
impl PartialEq for PhysicalId {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(debug_assertions)]
        super::work::count(|counts| counts.comparisons += 1);
        self.0 == other.0
    }
}

impl std::hash::Hash for PhysicalId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialOrd for PhysicalId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PhysicalId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        #[cfg(debug_assertions)]
        super::work::count(|counts| counts.comparisons += 1);
        self.0.cmp(&other.0)
    }
}

impl PhysicalId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for PhysicalId {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<String> for PhysicalId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Display for PhysicalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lowercase hexadecimal SHA-256 content digest.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest(pub String);

impl Digest {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Digest {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<String> for Digest {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Prune behavior when a managed resource is removed from the desired graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeletionPolicy {
    Retain,
    Delete,
}

/// One typed desired resource node in a [`crate::engine::ResourceGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceNode {
    pub addr: ResourceAddr,
    pub physical: PhysicalName,
    pub desired: Value,
    pub desired_digest: Digest,
    pub deps: Vec<ResourceAddr>,
    pub deletion: DeletionPolicy,
    pub adopt: bool,
}

impl ResourceNode {
    /// Builds a [`ResourceNode`] and computes its canonical `desired_digest`.
    pub fn new(
        addr: ResourceAddr,
        physical: impl Into<PhysicalName>,
        desired: Value,
        deps: Vec<ResourceAddr>,
        deletion: DeletionPolicy,
        adopt: bool,
    ) -> Result<Self, EngineError> {
        let desired_digest = canonical_json_digest(&desired)?;
        Ok(Self {
            addr,
            physical: physical.into(),
            desired,
            desired_digest,
            deps,
            deletion,
            adopt,
        })
    }
}

/// Ordering strategy when replacing a non-data resource whose immutable field changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReplaceStrategy {
    /// Server-assigned IDs (e.g. event source mappings): create new, update dependents, delete old.
    CreateBeforeDelete,
    /// Name-keyed resources: detach dependents, delete old, create new, re-attach dependents.
    DeleteBeforeCreate,
}

/// Observed live state returned by [`crate::engine::Driver::describe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum Live {
    Absent,
    Present {
        id: PhysicalId,
        observed: Value,
        owned_marker: Option<String>,
        bindings: Vec<DependencyBinding>,
    },
}

impl Live {
    pub(crate) fn normalize_bindings(&mut self) {
        if let Self::Present { bindings, .. } = self {
            bindings.sort();
            bindings.dedup();
        }
    }
}

/// A dependency resolved to the actual physical ID a live resource uses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyBinding {
    pub addr: ResourceAddr,
    pub id: PhysicalId,
}

/// One field-level difference classified as mutable or immutable by a driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldChange {
    pub path: String,
    pub before: Value,
    pub after: Value,
    pub immutable: bool,
}

/// Pure field diff produced by [`crate::engine::Driver::diff`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldDiff {
    pub changes: Vec<FieldChange>,
}

impl FieldDiff {
    /// Creates an empty diff (no differences).
    pub fn empty() -> Self {
        Self {
            changes: Vec::new(),
        }
    }

    /// Creates a deterministically sorted diff from field changes.
    pub fn from_changes(mut changes: Vec<FieldChange>) -> Self {
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        Self { changes }
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn has_immutable(&self) -> bool {
        self.changes.iter().any(|c| c.immutable)
    }

    pub fn immutable_paths(&self) -> Vec<String> {
        self.changes
            .iter()
            .filter(|c| c.immutable)
            .map(|c| c.path.clone())
            .collect()
    }
}

/// Planned reconciliation action for a single resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChangeAction {
    Create,
    Update,
    Replace,
    Delete,
    Orphan,
    Adopt,
    NoOp,
}

/// Human- and machine-readable reason explaining a planned [`Change`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChangeReason {
    Missing,
    DriftedDeleted,
    FieldChanged,
    ImmutableFieldChanged,
    Pruned,
    Retained,
    Adopted,
    InSync,
    DependencyChanged,
}

/// One resource entry in a [`Plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub addr: ResourceAddr,
    pub physical: PhysicalName,
    pub action: ChangeAction,
    pub fields: std::sync::Arc<Vec<FieldChange>>,
    pub reason: ChangeReason,
}

/// Deterministic, versioned reconcile plan (`gamja.stack.plan/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub format: String,
    pub base_generation: u64,
    pub spec_digest: Digest,
    pub plan_digest: Digest,
    pub changes: Vec<Change>,
    pub errors: Vec<PlanError>,
    /// Resources which must be deleted before live replacements can start.
    pub detach: Vec<Vec<ResourceAddr>>,
    /// Superseded identities whose cleanup is still outstanding.
    pub retire: Vec<crate::engine::state::Retirement>,
    pub recovery_entries: usize,
}

impl Plan {
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    pub fn has_changes(&self) -> bool {
        self.recovery_entries > 0
            || !self.retire.is_empty()
            || self.changes.iter().any(|c| c.action != ChangeAction::NoOp)
    }
}

/// Drift detection result wrapping the underlying [`Plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftReport {
    pub plan: Plan,
    pub drifted: Vec<Change>,
    pub has_drift: bool,
}

/// Options controlling read-only [`crate::engine::plan`] and [`crate::engine::drift`] execution.
#[derive(Debug, Clone)]
pub struct PlanOptions {
    pub concurrency: usize,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_CONCURRENCY,
        }
    }
}

/// Options controlling [`crate::engine::apply`] execution.
#[derive(Debug, Clone)]
pub struct ApplyOptions {
    pub expected_plan_digest: Option<Digest>,
    pub concurrency: usize,
    pub holder: String,
    pub lease_ttl: Duration,
    pub lease_renew_interval: Duration,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            expected_plan_digest: None,
            concurrency: DEFAULT_CONCURRENCY,
            holder: "stack-engine".to_owned(),
            lease_ttl: DEFAULT_LEASE_TTL,
            lease_renew_interval: DEFAULT_LEASE_RENEW_INTERVAL,
        }
    }
}

impl ApplyOptions {
    /// Creates options pinned to an expected plan digest.
    pub fn with_expected_plan(plan: &Plan) -> Self {
        Self {
            expected_plan_digest: Some(plan.plan_digest.clone()),
            ..Self::default()
        }
    }
}

/// One completed resource mutation recorded in [`ApplyReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedChange {
    pub addr: ResourceAddr,
    pub action: ChangeAction,
    pub id: Option<PhysicalId>,
}

/// First failure that halted an apply run (completed work stays journaled, no rollback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailedChange {
    pub addr: ResourceAddr,
    pub error: String,
}

/// Outcome report returned by [`crate::engine::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    pub generation: u64,
    pub plan_digest: Digest,
    pub applied: Vec<AppliedChange>,
    pub failed: Option<FailedChange>,
    pub resumed_pending: usize,
}

impl ApplyReport {
    pub fn is_success(&self) -> bool {
        self.failed.is_none()
    }
}
