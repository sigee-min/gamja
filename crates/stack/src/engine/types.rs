//! Core value types, plan schema, options, and reports for the reconcile engine.

use crate::engine::digest::canonical_json_digest;
use crate::engine::error::{EngineError, PlanError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt, time::Duration};

/// Stable versioned format tag for serialized reconcile plans.
pub const PLAN_FORMAT_V1: &str = "gamja.stack.plan/v1";

/// Default bounded concurrency for parallel describe and level execution.
const DEFAULT_CONCURRENCY: usize = 16;

/// Default deployment lease time-to-live (30 seconds).
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);

/// Default deployment lease background renewal period (10 seconds).
const DEFAULT_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);

macro_rules! resource_kinds {
    ($($kind:ident => ($wire:literal, $ref_prefix:literal, $collection:expr, $is_data:literal)),+ $(,)?) => {
        /// Closed taxonomy of declarative stack resource kinds.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum ResourceKind {
            $(#[serde(rename = $wire)] $kind),+
        }

        impl ResourceKind {
            /// All closed variants in canonical order.
            pub const ALL: [Self; [$($wire),+].len()] = [$(Self::$kind),+];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$kind => $wire),+ }
            }

            pub fn parse(raw: &str) -> Option<Self> {
                match raw { $($wire => Some(Self::$kind),)+ _ => None }
            }

            /// Returns `true` for stateful data kinds whose immutable field changes fail planning
            /// rather than silently replacing stored data.
            pub const fn is_data_kind(self) -> bool {
                match self { $(Self::$kind => $is_data),+ }
            }

            /// Logical `ref:<prefix>.<name>` prefix used in IAM and bucket policy documents.
            pub(crate) const fn ref_prefix(self) -> &'static str {
                match self { $(Self::$kind => $ref_prefix),+ }
            }

            /// Top-level JSON pointer collection path for this kind, or `None` for nested kinds.
            pub(crate) const fn collection_path(self) -> Option<&'static str> {
                match self { $(Self::$kind => $collection),+ }
            }

            /// Resolves a top-level `ref:<prefix>.<logical>` prefix to its collection path.
            pub(crate) fn ref_collection(prefix: &str) -> Option<&'static str> {
                Self::ALL.into_iter().find_map(|k| {
                    let col = k.collection_path()?;
                    (k.ref_prefix() == prefix).then_some(col)
                })
            }
        }
    };
}

resource_kinds! {
    Bucket => ("bucket", "bucket", Some("/buckets"), true),
    BucketPolicy => ("bucketPolicy", "bucketPolicy", None, false),
    Table => ("table", "table", Some("/tables"), true),
    RdbDatabase => ("rdbDatabase", "rdb", Some("/rdb"), true),
    RdbRole => ("rdbRole", "rdbRole", None, false),
    KvCluster => ("kvCluster", "kv", Some("/kv"), true),
    Queue => ("queue", "queue", Some("/queues"), false),
    Function => ("function", "function", Some("/functions"), false),
    IamPolicy => ("iamPolicy", "policy", Some("/iam/policies"), false),
    IamRole => ("iamRole", "role", Some("/iam/roles"), false),
    Trigger => ("trigger", "trigger", Some("/triggers"), false),
    AutoIndex => ("autoIndex", "autoIndex", None, false),
}

impl ResourceKind {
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
    // Neither logical database names nor role identifiers permit a colon.
    const ROLE_SEPARATOR: char = ':';

    /// Creates a new logical resource address.
    pub fn new(kind: ResourceKind, logical: impl Into<String>) -> Self {
        Self {
            kind,
            logical: logical.into(),
        }
    }

    /// Build a database-scoped role address using the journal's component rules.
    pub fn rdb_role(database: &str, role: &str) -> model::Result<Self> {
        let addr = Self::new(
            ResourceKind::RdbRole,
            format!("{database}{}{role}", Self::ROLE_SEPARATOR),
        );
        addr.validate_logical()?;
        Ok(addr)
    }

    pub(crate) fn split_rdb_role(logical: &str) -> Option<(&str, &str)> {
        logical.split_once(Self::ROLE_SEPARATOR)
    }

    /// Parent address for nested sub-resources (`BucketPolicy`, `AutoIndex`, `RdbRole`).
    pub(crate) fn parent(&self) -> Option<Self> {
        match self.kind {
            ResourceKind::BucketPolicy | ResourceKind::AutoIndex => {
                Some(Self::new(ResourceKind::Bucket, &self.logical))
            }
            ResourceKind::RdbRole => {
                let db = Self::split_rdb_role(&self.logical).map_or("", |(db, _)| db);
                Some(Self::new(ResourceKind::RdbDatabase, db))
            }
            _ => None,
        }
    }

    /// Parses a canonical spec JSON pointer into its [`ResourceAddr`].
    pub(crate) fn from_spec_path(path: &str) -> Option<Self> {
        for kind in ResourceKind::ALL {
            if let Some(col) = kind.collection_path()
                && let Some(name) = path.strip_prefix(col).and_then(|s| s.strip_prefix('/'))
                && !name.contains('/')
            {
                return Some(Self::new(kind, name));
            }
        }
        let parts = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
        match parts.as_slice() {
            ["buckets", n, "policy"] => Some(Self::new(ResourceKind::BucketPolicy, *n)),
            ["buckets", n, "autoIndex"] => Some(Self::new(ResourceKind::AutoIndex, *n)),
            ["rdb", db, "roles", n] => Self::rdb_role(db, n).ok(),
            _ => None,
        }
    }

    /// Validate journal addresses with the same component limits as the spec.
    pub(crate) fn validate_logical(&self) -> model::Result<()> {
        if self.kind == ResourceKind::RdbRole {
            let (database, role) = Self::split_rdb_role(&self.logical).ok_or_else(|| {
                model::Error::InvalidArgument("invalid database role address".into())
            })?;
            crate::spec::validate_logical_name(database)?;
            contracts::validation::validate_segment_id(role)
        } else {
            crate::spec::validate_logical_name(&self.logical)
        }
    }

    /// Encodes this address into a lossless map-key string (`<kind>:<logical>`).
    pub fn to_key(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.logical)
    }

    /// Decodes a map-key string produced by [`Self::to_key`].
    pub(crate) fn parse_key(raw: &str) -> Option<Self> {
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

macro_rules! string_newtype_impls {
    ($($ty:ident),+ $(,)?) => {
        $(
            impl $ty {
                pub fn as_str(&self) -> &str {
                    &self.0
                }
            }

            impl From<&str> for $ty {
                fn from(s: &str) -> Self {
                    Self(s.to_owned())
                }
            }

            impl From<String> for $ty {
                fn from(s: String) -> Self {
                    Self(s)
                }
            }

            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(&self.0)
                }
            }
        )+
    };
}

/// Target-resolved physical name of a resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PhysicalName(pub String);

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

/// Lowercase hexadecimal SHA-256 content digest.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest(pub String);

string_newtype_impls!(PhysicalName, PhysicalId, Digest);

// Prune behavior when a managed resource is removed from the desired graph.
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum DeletionPolicy {
    #[default]
    Retain,
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Scope<'a> {
    Unknown,
    AnyCluster,
    Global,
    Cluster(&'a str),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PhysicalIdentity<'a> {
    kind: ResourceKind,
    name: &'a str,
    scope: Scope<'a>,
}

impl<'a> PhysicalIdentity<'a> {
    pub(crate) fn new(kind: ResourceKind, name: &'a str, cluster: Option<&'a str>) -> Self {
        let scope = match kind {
            ResourceKind::RdbDatabase | ResourceKind::RdbRole => {
                cluster.map_or(Scope::Unknown, Scope::Cluster)
            }
            _ => Scope::Global,
        };
        Self { kind, name, scope }
    }

    pub(crate) fn stored(kind: ResourceKind, item: &'a super::InventoryItem) -> Self {
        Self::new(
            kind,
            item.physical.as_str(),
            item.context["cluster"].as_str(),
        )
    }

    pub(crate) fn desired(kind: ResourceKind, name: &'a str, desired: &'a Value) -> Self {
        let cluster = desired["publication"]["cluster"]
            .as_str()
            .or_else(|| desired["cluster"].as_str());
        Self::new(kind, name, cluster)
    }
}

/// Two distinct witnesses suffice when a lookup excludes at most one address.
#[derive(Default)]
pub(crate) struct Owners<'a>([Option<&'a ResourceAddr>; 2]);

impl<'a> Owners<'a> {
    pub(crate) fn insert(&mut self, addr: &'a ResourceAddr) {
        if self.0[0].is_none() {
            self.0[0] = Some(addr);
        } else if self.0[0] != Some(addr) && self.0[1].is_none() {
            self.0[1] = Some(addr);
        }
    }

    pub(crate) fn other(&self, except: Option<&ResourceAddr>) -> Option<&'a ResourceAddr> {
        self.0
            .into_iter()
            .flatten()
            .find(|addr| Some(*addr) != except)
    }
}

#[derive(Default)]
pub(crate) struct PhysicalOwners<'a>(BTreeMap<PhysicalIdentity<'a>, Owners<'a>>);

impl<'a> PhysicalOwners<'a> {
    pub(crate) fn insert(&mut self, key: PhysicalIdentity<'a>, addr: &'a ResourceAddr) {
        self.0.entry(key).or_default().insert(addr);
        if matches!(key.scope, Scope::Cluster(_)) {
            self.0
                .entry(PhysicalIdentity {
                    scope: Scope::AnyCluster,
                    ..key
                })
                .or_default()
                .insert(addr);
        }
    }

    pub(crate) fn find(
        &self,
        key: PhysicalIdentity<'_>,
        except: Option<&ResourceAddr>,
    ) -> Option<&'a ResourceAddr> {
        let lookup = |scope| {
            self.0
                .get(&PhysicalIdentity { scope, ..key })?
                .other(except)
        };
        lookup(key.scope).or_else(|| match key.scope {
            Scope::Cluster(_) => lookup(Scope::Unknown),
            Scope::Unknown => lookup(Scope::AnyCluster),
            _ => None,
        })
    }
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
    pub(super) fn normalize_bindings(&mut self, names: &super::state::BindingNames<'_>) {
        if let Self::Present { bindings, .. } = self {
            for binding in bindings.iter_mut() {
                if let Some(addr) = names.get(&(
                    binding.addr.kind,
                    binding.addr.logical.as_str(),
                    &binding.id,
                )) {
                    binding.addr.clone_from(addr);
                }
            }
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

    pub(crate) fn has_immutable(&self) -> bool {
        self.changes.iter().any(|c| c.immutable)
    }

    pub(crate) fn immutable_paths(&self) -> Vec<String> {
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
    DisableRetain,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedIndex {
    pub bucket: PhysicalName,
    pub index: String,
    pub table: String,
}

impl fmt::Display for RetainedIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Retain bucket {}, disabled index {} and table {}",
            self.bucket, self.index, self.table
        )
    }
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
    pub retained_indexes: Vec<RetainedIndex>,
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

    /// Returns the deterministic redacted projection used for review output,
    /// file export, and reviewed-apply equality checks without altering `plan_digest`.
    pub fn redacted_review(&self) -> Self {
        let mut projected = self.clone();
        for change in &mut projected.changes {
            for field in std::sync::Arc::make_mut(&mut change.fields) {
                field.before = serde_json::json!("[redacted]");
                field.after = serde_json::json!("[redacted]");
            }
        }
        projected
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

impl DriftReport {
    /// Classifies a reconcile plan into drift status using the single canonical rule.
    pub fn from_plan(plan: Plan) -> Self {
        let drifted = plan
            .changes
            .iter()
            .filter(|c| c.action != ChangeAction::NoOp)
            .cloned()
            .collect();
        let has_drift = plan.has_changes() || plan.has_errors();
        Self {
            plan,
            drifted,
            has_drift,
        }
    }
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
    #[serde(skip)]
    pub access_denied: bool,
}

/// Outcome report returned by [`crate::engine::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    pub generation: u64,
    pub plan_digest: Digest,
    pub applied: Vec<AppliedChange>,
    pub failed: Option<FailedChange>,
    pub retained_indexes: Vec<RetainedIndex>,
    pub resumed_pending: usize,
}

impl ApplyReport {
    pub fn is_success(&self) -> bool {
        self.failed.is_none()
    }
}
