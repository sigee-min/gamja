//! Pure role-only authorization configuration, stored record schemas, and request/response DTOs.

use super::cache::MIN_EFFECTIVE_CACHE_BYTES;
use contracts::authz::{
    Arn, AuthzQuotas, Decision, LintReport, PolicyKind, Principal,
    arn::normalize_account_to_namespace, compile_policy, lint_policy, parse_arn,
    validate_namespace, validate_policy_name,
};
use contracts::serde_defaults::default_true;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr, path::PathBuf, sync::Arc};

/// Minimum STS session duration in seconds (`300s` = 5 minutes).
pub const MIN_SESSION_SECS: u64 = 300;
/// Maximum STS session duration in seconds (`43_200s` = 12 hours).
pub const MAX_SESSION_SECS: u64 = 43_200;
/// Default STS session duration in seconds (`3_600s` = 1 hour).
pub const DEFAULT_SESSION_SECS: u64 = 3_600;
/// Maximum managed policies attached directly to a single Role.
pub const MAX_ATTACHED_POLICIES: usize = 20;
/// Maximum batch size for `POST /auth/v1/authz/capabilities`.
pub const MAX_CAPABILITIES_BATCH: usize = 256;
/// Default `Authorizer` security-sync staleness threshold (`120s`).
pub use model::DEFAULT_SECURITY_MAX_STALENESS_SECS;
/// Default `EffectiveSetCache` byte budget (16 MiB).
pub const DEFAULT_EFFECTIVE_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Default denial-event rate-limit window (`60s`).
pub const DEFAULT_DENIAL_EVENT_TTL_SECS: u64 = 60;
/// Maximum serialized byte size of a single stored authz record (`128 KiB`).
pub const MAX_AUTHZ_RECORD_BYTES: usize = 128 * 1024;

/// Runtime configuration for the pure role-only `auth::authz` subsystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzConfig {
    pub quotas: AuthzQuotas,
    pub security_max_staleness_secs: u64,
    pub effective_cache_bytes: usize,
    pub bootstrap_file: Option<PathBuf>,
}

impl Default for AuthzConfig {
    fn default() -> Self {
        Self {
            quotas: AuthzQuotas::default(),
            security_max_staleness_secs: DEFAULT_SECURITY_MAX_STALENESS_SECS,
            effective_cache_bytes: DEFAULT_EFFECTIVE_CACHE_BYTES,
            bootstrap_file: None,
        }
    }
}

impl AuthzConfig {
    pub fn validate(&self) -> Result<()> {
        self.quotas.validate()?;
        if self.security_max_staleness_secs == 0
            || self.effective_cache_bytes < MIN_EFFECTIVE_CACHE_BYTES
        {
            return Err(Error::InvalidArgument(
                "invalid authz staleness or cache configuration".into(),
            ));
        }
        Ok(())
    }
}

/// Authority of the caller mutating authz entities (enforces namespace boundaries & delegation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorAuthority {
    pub caller_namespace: String,
    pub is_root_admin: bool,
}

impl ActorAuthority {
    pub fn root() -> Self {
        Self {
            caller_namespace: "root".to_owned(),
            is_root_admin: true,
        }
    }

    pub fn from_principal(principal: &Principal) -> Self {
        Self {
            caller_namespace: principal.namespace().to_owned(),
            is_root_admin: principal.is_authenticated() && principal.namespace() == "root",
        }
    }

    pub fn can_mutate_namespace(&self, target_ns: &str) -> bool {
        self.is_root_admin || self.caller_namespace == target_ns
    }

    pub fn can_attach_policy(
        &self,
        target_role_ns: &str,
        policy_ns: &str,
        policy_name: &str,
    ) -> bool {
        if self.is_root_admin {
            return true;
        }
        if self.caller_namespace != target_role_ns {
            return false;
        }
        policy_ns == target_role_ns
            || (policy_ns == "root" && is_shared_root_policy_name(policy_name))
    }
}

/// True when `policy_name` denotes a shared root policy (`shared`, `shared-*`, `shared_*`, `shared.*`).
pub fn is_shared_root_policy_name(policy_name: &str) -> bool {
    policy_name == "shared"
        || policy_name.starts_with("shared-")
        || policy_name.starts_with("shared_")
        || policy_name.starts_with("shared.")
}

/// Canonical `(namespace, name)` reference to a managed IAM policy.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PolicyRef {
    pub namespace: String,
    pub name: String,
}

impl PolicyRef {
    pub fn parse(raw: &str, default_namespace: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidArgument("empty policy reference".into()));
        }
        let (ns, name) = if trimmed.starts_with("arn:") {
            let parsed = parse_arn(trimmed)?;
            if parsed.service != "iam" || parsed.namespace.is_empty() {
                return Err(Error::InvalidArgument("expected IAM policy ARN".into()));
            }
            let Some(name) = parsed.resource.strip_prefix("policy/") else {
                return Err(Error::InvalidArgument(
                    "expected IAM policy/<name> ARN".into(),
                ));
            };
            (parsed.namespace, name.to_owned())
        } else if let Some((ns_raw, name)) = trimmed.split_once('/') {
            let ns = normalize_account_to_namespace(ns_raw).to_owned();
            (ns, name.to_owned())
        } else {
            (default_namespace.to_owned(), trimmed.to_owned())
        };
        validate_namespace(&ns)?;
        validate_policy_name(&name)?;
        Ok(Self {
            namespace: ns,
            name,
        })
    }

    pub fn canonical_string(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }
}

/// Stored metadata and optional root-authored boundary policy for a namespace (`authz/v1/ns/<ns>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceRecord {
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary_policy_json: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Atomic per-namespace O(1) entity counters (`authz/v1/ns/<ns>/meta/counts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceCounts {
    pub policies: u64,
    pub roles: u64,
}

/// Stored managed IAM policy (`authz/v1/ns/<ns>/policy/<name>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedPolicyRecord {
    pub namespace: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub policy_json: String,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Stored IAM Role (`authz/v1/ns/<ns>/role/<name>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleRecord {
    pub namespace: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub trust_policy_json: String,
    #[serde(default)]
    pub attached_policies: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_policy_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_boundary: Option<String>,
    pub max_session_secs: u64,
    #[serde(default)]
    pub allow_console_admin: bool,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl RoleRecord {
    /// Canonical role ARN (`arn:gamja:iam::{ns}:role/{name}`): the single STS session cache key.
    pub(crate) fn arn(&self) -> String {
        Arn::iam_role(&self.namespace, &self.name).to_gamja_arn()
    }
}

/// Stored S3 bucket resource policy (`authz-resource/v1/s3/<bucket>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcePolicyRecord {
    pub bucket_id: String,
    pub owner_generation: u64,
    /// Resource epoch at publication. Removal and recreation cannot reuse a revision.
    pub revision: u64,
    pub bucket: String,
    pub authoring_namespace: String,
    pub policy_json: String,
    pub updated_at: u64,
}

/// Lifecycle phase of a [`BucketOwnerRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketOwnerState {
    /// Ownership reserved prior to catalog bucket publication; not yet active.
    Creating,
    /// Bound to a live catalog bucket instance (`bucket_id: Some(...)`).
    Active,
    /// Bucket deletion in-flight for this specific `(bucket_id, generation)`.
    Deleting,
}

/// Persistent S3 bucket ownership metadata (`authz-bucket-owner/v1/s3/<bucket>`).
///
/// Bound to a specific bucket instance (`bucket_id`, `generation`) via a recoverable two-phase
/// lifecycle with leased per-attempt tokens (`attempt_id`, `lease_expires_at_ms`); independent of
/// optional, mutable bucket resource policies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketOwnerRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) publication: Option<super::store::publication::Barrier>,
    pub bucket: String,
    pub owner_namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_id: Option<String>,
    /// Shared creation token persisted in both the catalog `Container` and this owner record so
    /// create activation and post-crash recovery can prove exact reservation identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_token: Option<String>,
    pub generation: u64,
    pub state: BucketOwnerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<u64>,
    pub created_at: u64,
}

/// Cursor-paginated list result returned by `AuthzStore` and `/auth/v1/authz/*` list endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageResult<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Write payload for creating/updating a namespace.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertNamespaceInput {
    pub namespace: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub boundary_policy_json: Option<String>,
}

/// Write payload for creating/updating a managed IAM policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertPolicyInput {
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub policy_json: String,
}

/// Write payload for creating/updating an IAM role.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertRoleInput {
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub trust_policy_json: String,
    #[serde(default)]
    pub attached_policies: Vec<String>,
    #[serde(default)]
    pub inline_policy_json: Option<String>,
    #[serde(default)]
    pub permission_boundary: Option<String>,
    #[serde(default = "default_session_secs")]
    pub max_session_secs: u64,
    #[serde(default)]
    pub allow_console_admin: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Write payload for creating/updating a bucket resource policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertResourcePolicyInput {
    pub bucket: String,
    #[serde(default = "default_root_ns")]
    pub authoring_namespace: String,
    pub policy_json: String,
}

pub(crate) const fn default_session_secs() -> u64 {
    DEFAULT_SESSION_SECS
}

pub(crate) fn default_root_ns() -> String {
    "root".to_owned()
}

/// Lazy resource-tag loader invoked only when phase-1 `needs(...)` reports tag predicates.
pub type LazyTagLoader<'a> =
    &'a (dyn Fn(&contracts::authz::ContextNeeds) -> Result<LazyResourceContext> + Send + Sync);

/// Lazy-loaded resource attributes returned by [`LazyTagLoader`].
#[derive(Clone, Debug, Default)]
pub struct LazyResourceContext {
    pub resource_tags: BTreeMap<String, String>,
    pub existing_object_tags: BTreeMap<String, String>,
    pub leading_keys: Vec<String>,
}

/// Authorization evaluation request consumed by [`super::Authorizer`].
#[derive(Clone)]
pub struct AuthzRequest<'a> {
    pub action: &'a str,
    pub resource: &'a str,
    pub source_ip: Option<IpAddr>,
    pub source_arn: Option<&'a str>,
    pub source_account: Option<&'a str>,
    pub secure_transport: Option<bool>,
    pub passed_to_service: Option<&'a str>,
    pub request_tags: &'a BTreeMap<String, String>,
    pub resource_tags: &'a BTreeMap<String, String>,
    pub existing_object_tags: &'a BTreeMap<String, String>,
    pub s3_prefix: Option<&'a str>,
    pub s3_delimiter: Option<&'a str>,
    pub s3_max_keys: Option<u64>,
    pub leading_keys: &'a [String],
    pub inline_policy_json: Option<&'a str>,
    pub session_policy_json: Option<&'a str>,
    pub bucket_instance: Option<contracts::containers::BucketInstance>,
    pub resource_policy_json: Option<&'a str>,
    pub resource_policy_namespace: Option<&'a str>,
    pub allow_console_admin: Option<bool>,
    pub email_verified: Option<bool>,
    pub tag_loader: Option<LazyTagLoader<'a>>,
    pub request_id: Option<contracts::RequestId>,
}

static EMPTY_STR_MAP: BTreeMap<String, String> = BTreeMap::new();

impl<'a> AuthzRequest<'a> {
    pub fn new(action: &'a str, resource: &'a str) -> Self {
        Self {
            action,
            resource,
            source_ip: None,
            source_arn: None,
            source_account: None,
            secure_transport: None,
            passed_to_service: None,
            request_tags: &EMPTY_STR_MAP,
            resource_tags: &EMPTY_STR_MAP,
            existing_object_tags: &EMPTY_STR_MAP,
            s3_prefix: None,
            s3_delimiter: None,
            s3_max_keys: None,
            leading_keys: &[],
            inline_policy_json: None,
            session_policy_json: None,
            bucket_instance: None,
            resource_policy_json: None,
            resource_policy_namespace: None,
            allow_console_admin: None,
            email_verified: None,
            tag_loader: None,
            request_id: None,
        }
    }

    pub fn with_request_id(mut self, request_id: contracts::RequestId) -> Self {
        self.request_id = Some(request_id);
        self
    }

    pub fn with_inline_policy(mut self, inline_policy_json: &'a str) -> Self {
        self.inline_policy_json = Some(inline_policy_json);
        self
    }

    pub fn with_session_policy(mut self, session_policy_json: &'a str) -> Self {
        self.session_policy_json = Some(session_policy_json);
        self
    }
}

/// Single capability check result returned by `Authorizer::capabilities`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityResult {
    pub action: String,
    pub resource: String,
    pub decision: Decision,
}

/// Mutation reply carrying optional `?validate=true` lint diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MutateReply<T> {
    pub item: T,
    pub epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lint: Option<LintReport>,
}

/// Resolved role bundle loaded from `AuthzStore` for policy compilation and caching.
#[derive(Clone, Debug)]
pub struct ResolvedRoleBundle {
    pub role: RoleRecord,
    pub attached_policies: Vec<ManagedPolicyRecord>,
    pub permission_boundary: Option<ManagedPolicyRecord>,
    pub namespace_boundaries: BTreeMap<String, Arc<NamespaceRecord>>,
}

pub(crate) fn validate_optional_text(
    val: Option<&str>,
    max_len: usize,
    label: &'static str,
) -> Result<()> {
    if let Some(text) = val
        && (text.len() > max_len || text.chars().any(char::is_control))
    {
        return Err(Error::InvalidArgument(label.into()));
    }
    Ok(())
}

/// Proof that an IAM policy JSON document has been compiled/validated for `kind`.
///
/// Constructible only inside `authz::types`, allowing HTTP and bootstrap callers to pass
/// pre-validated documents into `AuthzStore` without recompiling while preserving authoritative
/// store-boundary validation for all direct `AuthzStore` callers.
#[derive(Clone, Debug)]
pub(crate) struct ValidatedPolicyJson {
    json: String,
    kind: PolicyKind,
}

impl ValidatedPolicyJson {
    pub(crate) fn compile(json: String, kind: PolicyKind) -> Result<Self> {
        compile_policy(&json, kind)?;
        Ok(Self { json, kind })
    }

    pub(crate) fn as_json(&self) -> &str {
        &self.json
    }

    pub(crate) fn into_inner_for(self, expected: PolicyKind) -> Result<String> {
        if self.kind != expected {
            compile_policy(&self.json, expected)?;
        }
        Ok(self.json)
    }
}

/// Store-boundary policy JSON input: raw (compiled by `AuthzStore`) or already validated.
#[derive(Clone, Debug)]
pub(crate) enum PolicyInput {
    Raw(String),
    Validated(ValidatedPolicyJson),
}

impl PolicyInput {
    pub(crate) fn into_validated_json(self, kind: PolicyKind) -> Result<String> {
        match self {
            Self::Raw(json) => ValidatedPolicyJson::compile(json, kind)?.into_inner_for(kind),
            Self::Validated(policy) => policy.into_inner_for(kind),
        }
    }
}

/// Internal role upsert input carrying raw or pre-validated policy documents.
#[derive(Clone, Debug)]
pub(crate) struct RoleUpsertInput {
    pub(crate) namespace: String,
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) trust_policy: PolicyInput,
    pub(crate) attached_policies: Vec<String>,
    pub(crate) inline_policy: Option<PolicyInput>,
    pub(crate) permission_boundary: Option<String>,
    pub(crate) max_session_secs: u64,
    pub(crate) allow_console_admin: bool,
    pub(crate) enabled: bool,
}

impl From<UpsertRoleInput> for RoleUpsertInput {
    fn from(input: UpsertRoleInput) -> Self {
        Self {
            namespace: input.namespace,
            name: input.name,
            description: input.description,
            trust_policy: PolicyInput::Raw(input.trust_policy_json),
            attached_policies: input.attached_policies,
            inline_policy: input.inline_policy_json.map(PolicyInput::Raw),
            permission_boundary: input.permission_boundary,
            max_session_secs: input.max_session_secs,
            allow_console_admin: input.allow_console_admin,
            enabled: input.enabled,
        }
    }
}

/// Typed outcome of validating (and optionally linting) an IAM policy document.
#[derive(Clone, Debug)]
pub(crate) enum PolicyValidationOutcome {
    Valid {
        policy: ValidatedPolicyJson,
        lint: Option<LintReport>,
    },
    LintFailed(LintReport),
}

pub(crate) fn validate_policy_doc_and_lint(
    json: String,
    kind: PolicyKind,
    run_lint: bool,
) -> Result<PolicyValidationOutcome> {
    if run_lint {
        let report = lint_policy(&json, kind);
        if !report.valid {
            return Ok(PolicyValidationOutcome::LintFailed(report));
        }
        return Ok(PolicyValidationOutcome::Valid {
            policy: ValidatedPolicyJson { json, kind },
            lint: Some(report),
        });
    }
    let policy = ValidatedPolicyJson::compile(json, kind)?;
    Ok(PolicyValidationOutcome::Valid { policy, lint: None })
}

/// Owned bucket name of an S3 resource ARN (`arn:{aws,gamja}:s3:::<bucket>[/<key>]`), parsed by the
/// canonical `contracts::authz::parse_s3_arn`; non-S3 or malformed resources carry no bucket.
pub(crate) fn extract_s3_bucket_from_resource(resource: &str) -> Option<String> {
    let s3 = contracts::authz::parse_s3_arn(resource).ok()?;
    contracts::validation::validate_bucket_name(&s3.bucket).ok()?;
    Some(s3.bucket)
}
