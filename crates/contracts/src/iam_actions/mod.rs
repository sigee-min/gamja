//! Canonical IAM action constants, typed `ActionSpec` catalog, and classification helpers (SSOT).
//!
//! All S3, STS, DynamoDB, Vector, IAM, Registry, WebDAV, control-plane, and internal peer
//! authorization checks reference this catalog rather than duplicating raw action literals.

mod catalog;
mod defs;
pub use catalog::ACTION_CATALOG;
pub use defs::{
    branch, dynamodb, ecr, gamja, gamjavector, iam, kms, kvstore, lambda, peer, pki, rag, rds_data,
    rds_db, s3, secretsmanager, sqs, ssh, stack, sts, vector,
};
use std::borrow::Cow;

/// Typed metadata describing one canonical IAM action in [`ACTION_CATALOG`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionSpec {
    pub name: &'static str,
    pub resource_type: &'static str,
    pub read_only: bool,
    pub context_keys: &'static [&'static str],
}

/// Logical IAM service namespace recognized by Stage-1 legacy RBAC helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IamService {
    S3,
    Sts,
    DynamoDb,
    GamjaVector,
}

impl IamService {
    /// Canonical lowercase IAM service prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sts => "sts",
            Self::DynamoDb => "dynamodb",
            Self::GamjaVector => "gamjavector",
        }
    }

    /// Wildcard action covering all operations in this service (where supported by IAM policies).
    pub const fn wildcard(self) -> &'static str {
        match self {
            Self::S3 => s3::ALL,
            Self::Sts => sts::ALL,
            Self::DynamoDb => dynamodb::ALL,
            Self::GamjaVector => gamjavector::ALL,
        }
    }
}

/// Known IAM service prefixes recognized by the policy compiler.
pub const KNOWN_SERVICES: &[&str] = &[
    "s3",
    "sqs",
    "dynamodb",
    "vector",
    "gamjavector",
    "sts",
    "iam",
    "registry",
    "ecr",
    "webdav",
    "volumes",
    "tables-console",
    "devices",
    "nodes",
    "replication",
    "storage",
    "system",
    "cluster",
    "audit",
    "autopilot",
    "shield",
    "peer",
    "gamja",
    "secretsmanager",
    "kms",
    "pki",
    "ssh",
    "rds-db",
    "rds-data",
    "lambda",
    "kvstore",
    "branch",
    "stack",
    "rag",
];

/// Normalize an IAM action or action pattern by mapping aliased AWS service prefixes whose
/// canonical catalog actions live under the Gamja service name (e.g. `"elasticache:Connect"` ->
/// `"kvstore:Connect"`, `"elasticache:*"` -> `"kvstore:*"`) via [`crate::authz::arn::canonical_service`].
pub fn normalize_action_service(action: &str) -> Cow<'_, str> {
    if let Some((svc, rest)) = action.split_once(':')
        && !svc.contains(['*', '?'])
        && !is_known_service(svc)
    {
        let canonical = crate::authz::arn::canonical_service(svc);
        if !canonical.eq_ignore_ascii_case(svc) && is_known_service(canonical) {
            return Cow::Owned(format!("{canonical}:{rest}"));
        }
    }
    Cow::Borrowed(action)
}

/// Look up a canonical [`ActionSpec`] case-insensitively by full `"service:Action"` name.
pub fn lookup_action(action: &str) -> Option<&'static ActionSpec> {
    let normalized = normalize_action_service(action);
    ACTION_CATALOG
        .iter()
        .find(|spec| spec.name.eq_ignore_ascii_case(normalized.as_ref()))
}

/// Returns `true` if `service` is one of [`KNOWN_SERVICES`] (ASCII case-insensitive).
pub fn is_known_service(service: &str) -> bool {
    KNOWN_SERVICES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(service))
}

/// Returns `true` when `action_pattern` is valid against [`ACTION_CATALOG`]:
/// exact actions must exist in [`ACTION_CATALOG`], and wildcard patterns (`*` / `?`) must
/// match `"*"` or `<known-service>:<pattern>` matching at least one catalog action.
pub fn is_valid_action_pattern(action_pattern: &str) -> bool {
    if action_pattern == "*" {
        return true;
    }
    let normalized = normalize_action_service(action_pattern);
    let pat = normalized.as_ref();
    if !pat.contains(['*', '?']) {
        return lookup_action(pat).is_some();
    }
    let Some((svc, _)) = pat.split_once(':') else {
        return false;
    };
    if !svc.contains(['*', '?']) && !is_known_service(svc) {
        return false;
    }
    let lower_pat = pat.to_ascii_lowercase();
    ACTION_CATALOG
        .iter()
        .any(|spec| model::pattern::glob_match(&lower_pat, &spec.name.to_ascii_lowercase()))
}

/// Returns `true` when `action` is classified as read-only in [`ACTION_CATALOG`].
pub fn is_read_only_action(action: &str) -> bool {
    lookup_action(action).is_some_and(|spec| spec.read_only)
}

/// Returns `true` when an S3/IAM action string is strictly read-only inspection.
///
/// Used by both `crates/auth` quarantine enforcement and `apps/gw-s3` SigV4 shield checks.
pub fn is_read_only_s3_action(action: &str) -> bool {
    matches!(
        action,
        s3::GET_OBJECT
            | s3::GET_OBJECT_VERSION
            | s3::GET_OBJECT_ATTRIBUTES
            | s3::GET_OBJECT_TAGGING
            | s3::GET_BUCKET_LOCATION
            | s3::LIST_BUCKET
            | s3::LIST_BUCKET_VERSIONS
            | s3::LIST_BUCKET_MULTIPART_UPLOADS
            | s3::LIST_MULTIPART_UPLOAD_PARTS
            | s3::LIST_ALL_MY_BUCKETS
            | s3::HEAD_OBJECT
            | s3::HEAD_BUCKET
    )
}

