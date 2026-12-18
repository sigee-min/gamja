//! IAM JSON policy document kinds, bounds, AST types, and compiled structures.

use super::{
    arn::{AWS_ROOT_ACCOUNT_ALIAS, Arn, match_arn},
    condition::{CompiledCondition, CompiledConditionValue, ConditionKey},
    principal::{AuthMethod, Principal, PrincipalKind},
    vars::{TemplatePart, VarRef, VarTemplate},
};
use model::pattern::glob_match;
use serde::{Deserialize, Serialize};
use std::mem::size_of;

/// Canonical IAM policy version supported by Gamja Authz.
pub const POLICY_VERSION: &str = "2012-10-17";

/// Policy document role/attachment classification governing grammar and size bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    Managed,
    Inline,
    Boundary,
    Resource,
    Session,
    RoleTrust,
}

/// Structural limits enforced per [`PolicyKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyBounds {
    pub max_json_bytes: usize,
    pub max_statements: usize,
    pub max_actions_per_stmt: usize,
    pub max_resources_per_stmt: usize,
    pub max_values_per_op: usize,
    pub max_ops_per_stmt: usize,
    pub max_sid_bytes: usize,
    pub max_action_bytes: usize,
    pub max_resource_bytes: usize,
}

impl PolicyKind {
    /// Return the canonical compile-time bounds for this [`PolicyKind`].
    pub const fn bounds(self) -> PolicyBounds {
        match self {
            Self::Managed | Self::Inline | Self::Boundary | Self::Resource => PolicyBounds {
                max_json_bytes: 64 * 1024,
                max_statements: 256,
                max_actions_per_stmt: 64,
                max_resources_per_stmt: 256,
                max_values_per_op: 64,
                max_ops_per_stmt: 64,
                max_sid_bytes: 256,
                max_action_bytes: 128,
                max_resource_bytes: 4096,
            },
            Self::Session => PolicyBounds {
                max_json_bytes: 8 * 1024,
                max_statements: 32,
                max_actions_per_stmt: 32,
                max_resources_per_stmt: 32,
                max_values_per_op: 16,
                max_ops_per_stmt: 32,
                max_sid_bytes: 128,
                max_action_bytes: 128,
                max_resource_bytes: 2048,
            },
            Self::RoleTrust => PolicyBounds {
                max_json_bytes: 16 * 1024,
                max_statements: 64,
                max_actions_per_stmt: 8,
                max_resources_per_stmt: 64,
                max_values_per_op: 64,
                max_ops_per_stmt: 64,
                max_sid_bytes: 128,
                max_action_bytes: 128,
                max_resource_bytes: 2048,
            },
        }
    }

    /// True for document kinds that accept/require `Principal` / `NotPrincipal`.
    pub const fn supports_principal(self) -> bool {
        matches!(self, Self::Resource | Self::RoleTrust)
    }
}

/// Statement effect (`Allow` or `Deny`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}

/// Severity of a diagnostic returned by [`super::compile::lint_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
}

/// Single diagnostic produced by [`super::compile::lint_policy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintIssue {
    pub severity: LintSeverity,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_index: Option<usize>,
}

/// Full lint report for `?validate=true` API endpoints and `gamja authz`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub valid: bool,
    pub issues: Vec<LintIssue>,
}

/// Compiled action pattern for fast indexing and ASCII case-insensitive matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledActionPattern {
    Any,
    ServiceWildcard(String),
    Exact(String),
    Glob(String),
}

impl CompiledActionPattern {
    pub fn compile(action: &str) -> Self {
        let lower = crate::iam_actions::normalize_action_service(action).to_ascii_lowercase();
        if lower == "*" {
            Self::Any
        } else if let Some(svc) = lower.strip_suffix(":*")
            && !svc.contains(['*', '?'])
        {
            Self::ServiceWildcard(svc.to_owned())
        } else if !lower.contains(['*', '?']) {
            Self::Exact(lower)
        } else {
            Self::Glob(lower)
        }
    }

    pub fn matches(&self, action_lower: &str) -> bool {
        match self {
            Self::Any => true,
            Self::ServiceWildcard(svc) => {
                action_lower.split_once(':').is_some_and(|(s, _)| s == svc)
            }
            Self::Exact(exact) => action_lower == exact,
            Self::Glob(pat) => glob_match(pat, action_lower),
        }
    }
}

/// Match a lowercase canonical action against a compiled statement action set (`Action` or `NotAction`).
pub fn action_set_matches(
    patterns: &[CompiledActionPattern],
    negated: bool,
    action_lower: &str,
) -> bool {
    let matched = patterns.iter().any(|a| a.matches(action_lower));
    if negated { !matched } else { matched }
}

/// Compiled `Principal` / `NotPrincipal` matcher for Resource and Role Trust policies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrincipalMatcher {
    /// `"*"` — matches authenticated principals except services.
    AnyAuthenticated,
    Explicit {
        allow_anonymous: bool,
        gamja_or_aws: Vec<String>,
        federated: Vec<String>,
        service: Vec<String>,
    },
}

impl PrincipalMatcher {
    /// Evaluate whether `principal` satisfies this principal specification.
    pub fn matches(&self, principal: &Principal, effect: Effect) -> bool {
        match self {
            Self::AnyAuthenticated => {
                principal.is_authenticated()
                    && (effect == Effect::Deny || principal.kind() != PrincipalKind::Service)
            }
            Self::Explicit {
                allow_anonymous,
                gamja_or_aws,
                federated,
                service,
            } => {
                if !principal.is_authenticated() {
                    return *allow_anonymous;
                }
                if !gamja_or_aws.is_empty() && matches_gamja_or_aws(gamja_or_aws, principal) {
                    return true;
                }
                if !federated.is_empty() && matches_federated(federated, principal) {
                    return true;
                }
                if !service.is_empty() && matches_service(service, principal) {
                    return true;
                }
                false
            }
        }
    }
}

fn matches_gamja_or_aws(patterns: &[String], principal: &Principal) -> bool {
    if principal.kind() == PrincipalKind::Service {
        return false;
    }
    let role_arn = principal
        .role_name()
        .map(|role| Arn::iam_role(principal.namespace(), role).to_gamja_arn());
    patterns.iter().any(|pat| {
        if pat == "*" {
            return true;
        }
        if pat == "anonymous" {
            return false;
        }
        if pat == "root" || pat == AWS_ROOT_ACCOUNT_ALIAS {
            return principal.namespace() == "root";
        }
        if pat == principal.namespace() {
            return true;
        }
        if match_arn(pat, principal.arn(), true) {
            return true;
        }
        if let Some(ref ra) = role_arn
            && match_arn(pat, ra, true)
        {
            return true;
        }
        false
    })
}

fn matches_federated(patterns: &[String], principal: &Principal) -> bool {
    let is_federated_auth = matches!(
        principal.auth_method(),
        AuthMethod::OidcBearer | AuthMethod::OidcCookie | AuthMethod::SamlCookie
    );
    if !is_federated_auth {
        return false;
    }
    let Some(issuer) = principal.issuer() else {
        return false;
    };
    patterns.iter().any(|pat| {
        if pat == "*" {
            return true;
        }
        if pat == issuer || glob_match(pat, issuer) {
            return true;
        }
        // Accept `arn:{aws,gamja}:iam::<ns>:oidc-provider/<issuer-host-or-url>`
        if let Some((_, tail)) = pat.split_once(":oidc-provider/") {
            let issuer_no_scheme = issuer
                .strip_prefix("https://")
                .or_else(|| issuer.strip_prefix("http://"))
                .unwrap_or(issuer);
            return tail == issuer_no_scheme || glob_match(tail, issuer_no_scheme);
        }
        false
    })
}

fn matches_service(patterns: &[String], principal: &Principal) -> bool {
    if principal.kind() != PrincipalKind::Service {
        return false;
    }
    let svc = principal.userid();
    patterns
        .iter()
        .any(|pat| pat == "*" || pat.eq_ignore_ascii_case(svc))
}

/// Pre-compiled IAM statement ready for hot-path evaluation.
#[derive(Clone, Debug)]
pub struct CompiledStatement {
    pub sid: Option<String>,
    pub effect: Effect,
    pub actions: Vec<CompiledActionPattern>,
    pub negated_actions: bool,
    pub resources: Vec<VarTemplate>,
    pub negated_resources: bool,
    pub principal: Option<PrincipalMatcher>,
    pub negated_principal: bool,
    pub conditions: Vec<CompiledCondition>,
}

/// Pre-compiled IAM policy document.
#[derive(Clone, Debug)]
pub struct CompiledPolicy {
    pub version: String,
    pub id: Option<String>,
    pub kind: PolicyKind,
    pub statements: Vec<CompiledStatement>,
}

impl CompiledPolicy {
    /// Conservative retained allocation size when held by an `Arc`, including
    /// unused collection capacity. Excludes allocator-specific bookkeeping.
    pub fn estimated_retained_bytes(&self) -> usize {
        arc_allocation_bytes::<Self>()
            .saturating_add(self.version.capacity())
            .saturating_add(self.id.as_ref().map_or(0, String::capacity))
            .saturating_add(vec_allocation_bytes(
                &self.statements,
                CompiledStatement::heap_bytes,
            ))
    }
}

impl CompiledStatement {
    fn heap_bytes(&self) -> usize {
        self.sid
            .as_ref()
            .map_or(0, String::capacity)
            .saturating_add(vec_allocation_bytes(&self.actions, |action| match action {
                CompiledActionPattern::Any => 0,
                CompiledActionPattern::ServiceWildcard(s)
                | CompiledActionPattern::Exact(s)
                | CompiledActionPattern::Glob(s) => s.capacity(),
            }))
            .saturating_add(vec_allocation_bytes(&self.resources, template_heap_bytes))
            .saturating_add(self.principal.as_ref().map_or(0, principal_heap_bytes))
            .saturating_add(vec_allocation_bytes(&self.conditions, condition_heap_bytes))
    }
}

pub(super) const fn arc_allocation_bytes<T>() -> usize {
    // Arc's strong/weak reference counts and the inline value.
    size_of::<T>() + 2 * size_of::<usize>()
}

pub(super) fn vec_allocation_bytes<T>(values: &Vec<T>, heap_bytes: impl Fn(&T) -> usize) -> usize {
    values.iter().fold(
        values.capacity().saturating_mul(size_of::<T>()),
        |bytes, value| bytes.saturating_add(heap_bytes(value)),
    )
}

fn template_heap_bytes(template: &VarTemplate) -> usize {
    template.raw.capacity().saturating_add(vec_allocation_bytes(
        &template.parts,
        |part| match part {
            TemplatePart::Literal(s) => s.capacity(),
            TemplatePart::Var(VarRef::PrincipalTag(s) | VarRef::GamjaClaim(s)) => s.capacity(),
            TemplatePart::Star
            | TemplatePart::AnyChar
            | TemplatePart::Var(
                VarRef::AwsUserId
                | VarRef::StsRoleSessionName
                | VarRef::GamjaSub
                | VarRef::GamjaIssuer
                | VarRef::GamjaAud
                | VarRef::GamjaNamespace
                | VarRef::GamjaTargetRoleName,
            ) => 0,
        },
    ))
}

fn principal_heap_bytes(principal: &PrincipalMatcher) -> usize {
    match principal {
        PrincipalMatcher::AnyAuthenticated => 0,
        PrincipalMatcher::Explicit {
            gamja_or_aws,
            federated,
            service,
            ..
        } => vec_allocation_bytes(gamja_or_aws, String::capacity)
            .saturating_add(vec_allocation_bytes(federated, String::capacity))
            .saturating_add(vec_allocation_bytes(service, String::capacity)),
    }
}

fn condition_heap_bytes(condition: &CompiledCondition) -> usize {
    let key_bytes = match &condition.key {
        ConditionKey::AwsPrincipalTag(s)
        | ConditionKey::AwsRequestTag(s)
        | ConditionKey::AwsResourceTag(s)
        | ConditionKey::GamjaClaim(s)
        | ConditionKey::S3ExistingObjectTag(s)
        | ConditionKey::OidcIssuerSub(s)
        | ConditionKey::OidcIssuerAud(s) => s.capacity(),
        ConditionKey::AwsSourceIp
        | ConditionKey::AwsSourceArn
        | ConditionKey::AwsSourceAccount
        | ConditionKey::AwsSecureTransport
        | ConditionKey::AwsCurrentTime
        | ConditionKey::AwsEpochTime
        | ConditionKey::AwsPrincipalArn
        | ConditionKey::AwsTagKeys
        | ConditionKey::AwsUserId
        | ConditionKey::GamjaNamespace
        | ConditionKey::GamjaIssuer
        | ConditionKey::GamjaSub
        | ConditionKey::GamjaAud
        | ConditionKey::GamjaTargetRoleName
        | ConditionKey::GamjaAuthMethod
        | ConditionKey::GamjaAllowConsoleAdmin
        | ConditionKey::GamjaEmailVerified
        | ConditionKey::GamjaBranchId
        | ConditionKey::S3Prefix
        | ConditionKey::S3Delimiter
        | ConditionKey::S3MaxKeys
        | ConditionKey::DynamoDbLeadingKeys
        | ConditionKey::StsExternalId
        | ConditionKey::StsRoleSessionName
        | ConditionKey::StsSourceIdentity
        | ConditionKey::IamPassedToService => 0,
    };
    key_bytes.saturating_add(vec_allocation_bytes(
        &condition.values,
        |value| match value {
            CompiledConditionValue::Template(template) => template_heap_bytes(template),
            CompiledConditionValue::Number(_)
            | CompiledConditionValue::DateEpochSecs(_)
            | CompiledConditionValue::Bool(_)
            | CompiledConditionValue::Cidr(_) => 0,
        },
    ))
}
