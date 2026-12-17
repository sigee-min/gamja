//! Pure, role-only IAM authorization contracts, compiler, and monomorphized evaluator.
//!
//! Pure role-centric external-IdP model: zero `Group`, `ClaimBinding`, or `User` policy entities.
//! Depends only on `model` (wall clock is injected via [`RequestContext`]).

pub mod arn;
mod arn_validate;
pub mod branch;
pub mod builtin;
pub mod compile;
pub mod condition;
pub mod condition_eval;
pub mod context;
pub mod eval;
pub mod manifest;
pub mod policy;
pub mod principal;
pub mod quota;
pub mod trace;
pub mod vars;
pub use crate::yaml;

#[cfg(test)]
mod arn_kind_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trace_tests;

pub use arn::{
    AWS_ROOT_ACCOUNT_ALIAS, Arn, Partition, S3ArnResource, arn_pattern_may_overlap_prefix,
    aws_wire_service, canonical_role_key, canonical_service, format_assumed_role_user_arn,
    match_arn, normalize_account_to_namespace, parse_arn, parse_s3_arn,
};
pub use arn_validate::validate_sts_session_name;
pub use branch::{
    CONDITION_KEY_BRANCH_ID, S3_BRANCH_SUPPORTED_ACTIONS, S3BranchOp,
    TABLE_BRANCH_SUPPORTED_ACTIONS, TableBranchOp, VECTOR_BRANCH_SUPPORTED_ACTIONS,
};
#[cfg(feature = "object")]
pub use branch::{is_supported_branch_member_action, supported_branch_member_actions};
pub use builtin::{BuiltinPeerPolicySpec, PEER_POLICIES, peer_policy_for_role_name};
pub use compile::{compile_policy, lint_policy};
pub use condition::{
    BaseOp, CidrBlock, CompiledCondition, CompiledConditionValue, ConditionKey, ConditionOp,
    ContextNeeds, SetQualifier,
};
pub use condition_eval::ConditionOutcome;
pub use context::{
    AuthzDoc, Decision, DenyKind, DenyReason, EffectiveSet, EffectiveSetInput, MAX_EFFECTIVE_DOCS,
    MAX_EFFECTIVE_STATEMENTS, RequestContext,
};
pub use eval::{evaluate, evaluate_trust_policy, needs};
pub use manifest::{
    AuthzManifest, ManifestNamespace, ManifestPolicy, ManifestResourcePolicy, ManifestRole,
    PolicyDocInput,
};
pub use policy::{
    CompiledActionPattern, CompiledPolicy, CompiledStatement, Effect, LintIssue, LintReport,
    LintSeverity, POLICY_VERSION, PolicyBounds, PolicyKind, PrincipalMatcher,
};
pub use principal::{
    AuthMethod, AuthenticatedPrincipalSpec, BEDROCK_SERVICE_PRINCIPAL, LAMBDA_SERVICE_PRINCIPAL,
    MAX_CLAIM_VALUES_PER_KEY, MAX_PRINCIPAL_CLAIMS, MAX_PRINCIPAL_TAGS, Principal, PrincipalKind,
};
pub use quota::{
    AuthzQuotas, DEFAULT_MAX_NAMESPACES, DEFAULT_MAX_POLICIES_PER_NAMESPACE,
    DEFAULT_MAX_ROLES_PER_NAMESPACE, MAX_AUTHZ_LIST_PAGE_SIZE, validate_namespace,
    validate_policy_name, validate_role_name,
};
pub use trace::{
    ConditionTrace, EvalStage, EvalTrace, MAX_TRACE_ENTRIES, NoTrace, PolicySource,
    PolicySourceTrace, Recorder, Redactable, Sensitivity, StageOutcome, StatementTrace,
    StatementTraceEvent, Tracer, condition_key_sensitivity, format_condition_key,
};
pub use vars::{
    MAX_EXPANSIONS_PER_STMT, MAX_VARS_PER_STRING, TemplateContext, VarRef, VarTemplate,
};
pub use yaml::parse_json_or_yaml;
