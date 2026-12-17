//! Monomorphizable evaluation tracer (`NoTrace` zero-cost hot path & bounded `Recorder`)
//! plus structured [`EvalTrace`], [`DenyReason`], and [`Decision`] contracts.

use super::{
    condition::{
        BaseOp, CidrBlock, CompiledCondition, CompiledConditionValue, ConditionKey, ConditionOp,
        SetQualifier,
    },
    condition_eval::ConditionOutcome,
    policy::Effect,
};
use model::time::format_rfc3339_utc;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeStruct};
use std::net::{Ipv4Addr, Ipv6Addr};

mod recorder;

pub use recorder::{MAX_TRACE_ENTRIES, Recorder};

/// Canonical authorization failure classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyKind {
    Credential,
    Quarantine,
    Staleness,
    ExplicitDeny,
    ImplicitDeny,
    AuthoringBoundary,
    PermissionBoundary,
    SessionPolicy,
}

/// Canonical authorization failure reason with optional deny-path [`EvalTrace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyReason {
    pub kind: DenyKind,
    pub trace: Option<Box<EvalTrace>>,
}

impl DenyReason {
    pub const CREDENTIAL: Self = Self::new(DenyKind::Credential);
    pub const QUARANTINE: Self = Self::new(DenyKind::Quarantine);
    pub const STALENESS: Self = Self::new(DenyKind::Staleness);
    pub const EXPLICIT_DENY: Self = Self::new(DenyKind::ExplicitDeny);
    pub const IMPLICIT_DENY: Self = Self::new(DenyKind::ImplicitDeny);
    pub const AUTHORING_BOUNDARY: Self = Self::new(DenyKind::AuthoringBoundary);
    pub const PERMISSION_BOUNDARY: Self = Self::new(DenyKind::PermissionBoundary);
    pub const SESSION_POLICY: Self = Self::new(DenyKind::SessionPolicy);

    pub const fn new(kind: DenyKind) -> Self {
        Self { kind, trace: None }
    }

    pub fn with_trace(mut self, trace: EvalTrace) -> Self {
        self.trace = Some(Box::new(trace));
        self
    }

    pub const fn kind(&self) -> DenyKind {
        self.kind
    }

    pub fn trace(&self) -> Option<&EvalTrace> {
        self.trace.as_deref()
    }
}

impl From<DenyKind> for DenyReason {
    fn from(kind: DenyKind) -> Self {
        Self::new(kind)
    }
}

impl Serialize for DenyReason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(ref trace) = self.trace {
            let mut state = serializer.serialize_struct("DenyReason", 2)?;
            state.serialize_field("kind", &self.kind)?;
            state.serialize_field("trace", trace)?;
            state.end()
        } else {
            self.kind.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for DenyReason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WireDenyReason {
            Kind(DenyKind),
            Detailed {
                kind: DenyKind,
                #[serde(default)]
                trace: Option<Box<EvalTrace>>,
            },
        }
        match WireDenyReason::deserialize(deserializer)? {
            WireDenyReason::Kind(kind) => Ok(Self::new(kind)),
            WireDenyReason::Detailed { kind, trace } => Ok(Self { kind, trace }),
        }
    }
}

/// Final authorization decision returned by `Authorizer`, `evaluate`, and `evaluate_trust_policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

impl Decision {
    pub const fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub const fn deny_kind(&self) -> Option<DenyKind> {
        match self {
            Self::Allow => None,
            Self::Deny(reason) => Some(reason.kind),
        }
    }

    pub fn trace(&self) -> Option<&EvalTrace> {
        match self {
            Self::Allow => None,
            Self::Deny(reason) => reason.trace(),
        }
    }

    /// Return this decision without any attached [`EvalTrace`].
    pub fn without_trace(&self) -> Self {
        match self {
            Self::Allow => Self::Allow,
            Self::Deny(reason) => Self::Deny(DenyReason::new(reason.kind)),
        }
    }
}

/// Evaluation stage recorded during `Authorizer`, `evaluate`, and `evaluate_trust_policy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalStage {
    Credential,
    Quarantine,
    Staleness,
    ExplicitDeny,
    IdentityAllow,
    AuthoringBoundary,
    ResourcePolicy,
    PermissionBoundary,
    SessionPolicy,
    TrustPolicy,
    FinalDecision,
}

/// Outcome recorded for a stage or statement evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    Matched,
    NotMatched,
    Blocked,
    Allowed,
    Denied,
}

/// Policy attachment source recorded in [`PolicySourceTrace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    Identity,
    Resource,
    PermissionBoundary,
    SessionPolicy,
    Scp,
}

/// Sensitivity classification for condition context values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    /// Visible to any authorized trace viewer (e.g. `aws:SecureTransport`).
    Public,
    /// Visible only to viewers in the same namespace/account (e.g. `aws:SourceIp`).
    SameAccount,
    /// Always redacted and never retained in traces (e.g. `sts:ExternalId`).
    Sensitive,
}

/// Value wrapper marking condition context values from sensitive keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Redactable<T> {
    /// Non-sensitive value (or same-account value authorized for this viewer).
    Value(T),
    /// Value from a same-account-restricted context key (e.g. `aws:SourceIp`).
    SameAccount(T),
    /// Redacted placeholder for sensitive or out-of-scope context values.
    Redacted,
}

impl<T> Redactable<T> {
    pub fn from_value(sensitivity: Sensitivity, value: T) -> Self {
        match sensitivity {
            Sensitivity::Public => Self::Value(value),
            Sensitivity::SameAccount => Self::SameAccount(value),
            Sensitivity::Sensitive => Self::Redacted,
        }
    }

    pub fn as_value(&self) -> Option<&T> {
        match self {
            Self::Value(v) | Self::SameAccount(v) => Some(v),
            Self::Redacted => None,
        }
    }

    pub const fn is_redacted(&self) -> bool {
        matches!(self, Self::Redacted)
    }

    pub const fn is_sensitive(&self) -> bool {
        matches!(self, Self::SameAccount(_) | Self::Redacted)
    }

    /// Apply viewer-scope redaction: promotes [`Self::SameAccount`] to [`Self::Value`] when
    /// `same_account` is true, otherwise replaces it with [`Self::Redacted`].
    pub fn redact_for_viewer(&mut self, same_account: bool) {
        let prev = std::mem::replace(self, Self::Redacted);
        *self = match prev {
            Self::Value(v) => Self::Value(v),
            Self::SameAccount(v) if same_account => Self::Value(v),
            Self::SameAccount(_) | Self::Redacted => Self::Redacted,
        };
    }
}

impl Redactable<String> {
    pub fn as_str(&self) -> Option<&str> {
        self.as_value().map(String::as_str)
    }
}

/// Detailed condition evaluation trace for a single statement predicate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionTrace {
    pub operator: String,
    pub key: String,
    pub if_exists: bool,
    pub expected: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<Redactable<String>>,
    pub result: ConditionOutcome,
}

/// Complete per-statement evaluation trace within a [`PolicySourceTrace`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementTrace {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub effect: Effect,
    pub action_match: bool,
    pub resource_match: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<ConditionTrace>,
    pub outcome: StageOutcome,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Trace of all statements evaluated from a single policy source document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySourceTrace {
    pub source: PolicySource,
    pub policy_arn: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<StatementTrace>,
}

/// Complete evaluator trace produced by [`Recorder`] on the deny path and `/auth/v1/authz/explain`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalTrace {
    pub decision: Decision,
    pub deciding_stage: EvalStage,
    pub sources: Vec<PolicySourceTrace>,
    #[serde(default)]
    pub truncated: bool,
}

/// Lightweight borrowed event passed to [`Tracer::record_statement`].
#[derive(Clone, Copy, Debug)]
pub struct StatementTraceEvent<'a> {
    pub stage: EvalStage,
    pub source: PolicySource,
    pub policy_arn: &'a str,
    pub sid: Option<&'a str>,
    pub effect: Effect,
    pub action_match: bool,
    pub resource_match: bool,
    pub principal_match: Option<bool>,
    pub outcome: StageOutcome,
}

/// Zero-overhead monomorphizable policy evaluation trace sink.
pub trait Tracer {
    /// Compile-time flag so `NoTrace` eliminates all trace collection and full-statement scans.
    const ENABLED: bool;

    fn on_source(&mut self, source: PolicySource, policy_arn: &str);
    fn on_condition(&mut self, trace: ConditionTrace);
    fn record_statement(&mut self, event: StatementTraceEvent<'_>);
    fn record_stage(&mut self, stage: EvalStage, outcome: StageOutcome, detail: &str);
}

/// Zero-sized no-op tracer used on the production hot path.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTrace;

impl Tracer for NoTrace {
    const ENABLED: bool = false;

    #[inline(always)]
    fn on_source(&mut self, _source: PolicySource, _policy_arn: &str) {}

    #[inline(always)]
    fn on_condition(&mut self, _trace: ConditionTrace) {}

    #[inline(always)]
    fn record_statement(&mut self, _event: StatementTraceEvent<'_>) {}

    #[inline(always)]
    fn record_stage(&mut self, _stage: EvalStage, _outcome: StageOutcome, _detail: &str) {}
}

/// Build a [`ConditionTrace`] from a compiled condition, resolved context values, and outcome.
pub(super) fn build_condition_trace(
    cond: &CompiledCondition,
    ctx_vals: &[&str],
    result: ConditionOutcome,
) -> ConditionTrace {
    let sensitivity = condition_key_sensitivity(&cond.key);
    let actual = if ctx_vals.is_empty() {
        None
    } else {
        Some(Redactable::from_value(sensitivity, ctx_vals.join(", ")))
    };
    ConditionTrace {
        operator: format_condition_op(cond.op),
        key: format_condition_key(&cond.key),
        if_exists: cond.op.if_exists,
        expected: cond.values.iter().map(format_condition_value).collect(),
        actual,
        result,
    }
}

pub(super) fn format_condition_op(op: ConditionOp) -> String {
    let base = match op.base {
        BaseOp::StringEquals => "StringEquals",
        BaseOp::StringNotEquals => "StringNotEquals",
        BaseOp::StringEqualsIgnoreCase => "StringEqualsIgnoreCase",
        BaseOp::StringNotEqualsIgnoreCase => "StringNotEqualsIgnoreCase",
        BaseOp::StringLike => "StringLike",
        BaseOp::StringNotLike => "StringNotLike",
        BaseOp::ArnEquals => "ArnEquals",
        BaseOp::ArnNotEquals => "ArnNotEquals",
        BaseOp::ArnLike => "ArnLike",
        BaseOp::ArnNotLike => "ArnNotLike",
        BaseOp::NumericEquals => "NumericEquals",
        BaseOp::NumericNotEquals => "NumericNotEquals",
        BaseOp::NumericLessThan => "NumericLessThan",
        BaseOp::NumericLessThanEquals => "NumericLessThanEquals",
        BaseOp::NumericGreaterThan => "NumericGreaterThan",
        BaseOp::NumericGreaterThanEquals => "NumericGreaterThanEquals",
        BaseOp::DateEquals => "DateEquals",
        BaseOp::DateNotEquals => "DateNotEquals",
        BaseOp::DateLessThan => "DateLessThan",
        BaseOp::DateLessThanEquals => "DateLessThanEquals",
        BaseOp::DateGreaterThan => "DateGreaterThan",
        BaseOp::DateGreaterThanEquals => "DateGreaterThanEquals",
        BaseOp::Bool => "Bool",
        BaseOp::IpAddress => "IpAddress",
        BaseOp::NotIpAddress => "NotIpAddress",
        BaseOp::Null => "Null",
    };
    match op.set {
        SetQualifier::Single => base.to_owned(),
        SetQualifier::ForAnyValue => format!("ForAnyValue:{base}"),
        SetQualifier::ForAllValues => format!("ForAllValues:{base}"),
    }
}

/// Format a [`ConditionKey`] into its canonical IAM condition key name.
pub fn format_condition_key(key: &ConditionKey) -> String {
    match key {
        ConditionKey::AwsSourceIp => "aws:SourceIp".to_owned(),
        ConditionKey::AwsSourceArn => "aws:SourceArn".to_owned(),
        ConditionKey::AwsSourceAccount => "aws:SourceAccount".to_owned(),
        ConditionKey::AwsSecureTransport => "aws:SecureTransport".to_owned(),
        ConditionKey::AwsCurrentTime => "aws:CurrentTime".to_owned(),
        ConditionKey::AwsEpochTime => "aws:EpochTime".to_owned(),
        ConditionKey::AwsPrincipalArn => "aws:PrincipalArn".to_owned(),
        ConditionKey::AwsPrincipalTag(k) => format!("aws:PrincipalTag/{k}"),
        ConditionKey::AwsRequestTag(k) => format!("aws:RequestTag/{k}"),
        ConditionKey::AwsTagKeys => "aws:TagKeys".to_owned(),
        ConditionKey::AwsResourceTag(k) => format!("aws:ResourceTag/{k}"),
        ConditionKey::S3ExistingObjectTag(k) => format!("s3:ExistingObjectTag/{k}"),
        ConditionKey::AwsUserId => "aws:userid".to_owned(),
        ConditionKey::GamjaNamespace => "gamja:namespace".to_owned(),
        ConditionKey::GamjaIssuer => "gamja:issuer".to_owned(),
        ConditionKey::GamjaSub => "gamja:sub".to_owned(),
        ConditionKey::GamjaAud => "gamja:aud".to_owned(),
        ConditionKey::GamjaClaim(k) => format!("gamja:claim/{k}"),
        ConditionKey::GamjaTargetRoleName => "gamja:target_role_name".to_owned(),
        ConditionKey::GamjaAuthMethod => "gamja:AuthMethod".to_owned(),
        ConditionKey::GamjaAllowConsoleAdmin => "gamja:allow_console_admin".to_owned(),
        ConditionKey::GamjaEmailVerified => "gamja:email_verified".to_owned(),
        ConditionKey::GamjaBranchId => super::branch::CONDITION_KEY_BRANCH_ID.to_owned(),
        ConditionKey::S3Prefix => "s3:prefix".to_owned(),
        ConditionKey::S3Delimiter => "s3:delimiter".to_owned(),
        ConditionKey::S3MaxKeys => "s3:max-keys".to_owned(),
        ConditionKey::DynamoDbLeadingKeys => "dynamodb:LeadingKeys".to_owned(),
        ConditionKey::StsExternalId => "sts:ExternalId".to_owned(),
        ConditionKey::StsRoleSessionName => "sts:RoleSessionName".to_owned(),
        ConditionKey::StsSourceIdentity => "sts:SourceIdentity".to_owned(),
        ConditionKey::IamPassedToService => "iam:PassedToService".to_owned(),
        ConditionKey::OidcIssuerSub(hp) => format!("{hp}:sub"),
        ConditionKey::OidcIssuerAud(hp) => format!("{hp}:aud"),
    }
}

/// Classify the trace sensitivity of a [`ConditionKey`].
pub fn condition_key_sensitivity(key: &ConditionKey) -> Sensitivity {
    match key {
        ConditionKey::StsExternalId => Sensitivity::Sensitive,
        ConditionKey::AwsSourceIp => Sensitivity::SameAccount,
        ConditionKey::GamjaClaim(name) if is_sensitive_key_name(name) => Sensitivity::Sensitive,
        ConditionKey::GamjaClaim(_) => Sensitivity::SameAccount,
        ConditionKey::AwsPrincipalTag(name)
        | ConditionKey::AwsRequestTag(name)
        | ConditionKey::AwsResourceTag(name)
        | ConditionKey::S3ExistingObjectTag(name)
            if is_sensitive_key_name(name) =>
        {
            Sensitivity::Sensitive
        }
        _ => Sensitivity::Public,
    }
}

fn is_sensitive_key_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret",
        "token",
        "password",
        "passwd",
        "credential",
        "private",
        "apikey",
        "api_key",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn format_condition_value(val: &CompiledConditionValue) -> String {
    match val {
        CompiledConditionValue::Template(tpl) => tpl.raw.clone(),
        CompiledConditionValue::Number(n) => n.to_string(),
        CompiledConditionValue::DateEpochSecs(secs) => format_rfc3339_utc(*secs),
        CompiledConditionValue::Bool(b) => (if *b { "true" } else { "false" }).to_owned(),
        CompiledConditionValue::Cidr(cidr) => match *cidr {
            CidrBlock::V4 { network, mask } => {
                format!("{}/{}", Ipv4Addr::from(network), mask.count_ones())
            }
            CidrBlock::V6 { network, mask } => {
                format!("{}/{}", Ipv6Addr::from(network), mask.count_ones())
            }
        },
    }
}
